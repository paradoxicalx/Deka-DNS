package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func adminRequest(t *testing.T, srv *Server, cookie *http.Cookie, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.77:1234"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestJoinTokenTTLAndUsesAreCapped(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	for _, body := range []string{
		`{"ttl_seconds":31536000,"max_uses":1}`,   // a year
		`{"ttl_seconds":60,"max_uses":100000}`,    // effectively unlimited
		`{"ttl_seconds":9223372036,"max_uses":1}`, // overflows time.Duration
	} {
		rec := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/cluster/join-tokens", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s must be rejected, got %d %s", body, rec.Code, rec.Body.String())
		}
	}
	rec := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/cluster/join-tokens", `{"ttl_seconds":86400,"max_uses":10}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("a reasonable token must still be created, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestPolicyKeysAreRestricted(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	for _, key := range []string{
		strings.Repeat("a", 65),
		"has%20space",
		"UPPER",
		"semi%3Bcolon",
	} {
		rec := adminRequest(t, srv, cookie, http.MethodPut, "/api/v1/cluster/policies/"+key, `{"x":1}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("policy key %q must be rejected, got %d %s", key, rec.Code, rec.Body.String())
		}
	}
	rec := adminRequest(t, srv, cookie, http.MethodPut, "/api/v1/cluster/policies/custom_note_1", `{"x":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a well formed custom key must still be accepted, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestUnknownPolicyCountIsCapped(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	var last int
	for i := 0; i < maxCustomPolicies+5; i++ {
		key := "custom_" + strconv.Itoa(i)
		rec := adminRequest(t, srv, cookie, http.MethodPut, "/api/v1/cluster/policies/"+key, `{"x":1}`)
		last = rec.Code
		if i < maxCustomPolicies && rec.Code != http.StatusOK {
			t.Fatalf("policy %d must be accepted, got %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if last != http.StatusConflict {
		t.Fatalf("custom policies beyond the cap must be refused with 409, got %d", last)
	}
}

func TestWSPingRejectsOversizedMessages(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	hdr := http.Header{}
	hdr.Set("Cookie", cookie.Name+"="+cookie.Value)
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+u.Host+"/api/v1/local/ws/ping", hdr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	// A normal ping still round-trips.
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, msg, err := conn.ReadMessage(); err != nil || !strings.HasSuffix(string(msg), "ping") {
		t.Fatalf("normal ping must be echoed: %q err=%v", msg, err)
	}

	// A huge frame must close the connection instead of being buffered and echoed.
	big := []byte(strings.Repeat("x", 4<<20))
	_ = conn.WriteMessage(websocket.TextMessage, big)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, msg, err := conn.ReadMessage(); err == nil {
		t.Fatalf("an oversized message must not be echoed (got %d bytes)", len(msg))
	}
}
