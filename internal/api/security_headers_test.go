package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResponsesCarryBasicSecurityHeaders(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	for _, path := range []string{"/api/v1/auth/me", "/", "/api/v1/nope"} {
		rec := getWithCookie(srv, path, cookie)
		h := rec.Header()
		if h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing X-Content-Type-Options: nosniff", path)
		}
		if h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: missing X-Frame-Options: DENY", path)
		}
		if h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: missing Referrer-Policy", path)
		}
	}
	// API responses are per-user and must not be stored by shared caches.
	if cc := getWithCookie(srv, "/api/v1/auth/me", cookie).Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("API responses must be Cache-Control: no-store, got %q", cc)
	}
}

func TestMutatingRequestsFromAnotherOriginAreRejected(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	do := func(origin string) int {
		req := httptest.NewRequest(http.MethodPut, "https://dns.example/api/v1/cluster/policies/custom_note", strings.NewReader(`{"x":1}`))
		req.RemoteAddr = "192.0.2.77:1234"
		req.AddCookie(cookie)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("a cross-origin write must be rejected, got %d", code)
	}
	if code := do("null"); code != http.StatusForbidden {
		t.Fatalf("an opaque origin write must be rejected, got %d", code)
	}
	if code := do("https://dns.example"); code != http.StatusOK {
		t.Fatalf("a same-origin write must work, got %d", code)
	}
	if code := do(""); code != http.StatusOK {
		t.Fatalf("a request without Origin (CLI, curl) must keep working, got %d", code)
	}
	// Reads are never blocked by the Origin check.
	req := httptest.NewRequest(http.MethodGet, "https://dns.example/api/v1/auth/me", nil)
	req.RemoteAddr = "192.0.2.77:1234"
	req.AddCookie(cookie)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("a cross-origin read stays governed by CORS (none sent here), got %d", rec.Code)
	}
}
