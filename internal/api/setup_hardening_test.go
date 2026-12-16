package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

// seedFirstAdmin creates the first admin directly in the store, as a seed node has it before any
// peer exists. Fixtures that register peers up front cannot call /auth/setup, which is refused on a
// clustered node. The password is "strong-password-123".
func seedFirstAdmin(t *testing.T, st *store.Store) store.User {
	t.Helper()
	ctx := context.Background()
	id, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("strong-password-123")
	if err != nil {
		t.Fatal(err)
	}
	lamport, err := st.NextLamport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u := store.User{ID: id, Username: "admin", PasswordHash: hash, Role: string(auth.RoleAdmin), UpdatedLamport: lamport, UpdatedBy: "seed"}
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	u.PasswordHash = ""
	return u
}

func postJSON(srv *Server, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.77:1234"
	req.Header.Set("Content-Type", "application/json")
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// A node that has just joined has no users until gossip delivers them. Anyone who can reach it in
// that window must not be able to create an admin that then replicates to the whole cluster.
func TestSetupIsRefusedOnAClusteredNodeThatHasNoUsersYet(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "seed-node", Name: "ns1", AdvertiseAddr: "10.0.0.1:8443", Role: "rpz_puller", Status: "online", UpdatedLamport: 1, UpdatedBy: "seed-node"}); err != nil {
		t.Fatal(err)
	}

	rec := postJSON(srv, "/api/v1/auth/setup", `{"username":"intruder","password":"a-perfectly-long-password"}`, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "CLUSTERED") {
		t.Fatalf("setup on a clustered node must be refused with 409 CLUSTERED, got %d %s", rec.Code, rec.Body.String())
	}
	if n, _ := st.CountActiveUsers(ctx); n != 0 {
		t.Fatalf("no user may have been created, found %d", n)
	}

	status := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.RemoteAddr = "192.0.2.77:1234"
	srv.Handler().ServeHTTP(status, req)
	if !strings.Contains(status.Body.String(), `"needs_setup":false`) {
		t.Fatalf("a clustered node must not offer the setup screen, got %s", status.Body.String())
	}
}

func TestSetupStillWorksOnAStandaloneNodeButRejectsWeakPasswords(t *testing.T) {
	srv, _ := newUnitServer(t)

	if rec := postJSON(srv, "/api/v1/auth/setup", `{"username":"admin","password":"short"}`, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "WEAK_PASSWORD") {
		t.Fatalf("a short password must be refused with WEAK_PASSWORD, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(srv, "/api/v1/auth/setup", `{"username":"admin","password":"correct-horse-battery-staple"}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("setup on a standalone node must keep working, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestUserCreateAndPasswordChangeEnforceThePasswordPolicy(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	rec := postJSON(srv, "/api/v1/cluster/users", `{"username":"weak","password":"short","role":"viewer"}`, cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "WEAK_PASSWORD") {
		t.Fatalf("creating a user with a short password must be refused, got %d %s", rec.Code, rec.Body.String())
	}
	rec = postJSON(srv, "/api/v1/cluster/users", `{"username":"strong","password":"a-perfectly-long-password","role":"viewer"}`, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating a user with a good password must work, got %d %s", rec.Code, rec.Body.String())
	}
	var created store.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created user: %v %s", err, rec.Body.String())
	}

	patch := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/cluster/users/"+created.ID, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.77:1234"
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		out := httptest.NewRecorder()
		srv.Handler().ServeHTTP(out, req)
		return out
	}
	if rec := patch(`{"password":"short"}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "WEAK_PASSWORD") {
		t.Fatalf("changing to a short password must be refused, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := patch(`{"password":"another-long-password-1"}`); rec.Code != http.StatusOK {
		t.Fatalf("changing to a good password must work, got %d %s", rec.Code, rec.Body.String())
	}
}
