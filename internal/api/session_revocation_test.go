package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/auth"
)

func loginCookie(t *testing.T, srv *Server, remote, username, password string) *http.Cookie {
	t.Helper()
	rec := postLogin(srv, remote, username, password)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatal("login did not set a session cookie")
	return nil
}

func getWithCookie(srv *Server, path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "192.0.2.77:1234"
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSessionFollowsLiveUserRecord(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	u := seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	if rec := getWithCookie(srv, "/api/v1/cluster/users", cookie); rec.Code != http.StatusOK {
		t.Fatalf("admin session must reach admin endpoint, got %d %s", rec.Code, rec.Body.String())
	}

	// Role change takes effect on the very next request.
	u.Role = "viewer"
	u.UpdatedLamport = 2
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if rec := getWithCookie(srv, "/api/v1/cluster/users", cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("demoted admin must get 403, got %d", rec.Code)
	}
	me := getWithCookie(srv, "/api/v1/auth/me", cookie)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"role":"viewer"`) {
		t.Fatalf("/auth/me must report the live role, got %d %s", me.Code, me.Body.String())
	}

	// Disabled account loses the session.
	u.Disabled = true
	u.UpdatedLamport = 3
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if rec := getWithCookie(srv, "/api/v1/auth/me", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user must get 401, got %d", rec.Code)
	}

	// Re-enabled but password reset (hash replaced): the old session stays dead.
	newHash, err := auth.HashPassword("a-different-password-9")
	if err != nil {
		t.Fatal(err)
	}
	u.Disabled = false
	u.PasswordHash = newHash
	u.UpdatedLamport = 4
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if rec := getWithCookie(srv, "/api/v1/auth/me", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("password change must revoke older sessions, got %d", rec.Code)
	}
	fresh := loginCookie(t, srv, "192.0.2.78:1", "admin", "a-different-password-9")
	if rec := getWithCookie(srv, "/api/v1/auth/me", fresh); rec.Code != http.StatusOK {
		t.Fatalf("a fresh login after the change must work, got %d", rec.Code)
	}

	// Tombstoned (deleted) user.
	u.Deleted = true
	u.UpdatedLamport = 5
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if rec := getWithCookie(srv, "/api/v1/auth/me", fresh); rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted user must get 401, got %d", rec.Code)
	}
}
