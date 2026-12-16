package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func postWithCookie(srv *Server, path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.RemoteAddr = "192.0.2.77:1234"
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// Logging out only cleared the browser cookie, so a copied token stayed valid until it expired.
// A logout must invalidate every session issued before it, and a fresh login must still work.
func TestLogoutRevokesPreviouslyIssuedSessions(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")

	stolen := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)
	other := loginCookie(t, srv, "192.0.2.77:2", "admin", testAdminPassword)
	if rec := getWithCookie(srv, "/api/v1/auth/me", stolen); rec.Code != http.StatusOK {
		t.Fatalf("session must work before logout, got %d", rec.Code)
	}

	if rec := postWithCookie(srv, "/api/v1/auth/logout", other); rec.Code != http.StatusOK {
		t.Fatalf("logout must succeed, got %d %s", rec.Code, rec.Body.String())
	}

	if rec := getWithCookie(srv, "/api/v1/auth/me", stolen); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a token issued before logout must be rejected, got %d", rec.Code)
	}
	if rec := getWithCookie(srv, "/api/v1/auth/me", other); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the token used to log out must be rejected too, got %d", rec.Code)
	}

	fresh := loginCookie(t, srv, "192.0.2.77:3", "admin", testAdminPassword)
	if rec := getWithCookie(srv, "/api/v1/auth/me", fresh); rec.Code != http.StatusOK {
		t.Fatalf("a login after the logout must work, got %d", rec.Code)
	}

	// Sessions of other users are untouched.
	seedUser(t, st, "u-viewer", "viewer", "viewer")
	viewer := loginCookie(t, srv, "192.0.2.78:1", "viewer", testAdminPassword)
	if rec := postWithCookie(srv, "/api/v1/auth/logout", fresh); rec.Code != http.StatusOK {
		t.Fatalf("second logout: %d", rec.Code)
	}
	if rec := getWithCookie(srv, "/api/v1/auth/me", viewer); rec.Code != http.StatusOK {
		t.Fatalf("another user's session must survive, got %d", rec.Code)
	}
}
