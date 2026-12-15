package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func lookupHandler(tm *TokenManager, lookup UserLookup, min Role) http.Handler {
	return AuthenticateWithLookup(tm, func(r *http.Request) bool { return r.Header.Get("X-Test-MTLS") == "1" }, lookup)(
		RequireRole(min)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _ := ClaimsFromContext(r.Context())
			_, _ = w.Write([]byte(string(c.Role)))
		})),
	)
}

func doWithToken(h http.Handler, tok string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tok})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthenticateWithLookupEnforcesLiveUserState(t *testing.T) {
	tm := NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	fp := PasswordFingerprint("hash-v1")
	tok, err := tm.IssueWithFingerprint("u1", "alice", RoleAdmin, fp)
	if err != nil {
		t.Fatal(err)
	}

	state := UserState{Role: RoleAdmin, PasswordFingerprint: fp, Active: true}
	found := true
	var lookupErr error
	lookup := func(_ context.Context, id string) (UserState, bool, error) {
		if id != "u1" {
			t.Fatalf("lookup called with %q", id)
		}
		return state, found, lookupErr
	}
	h := lookupHandler(tm, lookup, RoleAdmin)

	if rec := doWithToken(h, tok); rec.Code != http.StatusOK || rec.Body.String() != "admin" {
		t.Fatalf("active admin must pass, got %d %q", rec.Code, rec.Body.String())
	}

	state.Role = RoleViewer
	if rec := doWithToken(h, tok); rec.Code != http.StatusForbidden {
		t.Fatalf("demoted user must lose admin access immediately, got %d", rec.Code)
	}
	state.Role = RoleAdmin

	state.Active = false
	if rec := doWithToken(h, tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled or deleted user must be rejected, got %d", rec.Code)
	}
	state.Active = true

	state.PasswordFingerprint = PasswordFingerprint("hash-v2")
	if rec := doWithToken(h, tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("password change must invalidate existing sessions, got %d", rec.Code)
	}
	state.PasswordFingerprint = fp

	found = false
	if rec := doWithToken(h, tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user must be rejected, got %d", rec.Code)
	}
	found = true

	lookupErr = errors.New("db down")
	if rec := doWithToken(h, tok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lookup failure must fail closed with 503, got %d", rec.Code)
	}
}

func TestAuthenticateWithLookupRejectsTokensWithoutFingerprint(t *testing.T) {
	tm := NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	legacy, err := tm.Issue("u1", "alice", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(context.Context, string) (UserState, bool, error) {
		return UserState{Role: RoleAdmin, PasswordFingerprint: PasswordFingerprint("h"), Active: true}, true, nil
	}
	if rec := doWithToken(lookupHandler(tm, lookup, RoleViewer), legacy); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sessions issued before fingerprints existed must be re-authenticated, got %d", rec.Code)
	}
}

func TestAuthenticateWithLookupSkipsLookupForSignedPeerActor(t *testing.T) {
	tm := NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	called := false
	lookup := func(context.Context, string) (UserState, bool, error) {
		called = true
		return UserState{}, false, nil
	}
	h := lookupHandler(tm, lookup, RoleViewer)

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("X-Test-MTLS", "1")
	SignActorHeaders(req.Header, tm.Secret(), Claims{UserID: "u9", Username: "bob", Role: RoleOperator}, time.Now())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("signed peer actor must pass, got %d", rec.Code)
	}
	if called {
		t.Fatal("origin node already authenticated the user; the peer path must not consult the local user table")
	}
}
