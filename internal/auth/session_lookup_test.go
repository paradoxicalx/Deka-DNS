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

func TestAuthenticateWithLookupAppliesStoredUserStateToPeerActor(t *testing.T) {
	tm := NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	actorReq := func(c Claims) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set("X-Test-MTLS", "1")
		SignActorHeaders(req.Header, tm.Secret(), c, time.Now())
		return req
	}
	serve := func(lookup UserLookup, c Claims) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		lookupHandler(tm, lookup, RoleViewer).ServeHTTP(rec, actorReq(c))
		return rec
	}
	claimed := Claims{UserID: "u9", Username: "bob", Role: RoleAdmin}

	// Not replicated to this node yet: the origin node already authenticated the user, so the
	// request is served as claimed instead of failing during the gossip lag.
	rec := serve(func(context.Context, string) (UserState, bool, error) { return UserState{}, false, nil }, claimed)
	if rec.Code != http.StatusOK || rec.Body.String() != string(RoleAdmin) {
		t.Fatalf("unknown actor must be served as claimed, got %d %q", rec.Code, rec.Body.String())
	}

	// Known here: the stored role wins over the claimed one.
	rec = serve(func(context.Context, string) (UserState, bool, error) {
		return UserState{Active: true, Role: RoleViewer}, true, nil
	}, claimed)
	if rec.Code != http.StatusOK || rec.Body.String() != string(RoleViewer) {
		t.Fatalf("stored role must replace the claimed role, got %d %q", rec.Code, rec.Body.String())
	}

	// Known here but disabled or deleted: rejected even with a valid signature.
	rec = serve(func(context.Context, string) (UserState, bool, error) {
		return UserState{Active: false, Role: RoleAdmin}, true, nil
	}, claimed)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive actor must be rejected, got %d", rec.Code)
	}
}
