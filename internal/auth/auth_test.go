package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	h, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC format: %s", h)
	}
	ok, err := VerifyPassword("s3cr3t-pass!", h)
	if err != nil || !ok {
		t.Fatalf("expected valid password verify, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong", h)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail")
	}

	// Ensure unique salts produce different hashes for the same password.
	h2, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatal(err)
	}
	if h == h2 {
		t.Fatalf("expected different salts to yield distinct hashes")
	}

	// Malformed PHC strings must fail cleanly.
	if _, err := VerifyPassword("s3cr3t-pass!", "not-a-phc-hash"); err == nil {
		t.Fatalf("expected error for malformed PHC string")
	}
	if _, err := VerifyPassword("s3cr3t-pass!", h+"$extra"); err == nil {
		t.Fatalf("expected error for extra PHC segment")
	}
	if _, err := VerifyPassword("s3cr3t-pass!", strings.Replace(h, "p=2", "p=2x", 1)); err == nil {
		t.Fatalf("expected error for trailing parameter garbage")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatalf("expected error for empty password")
	}
}

func TestRoleHierarchyAllows(t *testing.T) {
	cases := []struct {
		have Role
		need Role
		want bool
	}{
		{RoleAdmin, RoleAdmin, true},
		{RoleAdmin, RoleOperator, true},
		{RoleAdmin, RoleViewer, true},
		{RoleOperator, RoleAdmin, false},
		{RoleOperator, RoleOperator, true},
		{RoleOperator, RoleViewer, true},
		{RoleViewer, RoleAdmin, false},
		{RoleViewer, RoleOperator, false},
		{RoleViewer, RoleViewer, true},
		{Role("unknown"), RoleViewer, false},
		{RoleAdmin, Role("unknown"), false},
		{Role(""), Role(""), false},
	}
	for _, tc := range cases {
		if got := tc.have.Allows(tc.need); got != tc.want {
			t.Errorf("Role(%q).Allows(%q) = %v, want %v", tc.have, tc.need, got, tc.want)
		}
	}
}

func TestJWTSessionAndRBACAndActorHeaderSpoofing(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tm := NewTokenManager(secret, time.Hour)

	viewerTok, err := tm.Issue("u2", "viewer1", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	adminOnly := Authenticate(tm, func(r *http.Request) bool { return r.Header.Get("X-Test-MTLS") == "1" })(
		RequireRole(RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)

	// 1. Browser viewer attempting to spoof X-Deka-Actor-Role: admin must get 403.
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: viewerTok})
	SignActorHeaders(req.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now())
	rec := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-mTLS request spoofs signed actor headers, got %d", rec.Code)
	}

	// 2. Peer mTLS with valid fresh signed admin headers must get 200.
	req2 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req2.Header.Set("X-Test-MTLS", "1")
	SignActorHeaders(req2.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now())
	rec2 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid mTLS signed actor headers, got %d", rec2.Code)
	}

	// 3. Peer mTLS with stale (>30s) actor headers must get 401.
	req3 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req3.Header.Set("X-Test-MTLS", "1")
	SignActorHeaders(req3.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now().Add(-60*time.Second))
	rec3 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale actor headers, got %d", rec3.Code)
	}
}

func TestJWTBearerCookieAndTamperOrExpiry(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tm := NewTokenManager(secret, time.Hour)

	if string(tm.Secret()) != string(secret) {
		t.Fatalf("Secret() mismatch")
	}

	// Mutating returned Secret() must not affect TokenManager.
	gotSec := tm.Secret()
	gotSec[0] ^= 0xff

	tok, err := tm.Issue("u10", "op1", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("verify valid token: %v", err)
	}
	if claims.UserID != "u10" || claims.Username != "op1" || claims.Role != RoleOperator {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Tampered token must fail.
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	tampered := parts[0] + "." + parts[1] + "." + "aaaa" + parts[2][4:]
	if _, err := tm.Verify(tampered); err == nil {
		t.Fatalf("expected tampered JWT to fail verification")
	}

	// Wrong secret must fail.
	otherTM := NewTokenManager([]byte("fedcba9876543210fedcba9876543210"), time.Hour)
	if _, err := otherTM.Verify(tok); err == nil {
		t.Fatalf("expected JWT signed with different secret to fail")
	}

	// Expired JWT must fail.
	expiredTM := NewTokenManager(secret, -5*time.Second)
	expTok, err := expiredTM.Issue("u10", "op1", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(expTok); err == nil {
		t.Fatalf("expected expired JWT to fail verification")
	}

	// Bearer token authentication works and passes claims into context.
	handler := Authenticate(tm, nil)(RequireRole(RoleOperator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok || c.UserID != "u10" || c.Role != RoleOperator {
			t.Fatalf("missing or wrong claims in context: ok=%v claims=%+v", ok, c)
		}
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest(http.MethodGet, "/op", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Bearer token, got %d", rec.Code)
	}

	// Missing credentials must return 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/op", nil)
	recNoAuth := httptest.NewRecorder()
	handler.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth, got %d", recNoAuth.Code)
	}

	// SetSessionCookie and ClearSessionCookie attributes.
	cookieRec := httptest.NewRecorder()
	tm.SetSessionCookie(cookieRec, tok)
	cookies := cookieRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != SessionCookieName || c.Value != tok || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("unexpected session cookie attributes: %+v", c)
	}

	clearRec := httptest.NewRecorder()
	tm.ClearSessionCookie(clearRec)
	cleared := clearRec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != SessionCookieName || cleared[0].MaxAge >= 0 || cleared[0].Value != "" {
		t.Fatalf("unexpected cleared cookie: %+v", cleared)
	}
}

func TestActorHeadersValidationAndMTLSFallback(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tm := NewTokenManager(secret, time.Hour)
	now := time.Unix(1700000000, 0)

	// Future skew > 30s must be rejected.
	hFuture := make(http.Header)
	SignActorHeaders(hFuture, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, now.Add(31*time.Second))
	if _, err := VerifyActorHeaders(hFuture, secret, now); err == nil {
		t.Fatalf("expected future skew >30s to fail")
	}

	// Skew of exact 30s must succeed.
	hEdge := make(http.Header)
	SignActorHeaders(hEdge, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, now.Add(30*time.Second))
	if _, err := VerifyActorHeaders(hEdge, secret, now); err != nil {
		t.Fatalf("expected 30s skew to succeed, got %v", err)
	}

	// Invalid role must fail.
	hBadRole := make(http.Header)
	SignActorHeaders(hBadRole, secret, Claims{UserID: "u1", Username: "admin", Role: Role("superroot")}, now)
	if _, err := VerifyActorHeaders(hBadRole, secret, now); err == nil {
		t.Fatalf("expected invalid actor role to fail")
	}

	// Missing actor fields must fail.
	hMissing := make(http.Header)
	SignActorHeaders(hMissing, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, now)
	hMissing.Del("X-Deka-Actor-User")
	if _, err := VerifyActorHeaders(hMissing, secret, now); err == nil {
		t.Fatalf("expected missing actor header field to fail")
	}

	// Tampered actor role must fail signature check.
	hTampered := make(http.Header)
	SignActorHeaders(hTampered, secret, Claims{UserID: "u2", Username: "viewer", Role: RoleViewer}, now)
	hTampered.Set("X-Deka-Actor-Role", string(RoleAdmin))
	if _, err := VerifyActorHeaders(hTampered, secret, now); err == nil {
		t.Fatalf("expected tampered actor header to fail")
	}

	// StripActorHeaders removes all X-Deka-Actor-* headers (including custom suffixes).
	hStrip := make(http.Header)
	SignActorHeaders(hStrip, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, now)
	hStrip.Set("X-Deka-Actor-Extra", "foo")
	StripActorHeaders(hStrip)
	for k := range hStrip {
		if strings.HasPrefix(strings.ToLower(k), "x-deka-actor-") {
			t.Fatalf("expected %s to be stripped", k)
		}
	}

	opHandler := Authenticate(tm, func(r *http.Request) bool { return r.Header.Get("X-Test-MTLS") == "1" })(
		RequireRole(RoleOperator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)

	// mTLS request with partial actor header (no X-Deka-Actor-Sig) must be rejected with 401.
	reqPartial := httptest.NewRequest(http.MethodGet, "/op", nil)
	reqPartial.Header.Set("X-Test-MTLS", "1")
	reqPartial.Header.Set("X-Deka-Actor-Role", string(RoleAdmin))
	recPartial := httptest.NewRecorder()
	opHandler.ServeHTTP(recPartial, reqPartial)
	if recPartial.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for partial mTLS actor headers, got %d", recPartial.Code)
	}

	// mTLS request WITHOUT any actor headers falls back to Bearer token auth.
	opTok, err := tm.Issue("u10", "op1", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	reqFallback := httptest.NewRequest(http.MethodGet, "/op", nil)
	reqFallback.Header.Set("X-Test-MTLS", "1")
	reqFallback.Header.Set("Authorization", "Bearer "+opTok)
	recFallback := httptest.NewRecorder()
	opHandler.ServeHTTP(recFallback, reqFallback)
	if recFallback.Code != http.StatusOK {
		t.Fatalf("expected 200 for mTLS fallback to Bearer token, got %d", recFallback.Code)
	}

	// RequireRole without prior Authenticate returns 401.
	if _, ok := ClaimsFromContext(context.Background()); ok {
		t.Fatalf("expected empty context to have no claims")
	}
	recUnauth := httptest.NewRecorder()
	RequireRole(RoleViewer)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/v", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Claims missing from context, got %d", recUnauth.Code)
	}
}
