package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
)

func serveTestRequest(srv *Server, req *http.Request) *httptest.ResponseRecorder {
	if req.RemoteAddr == "" {
		req.RemoteAddr = "192.0.2.77:1234"
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSelfPasswordChangeAndTOTPFlow(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-op", "ops", "operator")
	cookie := loginCookie(t, srv, "192.0.2.50:1", "ops", testAdminPassword)

	// 1. Self password change: wrong current password -> 401.
	badCur := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/auth/change-password", `{"current_password":"wrong-password","new_password":"new-strong-password-123"}`)
	if badCur.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password expected 401, got %d %s", badCur.Code, badCur.Body.String())
	}

	// Weak new password -> 400.
	weak := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/auth/change-password", `{"current_password":"`+testAdminPassword+`","new_password":"short"}`)
	if weak.Code != http.StatusBadRequest {
		t.Fatalf("weak password expected 400, got %d %s", weak.Code, weak.Body.String())
	}

	// Valid password change -> 200 and refreshes session cookie cleanly.
	newPass := "correct-horse-battery-staple-v2"
	okRec := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/auth/change-password", `{"current_password":"`+testAdminPassword+`","new_password":"`+newPass+`"}`)
	if okRec.Code != http.StatusOK {
		t.Fatalf("change password expected 200, got %d %s", okRec.Code, okRec.Body.String())
	}
	var nextCookie *http.Cookie
	for _, c := range okRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			nextCookie = c
		}
	}
	if nextCookie == nil {
		t.Fatalf("expected refreshed session cookie after password change")
	}

	// Old password must no longer work, new password works.
	oldLogin := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodPost, "/api/v1/auth/login", `{"username":"ops","password":"`+testAdminPassword+`"}`)
	if oldLogin.Code != http.StatusUnauthorized {
		t.Fatalf("old password must fail login, got %d", oldLogin.Code)
	}
	newLogin := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodPost, "/api/v1/auth/login", `{"username":"ops","password":"`+newPass+`"}`)
	if newLogin.Code != http.StatusOK {
		t.Fatalf("new password login expected 200, got %d %s", newLogin.Code, newLogin.Body.String())
	}

	// 2. Setup + Enable TOTP 2FA.
	setupRec := adminRequest(t, srv, nextCookie, http.MethodPost, "/api/v1/auth/totp/setup", `{}`)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("totp setup expected 200, got %d %s", setupRec.Code, setupRec.Body.String())
	}
	var setupBody struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupBody); err != nil || setupBody.Secret == "" || !strings.HasPrefix(setupBody.URI, "otpauth://") {
		t.Fatalf("invalid totp setup response: %s err=%v", setupRec.Body.String(), err)
	}

	code, err := auth.TOTPCode(setupBody.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	enRec := adminRequest(t, srv, nextCookie, http.MethodPost, "/api/v1/auth/totp/enable", `{"code":"`+code+`"}`)
	if enRec.Code != http.StatusOK {
		t.Fatalf("totp enable expected 200, got %d %s", enRec.Code, enRec.Body.String())
	}

	// /auth/me must reflect totp_enabled=true.
	meRec := adminRequest(t, srv, nextCookie, http.MethodGet, "/api/v1/auth/me", "")
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"totp_enabled":true`) {
		t.Fatalf("expected totp_enabled=true in /auth/me, got %d %s", meRec.Code, meRec.Body.String())
	}

	// Login without code must return 401 TOTP_REQUIRED.
	noTotp := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodPost, "/api/v1/auth/login", `{"username":"ops","password":"`+newPass+`"}`)
	if noTotp.Code != http.StatusUnauthorized || !strings.Contains(noTotp.Body.String(), "TOTP_REQUIRED") {
		t.Fatalf("expected 401 TOTP_REQUIRED, got %d %s", noTotp.Code, noTotp.Body.String())
	}

	// Login with valid TOTP code succeeds.
	validCode, _ := auth.TOTPCode(setupBody.Secret, time.Now().UTC())
	withTotp := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodPost, "/api/v1/auth/login", `{"username":"ops","password":"`+newPass+`","totp_code":"`+validCode+`"}`)
	if withTotp.Code != http.StatusOK {
		t.Fatalf("login with valid totp expected 200, got %d %s", withTotp.Code, withTotp.Body.String())
	}

	// Disable 2FA with password + valid code.
	disRec := adminRequest(t, srv, nextCookie, http.MethodPost, "/api/v1/auth/totp/disable", `{"password":"`+newPass+`","code":"`+validCode+`"}`)
	if disRec.Code != http.StatusOK {
		t.Fatalf("totp disable expected 200, got %d %s", disRec.Code, disRec.Body.String())
	}
	afterDis := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodPost, "/api/v1/auth/login", `{"username":"ops","password":"`+newPass+`"}`)
	if afterDis.Code != http.StatusOK {
		t.Fatalf("login after totp disable expected 200, got %d %s", afterDis.Code, afterDis.Body.String())
	}
}

func TestAPITokensLifecycleAndRBAC(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	seedUser(t, st, "u-op", "op", "operator")
	adminCookie := loginCookie(t, srv, "192.0.2.60:1", "admin", testAdminPassword)
	opCookie := loginCookie(t, srv, "192.0.2.61:1", "op", testAdminPassword)

	// Operator cannot create API tokens.
	if rec := adminRequest(t, srv, opCookie, http.MethodPost, "/api/v1/cluster/api-tokens", `{"name":"prom","role":"viewer"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator create token expected 403, got %d", rec.Code)
	}

	// Admin creates viewer API token.
	crRec := adminRequest(t, srv, adminCookie, http.MethodPost, "/api/v1/cluster/api-tokens", `{"name":"grafana-prom","role":"viewer","ttl_days":30}`)
	if crRec.Code != http.StatusCreated {
		t.Fatalf("create api token expected 201, got %d %s", crRec.Code, crRec.Body.String())
	}
	var created struct {
		Token string `json:"token"`
		Meta  struct {
			ID     string `json:"id"`
			Prefix string `json:"prefix"`
			Role   string `json:"role"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(crRec.Body.Bytes(), &created); err != nil || !strings.HasPrefix(created.Token, "deka_") {
		t.Fatalf("expected deka_ prefixed token, got %s err=%v", crRec.Body.String(), err)
	}

	// Bearer token authenticates viewer Prometheus endpoint.
	promReq := adminRequest(t, srv, &http.Cookie{Name: "x", Value: "y"}, http.MethodGet, "/api/v1/local/metrics/prometheus", "")
	_ = promReq
	// Test with Authorization header directly:
	req, _ := http.NewRequest(http.MethodGet, "/api/v1/local/metrics/prometheus", nil)
	req.Header.Set("Authorization", "Bearer "+created.Token)
	rec := serveTestRequest(srv, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer token prometheus expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// Viewer Bearer token must be forbidden from operator routes (e.g. /api/v1/local/logs).
	opReq, _ := http.NewRequest(http.MethodGet, "/api/v1/local/logs?unit=deka-dns", nil)
	opReq.Header.Set("Authorization", "Bearer "+created.Token)
	if opRec := serveTestRequest(srv, opReq); opRec.Code != http.StatusForbidden {
		t.Fatalf("viewer bearer token on operator route expected 403, got %d", opRec.Code)
	}

	// Revoke token -> 401 on subsequent Bearer call.
	revRec := adminRequest(t, srv, adminCookie, http.MethodDelete, "/api/v1/cluster/api-tokens/"+created.Meta.ID, "")
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke api token expected 200, got %d %s", revRec.Code, revRec.Body.String())
	}
	req2, _ := http.NewRequest(http.MethodGet, "/api/v1/local/metrics/prometheus", nil)
	req2.Header.Set("Authorization", "Bearer "+created.Token)
	if rec2 := serveTestRequest(srv, req2); rec2.Code != http.StatusUnauthorized {
		t.Fatalf("revoked bearer token expected 401, got %d", rec2.Code)
	}
}

func TestServiceLogsViewer(t *testing.T) {
	srv, st := newUnitServer(t)
	srv.logsReader = func(_ context.Context, unit string, lines int) ([]string, error) {
		if unit == "unbound" {
			return nil, errors.New("simulated journal failure")
		}
		return []string{
			"2026-12-17T20:00:00Z INFO deka-dns started",
			"2026-12-17T20:00:05Z WARN rpz serial check skipped",
			"2026-12-17T20:00:10Z INFO cluster peer online",
		}, nil
	}

	seedUser(t, st, "u-view", "viewer", "viewer")
	seedUser(t, st, "u-op", "op", "operator")
	viewCookie := loginCookie(t, srv, "192.0.2.70:1", "viewer", testAdminPassword)
	opCookie := loginCookie(t, srv, "192.0.2.71:1", "op", testAdminPassword)

	// Viewer must be forbidden.
	if rec := adminRequest(t, srv, viewCookie, http.MethodGet, "/api/v1/local/logs?unit=deka-dns", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer /local/logs expected 403, got %d", rec.Code)
	}

	// Invalid unit must return 400.
	if rec := adminRequest(t, srv, opCookie, http.MethodGet, "/api/v1/local/logs?unit=sshd", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid unit expected 400, got %d %s", rec.Code, rec.Body.String())
	}

	// Valid operator log request with grep filter.
	rec := adminRequest(t, srv, opCookie, http.MethodGet, "/api/v1/local/logs?unit=deka-dns&lines=100&grep=WARN", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("operator logs expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var out ServiceLogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Lines) != 1 || !strings.Contains(out.Lines[0], "WARN rpz serial") {
		t.Fatalf("expected 1 filtered log line, got %+v", out.Lines)
	}
}
