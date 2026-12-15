package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func putPolicy(srv *Server, cookie *http.Cookie, key, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/cluster/policies/"+key, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:1"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPutPolicyRejectsPayloadThatWouldBreakSync(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.10:1", "admin", testAdminPassword)

	rec := putPolicy(srv, cookie, "subnet_policies", `{"this":"is not a list"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_POLICY") {
		t.Fatalf("malformed known policy must be rejected with 400 INVALID_POLICY, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetClusterPolicy(context.Background(), "subnet_policies"); err == nil {
		t.Fatal("a rejected policy must not be stored")
	}
	if v, err := st.MaxTargetPolicyVersion(context.Background()); err != nil || v != 0 {
		t.Fatalf("a rejected policy must not bump the target version, got v=%d err=%v", v, err)
	}

	rec = putPolicy(srv, cookie, "subnet_policies", `[]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("well-formed policy must be accepted, got %d %s", rec.Code, rec.Body.String())
	}
}
