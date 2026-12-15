package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/store"
)

func putPolicyIfMatch(t *testing.T, srv *Server, cookie *http.Cookie, key, body, ifMatch string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/cluster/policies/"+key, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.77:1234"
	req.AddCookie(cookie)
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func policyVersion(t *testing.T, rec *httptest.ResponseRecorder) int64 {
	t.Helper()
	var p store.ClusterPolicy
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode policy: %v (%s)", err, rec.Body.String())
	}
	return p.Version
}

// Two admins editing the same policy from the same starting point must not silently overwrite
// each other: with If-Match the second write is refused instead of winning.
func TestPolicyUpdateHonoursIfMatch(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	// Creating with If-Match: 0 means "only if it does not exist yet".
	first := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":1}`, `"0"`)
	if first.Code != http.StatusOK {
		t.Fatalf("create with If-Match 0 must work, got %d %s", first.Code, first.Body.String())
	}
	v1 := policyVersion(t, first)
	if dup := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":9}`, `"0"`); dup.Code != http.StatusPreconditionFailed {
		t.Fatalf("a second create-only write must be refused with 412, got %d", dup.Code)
	}

	// Two editors both read version v1; the first saves, the second is stale.
	editA := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":2,"by":"a"}`, `"`+itoa64(v1)+`"`)
	if editA.Code != http.StatusOK {
		t.Fatalf("the first editor must succeed, got %d %s", editA.Code, editA.Body.String())
	}
	editB := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":2,"by":"b"}`, `"`+itoa64(v1)+`"`)
	if editB.Code != http.StatusPreconditionFailed {
		t.Fatalf("the stale editor must get 412, got %d %s", editB.Code, editB.Body.String())
	}
	if !strings.Contains(editB.Body.String(), "POLICY_CONFLICT") {
		t.Fatalf("the conflict must carry a stable code: %s", editB.Body.String())
	}
	got, err := st.GetClusterPolicy(t.Context(), "custom_note")
	if err != nil || !strings.Contains(got.PayloadJSON, `"a"`) {
		t.Fatalf("the stale write must not have been stored: %+v err=%v", got, err)
	}

	// Without the header the old last-writer-wins behaviour is unchanged (CLI, scripts).
	if rec := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":3}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("a write without If-Match must keep working, got %d", rec.Code)
	}
	// A malformed value is a client error, not a silent bypass.
	if rec := putPolicyIfMatch(t, srv, cookie, "custom_note", `{"v":4}`, "banana"); rec.Code != http.StatusBadRequest {
		t.Fatalf("a malformed If-Match must be 400, got %d", rec.Code)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
