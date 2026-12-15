package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/deka-dns/deka-dns/internal/auth"
)

func auditDetail(t *testing.T, srv *Server, action string) map[string]any {
	t.Helper()
	logs, err := srv.store.ListAuditLogs(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range logs {
		if l.Action == action {
			var d map[string]any
			if err := json.Unmarshal([]byte(l.DetailJSON), &d); err != nil {
				t.Fatalf("audit detail is not a JSON object: %q", l.DetailJSON)
			}
			return d
		}
	}
	t.Fatalf("no audit entry with action %q", action)
	return nil
}

func TestAuditEntriesRecordTheSourceAddress(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.77:1", "admin", testAdminPassword)

	if rec := putPolicyIfMatch(t, srv, cookie, "custom_audit", `{"x":1}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("policy write: %d %s", rec.Code, rec.Body.String())
	}
	d := auditDetail(t, srv, "cluster.policy_update")
	if d["source_ip"] != "192.0.2.77" {
		t.Fatalf("the audit entry must record who made the request, got detail %v", d)
	}
	if d["key"] != "custom_audit" {
		t.Fatalf("the original detail fields must be kept, got %v", d)
	}
}

// A client that disconnects mid-request cancels the request context; the audit entry for the
// change that already happened must still be written.
func TestAuditEntrySurvivesACanceledRequestContext(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.recordAudit(ctx, auth.Claims{Username: "admin", Role: auth.RoleAdmin}, "n1", "test.canceled", "target", map[string]any{"k": "v"})

	d := auditDetail(t, srv, "test.canceled")
	if d["k"] != "v" {
		t.Fatalf("unexpected detail %v", d)
	}
}
