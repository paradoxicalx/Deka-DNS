package api

import (
	"net/http"
	"testing"
)

// Per-query rows carry subscriber IP addresses and the domains each one resolved. Aggregated
// statistics stay available to viewers; the raw rows, their export and the live stream do not.
func TestRawQueryLogsRequireOperatorRole(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-viewer", "viewer1", "viewer")
	seedUser(t, st, "u-op", "operator1", "operator")
	viewer := loginCookie(t, srv, "192.0.2.10:1", "viewer1", testAdminPassword)
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)

	rawPaths := []string{
		"/api/v1/local/telemetry/queries",
		"/api/v1/local/telemetry/refused-clients",
		"/api/v1/local/telemetry/export",
		"/api/v1/local/ws/queries",
		"/api/v1/cluster/telemetry/queries",
		"/api/v1/cluster/telemetry/refused-clients",
		"/api/v1/cluster/telemetry/export",
	}
	for _, p := range rawPaths {
		if rec := getWithCookie(srv, p, viewer); rec.Code != http.StatusForbidden {
			t.Errorf("viewer must be refused %s, got %d", p, rec.Code)
		}
		if rec := getWithCookie(srv, p, operator); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
			t.Errorf("operator must not be refused %s, got %d", p, rec.Code)
		}
	}

	// Aggregates remain open to viewers.
	for _, p := range []string{
		"/api/v1/local/telemetry/summary",
		"/api/v1/local/telemetry/domains",
		"/api/v1/cluster/telemetry/summary",
	} {
		if rec := getWithCookie(srv, p, viewer); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
			t.Errorf("viewer must keep access to the aggregate %s, got %d", p, rec.Code)
		}
	}
}

// The domains export is an aggregate (domain, counts, no client address), so a viewer may export it;
// the queries export carries per-query rows and stays operator-only, including when no scope is given.
func TestExportScopeDecidesWhetherAViewerMayExport(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-viewer", "viewer1", "viewer")
	seedUser(t, st, "u-op", "operator1", "operator")
	viewer := loginCookie(t, srv, "192.0.2.10:1", "viewer1", testAdminPassword)
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)

	for _, base := range []string{"/api/v1/local/telemetry/export", "/api/v1/cluster/telemetry/export"} {
		domains := base + "?scope=domains&format=json"
		if rec := getWithCookie(srv, domains, viewer); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
			t.Errorf("viewer must be able to export the aggregate %s, got %d", domains, rec.Code)
		}
		for _, raw := range []string{base, base + "?scope=queries&format=json", base + "?format=csv"} {
			if rec := getWithCookie(srv, raw, viewer); rec.Code != http.StatusForbidden {
				t.Errorf("viewer must be refused %s, got %d", raw, rec.Code)
			}
			if rec := getWithCookie(srv, raw, operator); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
				t.Errorf("operator must not be refused %s, got %d", raw, rec.Code)
			}
		}
	}
}
