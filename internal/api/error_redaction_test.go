package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A failing store used to put the raw database error (driver and table details) into the response
// body of any authenticated or even anonymous caller. The code stays, the detail must not.
func TestInternalErrorsDoNotLeakDetailsToClients(t *testing.T) {
	srv, st := newUnitServer(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.RemoteAddr = "192.0.2.77:1234"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a closed store must give 500, got %d %s", rec.Code, rec.Body.String())
	}
	body := strings.ToLower(rec.Body.String())
	for _, leak := range []string{"sql", "database", "closed", "count active users"} {
		if strings.Contains(body, leak) {
			t.Fatalf("the response leaks %q: %s", leak, rec.Body.String())
		}
	}
	if !strings.Contains(rec.Body.String(), "STORE_ERROR") {
		t.Fatalf("the stable error code must stay: %s", rec.Body.String())
	}
}

// Client mistakes (4xx) and deliberate operator diagnostics (502/503) keep their message.
func TestClientErrorsKeepTheirMessage(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, http.StatusBadRequest, "INVALID_INPUT", "username and password are required")
	if !strings.Contains(rec.Body.String(), "username and password are required") {
		t.Fatalf("4xx messages must be kept: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeError(rec, http.StatusBadGateway, "EDGE_UNAVAILABLE", "dial unix /run/deka-dns/edge.sock: connect: no such file")
	if !strings.Contains(rec.Body.String(), "edge.sock") {
		t.Fatalf("502 operator diagnostics must be kept: %s", rec.Body.String())
	}
}
