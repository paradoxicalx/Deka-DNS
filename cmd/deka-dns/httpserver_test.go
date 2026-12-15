package main

import (
	"net/http"
	"testing"
	"time"
)

func TestNewControlPlaneHTTPServerSetsAntiSlowlorisLimits(t *testing.T) {
	srv := newControlPlaneHTTPServer(http.NewServeMux())

	if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout > 30*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want within (0, 30s]", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout <= 0 || srv.IdleTimeout > 5*time.Minute {
		t.Fatalf("IdleTimeout = %v, want within (0, 5m]", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 1<<20 {
		t.Fatalf("MaxHeaderBytes = %d, want within (0, 1MiB]", srv.MaxHeaderBytes)
	}
	// Streaming exports and WebSockets must not be cut by a blanket write/read timeout.
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v, want 0 so long exports and streams are not truncated", srv.WriteTimeout)
	}
}
