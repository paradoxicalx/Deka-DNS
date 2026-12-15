package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

// getAsPeer issues GET /api/v1/cluster/peers over a (simulated) verified peer mTLS connection from
// nodeID, authenticating with signed actor headers the way node-to-node fan-out does.
func getAsPeer(t *testing.T, srv *Server, nodeID string, actor auth.Claims) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cluster/peers", nil)
	req.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		ServerName:        nodeID + ".deka.internal",
		VerifiedChains:    [][]*x509.Certificate{{{DNSNames: []string{nodeID + ".deka.internal"}}}},
	}
	auth.SignActorHeaders(req.Header, srv.tm.Secret(), actor, time.Now())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPeerMTLSRequiresActiveClusterMembership(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	u := seedUser(t, st, "u-admin", "admin", "admin")
	actor := auth.Claims{UserID: u.ID, Username: u.Username, Role: auth.RoleAdmin}

	// A valid certificate for a node this cluster has never registered grants nothing.
	if rec := getAsPeer(t, srv, "n9", actor); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown peer must be rejected, got %d", rec.Code)
	}

	peer := store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "n1"}
	if err := st.UpsertPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if rec := getAsPeer(t, srv, "n9", actor); rec.Code != http.StatusOK {
		t.Fatalf("active member must be accepted, got %d %s", rec.Code, rec.Body.String())
	}

	// A decommissioned node keeps its certificate and the shared secret, but loses access.
	peer.Deleted, peer.UpdatedLamport = true, 2
	if err := st.UpsertPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if rec := getAsPeer(t, srv, "n9", actor); rec.Code != http.StatusUnauthorized {
		t.Fatalf("removed peer must be rejected, got %d", rec.Code)
	}
}

func TestPeerActorMustMatchAnActiveStoredUser(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}
	viewer := seedUser(t, st, "u-view", "viewer", "viewer")

	// A user this node has not replicated yet is accepted as claimed (see AuthenticateWithLookup);
	// only users it already knows are enforced.
	fresh := auth.Claims{UserID: "u-fresh", Username: "fresh", Role: auth.RoleViewer}
	if rec := getAsPeer(t, srv, "n9", fresh); rec.Code != http.StatusOK {
		t.Fatalf("not-yet-replicated actor must still be served, got %d", rec.Code)
	}

	// The stored role wins over the role claimed in the header: a viewer cannot act as admin.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/cluster/policies/rrl", nil)
	req.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		ServerName:        "n9.deka.internal",
		VerifiedChains:    [][]*x509.Certificate{{{DNSNames: []string{"n9.deka.internal"}}}},
	}
	auth.SignActorHeaders(req.Header, srv.tm.Secret(), auth.Claims{UserID: viewer.ID, Username: viewer.Username, Role: auth.RoleAdmin}, time.Now())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer claiming admin in a header must get 403, got %d %s", rec.Code, rec.Body.String())
	}

	// Disabled users are rejected on the peer path too.
	viewer.Disabled, viewer.UpdatedLamport = true, 2
	if err := st.UpsertUser(ctx, viewer); err != nil {
		t.Fatal(err)
	}
	if rec := getAsPeer(t, srv, "n9", auth.Claims{UserID: viewer.ID, Username: viewer.Username, Role: auth.RoleViewer}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled actor must be rejected, got %d", rec.Code)
	}
}
