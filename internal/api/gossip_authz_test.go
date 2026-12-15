package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/store"
)

// postGossipAs sends a gossip push as if the TLS handshake had verified a peer certificate
// for nodeID (same shape the real mTLS listener produces).
func postGossipAs(srv *Server, nodeID, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/gossip", strings.NewReader(body))
	req.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		ServerName:        nodeID + ".deka.internal",
		VerifiedChains:    [][]*x509.Certificate{{{DNSNames: []string{nodeID + ".deka.internal"}}}},
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestInternalGossipRejectsUnknownAndRemovedSenders(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()

	evil := `{"sender_node_id":"n9","sender_lamport":5,"state":{"users":[` +
		`{"id":"u-evil","username":"mallory","password_hash":"x","role":"admin","updated_lamport":99,"updated_by":"n9"}]}}`

	// A node that holds a valid certificate but is unknown to this cluster view is refused,
	// and none of its payload (including a self-introduction via state.peers) is merged.
	rec := postGossipAs(srv, "n9", evil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown sender must get 403, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetUserByID(ctx, "u-evil"); err == nil {
		t.Fatal("payload of an unknown sender must not be merged")
	}

	// Registered and active: accepted.
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}
	if rec := postGossipAs(srv, "n9", `{"sender_node_id":"n9","sender_lamport":5,"state":{}}`); rec.Code != http.StatusOK {
		t.Fatalf("registered peer must be accepted, got %d %s", rec.Code, rec.Body.String())
	}

	// Removed from the cluster: refused again, certificate or not.
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "offline", UpdatedLamport: 2, UpdatedBy: "n1", Deleted: true}); err != nil {
		t.Fatal(err)
	}
	rec = postGossipAs(srv, "n9", evil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("removed peer must get 403, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetUserByID(ctx, "u-evil"); err == nil {
		t.Fatal("payload of a removed peer must not be merged")
	}
}
