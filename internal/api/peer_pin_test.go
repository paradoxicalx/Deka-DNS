package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

// peerTLSState simulates a verified handshake for nodeID whose leaf certificate has the given DER
// bytes (the pin is the SHA-256 of those bytes).
func peerTLSState(nodeID, der string) *tls.ConnectionState {
	return &tls.ConnectionState{
		HandshakeComplete: true,
		ServerName:        nodeID + ".deka.internal",
		VerifiedChains: [][]*x509.Certificate{{{
			Raw:      []byte(der),
			DNSNames: []string{nodeID + ".deka.internal"},
		}}},
	}
}

func TestPeerCertificatePinStopsImpersonationWithAForgedCertificate(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	u := seedUser(t, st, "u-admin", "admin", "admin")
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}
	actor := auth.Claims{UserID: u.ID, Username: u.Username, Role: auth.RoleAdmin}
	get := func(der string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/cluster/peers", nil)
		req.TLS = peerTLSState("n9", der)
		auth.SignActorHeaders(req.Header, srv.tm.Secret(), actor, time.Now())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := get("genuine-n9-certificate"); rec.Code != http.StatusOK {
		t.Fatalf("first contact of a registered peer must be accepted and pinned, got %d", rec.Code)
	}
	if rec := get("genuine-n9-certificate"); rec.Code != http.StatusOK {
		t.Fatalf("the pinned certificate must keep working, got %d", rec.Code)
	}
	// Anyone holding the CA key can mint another valid certificate for "n9"; it must not work.
	if rec := get("forged-n9-certificate"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a different certificate for a pinned node must be rejected, got %d", rec.Code)
	}

	// The same pin protects gossip.
	post := func(der string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/gossip", strings.NewReader(`{"sender_node_id":"n9","sender_lamport":5,"state":{}}`))
		req.TLS = peerTLSState("n9", der)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := post("genuine-n9-certificate"); rec.Code != http.StatusOK {
		t.Fatalf("gossip over the pinned certificate must work, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("forged-n9-certificate"); rec.Code != http.StatusForbidden {
		t.Fatalf("gossip over a forged certificate must be refused, got %d", rec.Code)
	}
}

func TestDeletingAPeerRotatesTheSessionSecret(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	seedUser(t, st, "u-admin", "admin", "admin")
	cookie := loginCookie(t, srv, "192.0.2.10:1", "admin", testAdminPassword)
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "n9", Name: "ns9", AdvertiseAddr: "10.0.0.9:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}
	before := string(srv.tm.Secret())

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/cluster/peers/n9", nil)
	req.RemoteAddr = "192.0.2.10:1"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete peer: %d %s", rec.Code, rec.Body.String())
	}

	if after := string(srv.tm.Secret()); after == before {
		t.Fatal("removing a node must rotate the shared session secret, the removed node still holds the old one")
	}
	if _, err := srv.tm.Verify(cookie.Value); err == nil {
		t.Fatal("sessions signed with the old secret must stop working after a node is removed")
	}
	if stored, _, _ := st.GetMeta(ctx, "jwt_secret"); stored != string(srv.tm.Secret()) {
		t.Fatal("the rotated secret must be persisted so a restart keeps it")
	}

	// The admin who removed the node keeps working: the response carries a session valid under the
	// new secret.
	var fresh *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			fresh = c
		}
	}
	if fresh == nil {
		t.Fatal("the acting admin must receive a refreshed session cookie")
	}
	if _, err := srv.tm.Verify(fresh.Value); err != nil {
		t.Fatalf("refreshed session must verify under the rotated secret: %v", err)
	}
}
