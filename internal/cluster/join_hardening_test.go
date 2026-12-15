package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

func newJoinTestManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!"); err != nil {
		t.Fatal(err)
	}
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(st, b, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second), st
}

func joinRequestFor(t *testing.T, mgr *Manager, nodeID, addr string, maxUsesToken *JoinTokenPayload) JoinRequest {
	t.Helper()
	csr, _, err := pki.GenerateNodeCSR(nodeID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return JoinRequest{
		TokenID: maxUsesToken.TokenID, BootstrapSecret: maxUsesToken.BootstrapSecret,
		NodeID: nodeID, NodeName: "ns-" + nodeID, AdvertiseAddr: addr,
		Role: string(config.RoleRPZMirror), CSRPEM: string(csr),
	}
}

func newToken(t *testing.T, mgr *Manager, maxUses int) *JoinTokenPayload {
	t.Helper()
	raw, _, err := mgr.CreateJoinToken(context.Background(), "admin", time.Hour, maxUses)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeJoinToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestHandleJoinDoesNotBurnTokenWhenCSRCannotBeSigned(t *testing.T) {
	ctx := context.Background()
	mgr, _ := newJoinTestManager(t)
	tok := newToken(t, mgr, 1)

	bad := joinRequestFor(t, mgr, "node-2", "127.0.0.1:8444", tok)
	bad.CSRPEM = "this is not a CSR"
	if _, err := mgr.HandleJoin(ctx, bad); err == nil {
		t.Fatal("expected invalid CSR to be rejected")
	}

	good := joinRequestFor(t, mgr, "node-2", "127.0.0.1:8444", tok)
	if _, err := mgr.HandleJoin(ctx, good); err != nil {
		t.Fatalf("single-use token must survive a failed attempt that never produced a node: %v", err)
	}
}

func TestHandleJoinRejectsAlreadyRegisteredNodeID(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	tok := newToken(t, mgr, 5)

	if _, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, "node-2", "10.0.0.2:8443", tok)); err != nil {
		t.Fatal(err)
	}

	// A second joiner claiming the same node_id must not overwrite the legitimate peer.
	if _, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, "node-2", "198.51.100.66:8443", tok)); err == nil {
		t.Fatal("expected duplicate node_id to be rejected")
	}
	peer, err := st.GetPeer(ctx, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	if peer.AdvertiseAddr != "10.0.0.2:8443" {
		t.Fatalf("existing peer was overwritten: advertise_addr=%q", peer.AdvertiseAddr)
	}

	// The rejected attempt must not have consumed a token use (5 uses: node-2 took one).
	for i, id := range []string{"node-3", "node-4", "node-5", "node-6"} {
		if _, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, id, "10.0.0.9:8443", tok)); err != nil {
			t.Fatalf("join %d (%s) should still have a token use left: %v", i, id, err)
		}
	}
}

func TestHandleJoinRejectsDeletedNodeIDReuse(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	tok := newToken(t, mgr, 3)
	if _, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, "node-2", "10.0.0.2:8443", tok)); err != nil {
		t.Fatal(err)
	}
	peer, _ := st.GetPeer(ctx, "node-2")
	peer.Deleted = true
	peer.UpdatedLamport += 10
	if err := st.UpsertPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, "node-2", "10.0.0.2:8443", tok)); err == nil {
		t.Fatal("a removed node must not be able to rejoin under its old node_id")
	}
}

func TestValidateAdvertiseAddr(t *testing.T) {
	good := []string{"127.0.0.1:8444", "10.1.2.3:8443", "ns2.example.net:8443", "[2001:db8::1]:8443", "node_2.lan:443"}
	bad := []string{
		"", "no-port", "10.0.0.1", ":8443", "0.0.0.0:8443", "[::]:8443", "224.0.0.1:8443",
		"10.0.0.1:0", "10.0.0.1:65536", "10.0.0.1:abc", "bad host:8443", "a/b:8443",
		"host..name:8443", "-lead.example.net:8443", "[fe80::1%eth0]:8443", "10.0.0.1:8443/path",
	}
	for _, a := range good {
		if err := validateAdvertiseAddr(a); err != nil {
			t.Errorf("validateAdvertiseAddr(%q) = %v, want nil", a, err)
		}
	}
	for _, a := range bad {
		if err := validateAdvertiseAddr(a); err == nil {
			t.Errorf("validateAdvertiseAddr(%q) = nil, want error", a)
		}
	}
}

func TestHandleJoinPinsTheIssuedCertificate(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	tok := newToken(t, mgr, 1)
	resp, err := mgr.HandleJoin(ctx, joinRequestFor(t, mgr, "node-2", "10.0.0.2:8443", tok))
	if err != nil {
		t.Fatal(err)
	}
	want, err := pki.FingerprintSHA256([]byte(resp.LeafCertPEM))
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.PinPeerCert(ctx, "node-2", "someone-else")
	if err != nil || got != want {
		t.Fatalf("the issued certificate must be pinned at join: want %q got %q err=%v", want, got, err)
	}
}
