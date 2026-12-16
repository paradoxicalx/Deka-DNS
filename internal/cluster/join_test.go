package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

var uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestJoinTokenRoundTrip(t *testing.T) {
	in := JoinTokenPayload{
		ClusterID: "c-1", SeedAddr: "10.0.0.1:8443", CASHA256: "deadbeef",
		TokenID: "t-1", BootstrapSecret: "sec-1", ExpiresAt: 9999999999,
	}
	enc, err := EncodeJoinToken(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeJoinToken(enc)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("mismatch: %+v vs %+v", out, in)
	}
}

func TestJoinTokenInvalidInputs(t *testing.T) {
	if _, err := DecodeJoinToken("not_a_token"); err == nil {
		t.Fatal("expected error for missing deka_join_ prefix")
	}
	if _, err := DecodeJoinToken("deka_join_%%%invalid-base64%%%"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if _, err := EncodeJoinToken(JoinTokenPayload{ClusterID: "c-1"}); err == nil {
		t.Fatal("expected error for incomplete JoinTokenPayload")
	}
}

func TestHandleJoinSingleUseAndStateTransfer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!")
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b1, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second)

	rawTok, _, err := mgr.CreateJoinToken(ctx, "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeJoinToken(rawTok)
	if err != nil {
		t.Fatal(err)
	}
	csr, _, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	resp, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "node-2", NodeName: "ns2", AdvertiseAddr: "127.0.0.1:8444",
		Role: string(config.RoleRPZMirror), CSRPEM: string(csr),
	})
	if err != nil {
		t.Fatalf("first HandleJoin failed: %v", err)
	}
	if resp.ClusterID != "cluster-1" || resp.JWTSecret == "" || resp.LeafCertPEM == "" {
		t.Fatalf("incomplete JoinResponse: %+v", resp)
	}

	// Second join with same single-use token must fail.
	if _, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "node-3", NodeName: "ns3", AdvertiseAddr: "127.0.0.1:8445",
		Role: string(config.RoleRPZMirror), CSRPEM: string(csr),
	}); err == nil {
		t.Fatal("expected second use of single-use join token to fail")
	}
}

func TestHandleJoinValidationAndGetters(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!")
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b1, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second)

	if mgr.SelfID() != "node-1" || mgr.ClusterID() != "cluster-1" || mgr.NodeName() != "ns1" ||
		mgr.AdvertiseAddr() != "127.0.0.1:8443" || mgr.Role() != config.RoleRPZPuller || mgr.EdgeVersion() != "" {
		t.Fatalf("unexpected manager getter values")
	}

	rawTok, _, err := mgr.CreateJoinToken(ctx, "admin", time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeJoinToken(rawTok)
	if err != nil {
		t.Fatal(err)
	}
	csr, _, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Reject reserved "bootstrap" node ID.
	if _, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "bootstrap", NodeName: "ns2", AdvertiseAddr: "127.0.0.1:8444",
		Role: string(config.RoleResolver), CSRPEM: string(csr),
	}); err == nil {
		t.Fatal("expected NodeID 'bootstrap' to be rejected")
	}

	// Reject invalid role.
	if _, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "node-2", NodeName: "ns2", AdvertiseAddr: "127.0.0.1:8444",
		Role: "superadmin", CSRPEM: string(csr),
	}); err == nil {
		t.Fatal("expected invalid role to be rejected")
	}

	// Reject wrong bootstrap secret.
	if _, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: "wrong-secret",
		NodeID: "node-2", NodeName: "ns2", AdvertiseAddr: "127.0.0.1:8444",
		Role: string(config.RoleResolver), CSRPEM: string(csr),
	}); err == nil {
		t.Fatal("expected wrong bootstrap secret to be rejected")
	}
}

func TestHandleJoinConcurrentSingleUse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!")
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b1, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second)

	rawTok, _, err := mgr.CreateJoinToken(ctx, "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeJoinToken(rawTok)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10
	type reqPair struct {
		id  string
		csr string
	}
	pairs := make([]reqPair, workers)
	for i := 0; i < workers; i++ {
		id := "node-conc-" + string(rune('a'+i))
		csr, _, err := pki.GenerateNodeCSR(id, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		pairs[i] = reqPair{id: id, csr: string(csr)}
	}

	var okCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := mgr.HandleJoin(ctx, JoinRequest{
				TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
				NodeID: pairs[idx].id, NodeName: pairs[idx].id, AdvertiseAddr: "127.0.0.1:8444",
				Role: string(config.RoleResolver), CSRPEM: pairs[idx].csr,
			})
			if err == nil {
				okCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent HandleJoin to succeed, got %d", got)
	}
}

func TestJoinClusterEndToEnd(t *testing.T) {
	ctx := context.Background()
	seedDir := filepath.Join(t.TempDir(), "seed")
	st, err := store.Open(filepath.Join(seedDir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_ = st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!")
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-1", Name: "ns1", AdvertiseAddr: "127.0.0.1:8443",
		Role: string(config.RoleRPZPuller), Status: "online", LastSeenAt: time.Now().Unix(),
		UpdatedLamport: 1, UpdatedBy: "node-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertUser(ctx, store.User{
		ID: "user-1", Username: "admin", PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$salt$hash",
		Role: "admin", UpdatedLamport: 2, UpdatedBy: "node-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: "blocklist_settings", PayloadJSON: `{"enabled":true}`, Version: 3,
		UpdatedLamport: 3, UpdatedBy: "node-1",
	}); err != nil {
		t.Fatal(err)
	}

	b1, err := pki.InitClusterCA(filepath.Join(seedDir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := pki.NewSNITLSConfig(b1, "", "")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seedAddr := ln.Addr().String()

	mgr := NewManager(st, b1, "node-1", "cluster-1", "ns1", seedAddr, config.RoleRPZPuller, 3*time.Second)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/cluster/join" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || r.TLS.ServerName != pki.BootstrapSNI {
			http.Error(w, "unexpected SNI", http.StatusForbidden)
			return
		}
		var req JoinRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := mgr.HandleJoin(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	srv.Listener = ln
	srv.TLS = tlsCfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	rawTok, _, err := mgr.CreateJoinToken(ctx, "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}

	joinDir := filepath.Join(t.TempDir(), "node2")
	nodeID, err := JoinCluster(ctx, rawTok, joinDir, "ns2", "127.0.0.1:8444", config.RoleRPZMirror)
	if err != nil {
		t.Fatalf("JoinCluster failed: %v", err)
	}
	if !uuidV4Re.MatchString(nodeID) {
		t.Fatalf("expected valid UUID v4 nodeID, got %q", nodeID)
	}

	// Verify persisted PKI bundle and permissions.
	b2, err := pki.LoadBundle(filepath.Join(joinDir, "pki"))
	if err != nil {
		t.Fatalf("LoadBundle failed: %v", err)
	}
	if b2.CASHA256 != b1.CASHA256 {
		t.Fatalf("CA fingerprint mismatch: %s vs %s", b2.CASHA256, b1.CASHA256)
	}
	for _, keyFile := range []string{"node.key", "ca.key"} {
		info, err := os.Stat(filepath.Join(joinDir, "pki", keyFile))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected %s mode 0600, got %o", keyFile, perm)
		}
	}

	// Verify persisted SQLite state.
	st2, err := store.Open(filepath.Join(joinDir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	expectedMeta := map[string]string{
		"node_id":                nodeID,
		"cluster_id":             "cluster-1",
		"jwt_secret":             "super-secret-jwt-key-32-bytes-!!",
		"node_name":              "ns2",
		"advertise_addr":         "127.0.0.1:8444",
		"node_role":              string(config.RoleRPZMirror),
		"applied_policy_version": "0",
	}
	for k, want := range expectedMeta {
		got, ok, err := st2.GetMeta(ctx, k)
		if err != nil || !ok || got != want {
			t.Fatalf("meta %q = (%q, %v, %v), want %q", k, got, ok, err, want)
		}
	}

	peers, err := st2.ListPeers(ctx, false)
	if err != nil || len(peers) != 2 {
		t.Fatalf("expected 2 peers imported, got %d (err=%v)", len(peers), err)
	}
	users, err := st2.ListUsers(ctx, false)
	if err != nil || len(users) != 1 || users[0].Username != "admin" {
		t.Fatalf("expected imported admin user, got %+v (err=%v)", users, err)
	}
	policies, err := st2.ListClusterPolicies(ctx)
	if err != nil || len(policies) != 1 || policies[0].Version != 3 {
		t.Fatalf("expected imported cluster policy, got %+v (err=%v)", policies, err)
	}
	logs, err := st2.ListAuditLogs(ctx, 10)
	if err != nil || len(logs) == 0 || logs[0].Action != "cluster.node_join" {
		t.Fatalf("expected cluster.node_join audit log imported, got %+v (err=%v)", logs, err)
	}

	// Expired token must be rejected client-side before dialing.
	expiredTok, err := EncodeJoinToken(JoinTokenPayload{
		ClusterID: "cluster-1", SeedAddr: seedAddr, CASHA256: b1.CASHA256,
		TokenID: "expired", BootstrapSecret: "sec", ExpiresAt: time.Now().Add(-time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JoinCluster(ctx, expiredTok, filepath.Join(t.TempDir(), "expired"), "ns3", "127.0.0.1:8445", config.RoleResolver); err == nil {
		t.Fatal("expected expired token to fail in JoinCluster")
	}

	// Wrong CA fingerprint must fail TLS pinning.
	badCATok, err := EncodeJoinToken(JoinTokenPayload{
		ClusterID: "cluster-1", SeedAddr: seedAddr, CASHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		TokenID: "t-bad", BootstrapSecret: "sec", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JoinCluster(ctx, badCATok, filepath.Join(t.TempDir(), "badca"), "ns4", "127.0.0.1:8446", config.RoleResolver); err == nil {
		t.Fatal("expected CA fingerprint mismatch to fail in JoinCluster")
	}
}

func TestJoinClusterRefusesAnAlreadyInitializedDataDir(t *testing.T) {
	ctx := context.Background()
	for _, marker := range []string{filepath.Join("pki", "ca.crt"), "deka-dns.db"} {
		dir := t.TempDir()
		path := filepath.Join(dir, marker)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("existing identity"), 0o600); err != nil {
			t.Fatal(err)
		}

		// The guard must fire before the token is even decoded, because contacting the seed
		// consumes the one-time token and the local files would then be overwritten.
		_, err := JoinCluster(ctx, "not-a-token", dir, "ns2", "127.0.0.1:8444", config.RoleResolver)
		if !errors.Is(err, ErrDataDirInitialized) {
			t.Fatalf("%s present: want ErrDataDirInitialized, got %v", marker, err)
		}
		got, readErr := os.ReadFile(path)
		if readErr != nil || string(got) != "existing identity" {
			t.Fatalf("%s must be left untouched: %q %v", marker, got, readErr)
		}
	}
}

func TestUpdateNodeConfigPersistsAndValidates(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "node.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "n1", "10.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "n1", Name: "old-name", AdvertiseAddr: "10.0.0.1:8443", Role: string(config.RoleRPZPuller),
		Status: "online", LastSeenAt: 100, UpdatedLamport: 1, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(st, b, "n1", "c1", "old-name", "10.0.0.1:8443", config.RoleRPZPuller, time.Second)

	// Invalid inputs must fail before mutating state.
	if _, err := mgr.UpdateNodeConfig(ctx, "bad\nname", "", ""); err == nil {
		t.Fatal("expected control character in name to be rejected")
	}
	if _, err := mgr.UpdateNodeConfig(ctx, "", config.NodeRole("invalid_role"), ""); err == nil {
		t.Fatal("expected invalid role to be rejected")
	}
	if _, err := mgr.UpdateNodeConfig(ctx, "", "", "not-host-port"); err == nil {
		t.Fatal("expected invalid advertise_addr to be rejected")
	}

	updated, err := mgr.UpdateNodeConfig(ctx, "dns-jkt-01", config.RoleResolver, "10.0.0.10:8443")
	if err != nil {
		t.Fatalf("UpdateNodeConfig failed: %v", err)
	}
	if updated.Name != "dns-jkt-01" || updated.Role != string(config.RoleResolver) || updated.AdvertiseAddr != "10.0.0.10:8443" || updated.UpdatedLamport <= 1 {
		t.Fatalf("unexpected updated peer: %+v", updated)
	}
	if mgr.NodeName() != "dns-jkt-01" || mgr.Role() != config.RoleResolver || mgr.AdvertiseAddr() != "10.0.0.10:8443" {
		t.Fatalf("manager getters not updated: name=%q role=%q adv=%q", mgr.NodeName(), mgr.Role(), mgr.AdvertiseAddr())
	}

	for k, want := range map[string]string{
		"node_name":           "dns-jkt-01",
		"node_role":           string(config.RoleResolver),
		"advertise_addr":      "10.0.0.10:8443",
		"node_config_managed": "1",
	} {
		got, ok, err := st.GetMeta(ctx, k)
		if err != nil || !ok || got != want {
			t.Fatalf("meta %q = (%q, %v, %v), want %q", k, got, ok, err, want)
		}
	}
}
