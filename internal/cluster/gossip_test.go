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
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

func TestGossipTieBreakTombstoneAndPendingSync(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)

	// Local user at lamport=5 updated by node-a; remote user at same lamport=5 updated by node-z -> node-z wins lexicographically.
	_ = st.UpsertUser(ctx, store.User{ID: "u1", Username: "ops", PasswordHash: "hA", Role: "viewer", UpdatedLamport: 5, UpdatedBy: "node-a"})
	// Local tombstone at lamport=8; remote stale non-deleted row at lamport=6 must NOT resurrect it.
	_ = st.UpsertUser(ctx, store.User{ID: "u2", Username: "old", PasswordHash: "hOld", Role: "viewer", Deleted: true, UpdatedLamport: 8, UpdatedBy: "node-a"})
	// Local applied_policy_version = 1.
	_ = st.SetMeta(ctx, "applied_policy_version", "1")

	_, err = mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:  "node-z",
		SenderLamport: 9,
		State: store.GossipState{
			Users: []store.User{
				{ID: "u1", Username: "ops", PasswordHash: "hZ", Role: "operator", UpdatedLamport: 5, UpdatedBy: "node-z"},
				{ID: "u2", Username: "old", PasswordHash: "hOld", Role: "viewer", Deleted: false, UpdatedLamport: 6, UpdatedBy: "node-z"},
			},
			Policies: []store.ClusterPolicy{
				{Key: "cluster_rpz", PayloadJSON: `{"domains":["bad.test"]}`, Version: 3, UpdatedLamport: 9, UpdatedBy: "node-z"},
			},
		},
	}, time.Unix(2000, 0))
	if err != nil {
		t.Fatalf("MergeGossip failed: %v", err)
	}

	u1, err := st.GetUserByID(ctx, "u1")
	if err != nil || u1.Role != "operator" {
		t.Fatalf("expected node-z tie-break winner (operator), got %+v err=%v", u1, err)
	}
	u2, err := st.GetUserByID(ctx, "u2")
	if err != nil || !u2.Deleted {
		t.Fatalf("expected tombstone u2 to stay deleted, got %+v err=%v", u2, err)
	}

	// Verify applied_policy_version stayed 1 while target_policy_version advanced to 3 -> pending_sync.
	appliedStr, _, _ := st.GetMeta(ctx, "applied_policy_version")
	targetVer, _ := st.MaxTargetPolicyVersion(ctx)
	if appliedStr != "1" || targetVer != 3 {
		t.Fatalf("expected applied=1 target=3, got applied=%s target=%d", appliedStr, targetVer)
	}
	if ComputePolicySyncStatus(1, targetVer) != PolicyPendingSync {
		t.Fatal("expected PolicyPendingSync")
	}
}

func TestGossipPeerMergePreservesLocalLivenessAndTombstone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)
	_ = st.SetMeta(ctx, "applied_policy_version", "2")

	// Existing peer node-b has local liveness telemetry that must NOT be clobbered by third-party gossip.
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-b", Name: "ns2", AdvertiseAddr: "10.0.0.2:8443", Role: string(config.RoleRPZMirror),
		EdgeVersion: "0.1.0", Status: "online", LastSeenAt: 1500, AppliedPolicyVersion: 2,
		UpdatedLamport: 3, UpdatedBy: "node-a",
	}); err != nil {
		t.Fatal(err)
	}
	// Existing sender peer node-c.
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-c", Name: "ns3", AdvertiseAddr: "10.0.0.3:8443", Role: string(config.RoleResolver),
		Status: "offline", LastSeenAt: 0, UpdatedLamport: 2, UpdatedBy: "node-a",
	}); err != nil {
		t.Fatal(err)
	}
	// Tombstoned peer node-dead at lamport 10.
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-dead", Name: "dead", AdvertiseAddr: "10.0.0.9:8443", Role: string(config.RoleResolver),
		Deleted: true, UpdatedLamport: 10, UpdatedBy: "node-a",
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(2000, 0)
	resp, err := mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:               "node-c",
		SenderLamport:              12,
		SenderEdgeVersion:          "0.2.0",
		SenderAppliedPolicyVersion: 4,
		State: store.GossipState{
			Peers: []store.Peer{
				{
					NodeID: "node-b", Name: "ns2-new", AdvertiseAddr: "10.0.0.22:8443", Role: string(config.RoleRPZMirror),
					EdgeVersion: "9.9.9", Status: "offline", LastSeenAt: 99999, AppliedPolicyVersion: 99,
					UpdatedLamport: 7, UpdatedBy: "node-c",
				},
				{
					NodeID: "node-d", Name: "ns4", AdvertiseAddr: "10.0.0.4:8443", Role: string(config.RoleResolver),
					EdgeVersion: "0.2.0", Status: "online", LastSeenAt: 99999, AppliedPolicyVersion: 5,
					UpdatedLamport: 8, UpdatedBy: "node-c",
				},
				{
					NodeID: "node-dead", Name: "dead-resurrect", AdvertiseAddr: "10.0.0.9:8443", Role: string(config.RoleResolver),
					Deleted: false, UpdatedLamport: 8, UpdatedBy: "node-c",
				},
			},
			AuditLogs: []store.AuditLog{
				{
					ID: "audit-1", TS: 1990, Actor: "admin", ActorRole: "admin",
					NodeID: "node-c", Action: "policy.update", Target: "cluster_rpz",
					DetailJSON: `{"v":4}`, OriginNodeID: "node-c",
				},
			},
		},
	}, now)
	if err != nil {
		t.Fatalf("MergeGossip failed: %v", err)
	}
	if resp.ReceiverNodeID != "node-a" || resp.ReceiverLamport <= 12 || resp.ReceiverAppliedPolicyVersion != 2 {
		t.Fatalf("unexpected GossipResponse metadata: %+v", resp)
	}

	pb, err := st.GetPeer(ctx, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	if pb.Name != "ns2-new" || pb.AdvertiseAddr != "10.0.0.22:8443" {
		t.Fatalf("expected LWW metadata update on node-b, got %+v", pb)
	}
	if pb.LastSeenAt != 1500 || pb.Status != "online" || pb.EdgeVersion != "0.1.0" || pb.AppliedPolicyVersion != 2 {
		t.Fatalf("local liveness on node-b was clobbered: %+v", pb)
	}

	pc, err := st.GetPeer(ctx, "node-c")
	if err != nil {
		t.Fatal(err)
	}
	if pc.Status != "online" || pc.LastSeenAt != now.Unix() || pc.EdgeVersion != "0.2.0" || pc.AppliedPolicyVersion != 4 {
		t.Fatalf("expected sender node-c heartbeat updated, got %+v", pc)
	}

	pd, err := st.GetPeer(ctx, "node-d")
	if err != nil {
		t.Fatal(err)
	}
	if pd.LastSeenAt != 0 || pd.Status != "offline" {
		t.Fatalf("newly discovered peer node-d should start offline with LastSeenAt=0, got %+v", pd)
	}

	pDead, err := st.GetPeer(ctx, "node-dead")
	if err != nil || !pDead.Deleted {
		t.Fatalf("expected peer tombstone node-dead to remain deleted, got %+v err=%v", pDead, err)
	}

	logs, err := st.ListAuditLogs(ctx, 10)
	if err != nil || len(logs) != 1 || logs[0].ID != "audit-1" {
		t.Fatalf("expected audit log merged, got %+v err=%v", logs, err)
	}
}

func TestComputePeerStatusAndPolicySyncStatus(t *testing.T) {
	mgr := NewManager(nil, nil, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)
	now := time.Unix(1000, 0)

	if got := mgr.ComputePeerStatus(store.Peer{NodeID: "node-a", LastSeenAt: 0}, now); got != "online" {
		t.Fatalf("self node should always be online, got %q", got)
	}
	if got := mgr.ComputePeerStatus(store.Peer{NodeID: "node-b", LastSeenAt: 0}, now); got != "offline" {
		t.Fatalf("never-seen peer should be offline, got %q", got)
	}
	if got := mgr.ComputePeerStatus(store.Peer{NodeID: "node-b", LastSeenAt: 970}, now); got != "online" {
		t.Fatalf("peer seen exactly 30s ago should be online, got %q", got)
	}
	if got := mgr.ComputePeerStatus(store.Peer{NodeID: "node-b", LastSeenAt: 969}, now); got != "offline" {
		t.Fatalf("peer seen 31s ago should be offline, got %q", got)
	}

	if got := ComputePolicySyncStatus(0, 0); got != PolicyInSync {
		t.Fatalf("expected in_sync for 0/0, got %q", got)
	}
	if got := ComputePolicySyncStatus(3, 3); got != PolicyInSync {
		t.Fatalf("expected in_sync for 3/3, got %q", got)
	}
	if got := ComputePolicySyncStatus(2, 5); got != PolicyPendingSync {
		t.Fatalf("expected pending_sync for 2/5, got %q", got)
	}
}

func TestRunHeartbeatOnceLiveAndDeadPeersOverMTLS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Node 1 (CA + leaf)
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	st1, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	_ = st1.SetMeta(ctx, "applied_policy_version", "1")

	// Node 2 (signed by same Cluster CA)
	csr2, key2, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &pki.Bundle{
		CACertPEM:   b1.CACertPEM,
		NodeCertPEM: cert2,
		NodeKeyPEM:  key2,
		CASHA256:    b1.CASHA256,
	}
	st2, err := store.Open(filepath.Join(dir, "n2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	_ = st2.SetMeta(ctx, "applied_policy_version", "4")
	_ = st2.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: "cluster_rpz", PayloadJSON: `{"domains":["evil.example"]}`, Version: 4, UpdatedLamport: 10, UpdatedBy: "node-2",
	})
	_ = st2.UpsertUser(ctx, store.User{
		ID: "u-ops", Username: "ops2", PasswordHash: "h2", Role: "operator", UpdatedLamport: 11, UpdatedBy: "node-2",
	})

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr2 := ln2.Addr().String()
	mgr2 := NewManager(st2, b2, "node-2", "c1", "ns2", addr2, config.RoleRPZMirror, time.Second)
	mgr2.edgeVersion = "0.5.0"

	tlsCfg2, err := pki.NewSNITLSConfig(b2, "", "")
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/internal/gossip" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		peerID, ok := pki.ExtractPeerNodeID(r.TLS)
		if !ok || peerID != "node-1" {
			http.Error(w, "mTLS peer verification failed", http.StatusForbidden)
			return
		}
		var payload GossipPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := mgr2.MergeGossip(r.Context(), payload, time.Unix(3000, 0))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	srv2.Listener = ln2
	srv2.TLS = tlsCfg2
	srv2.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv2.StartTLS()
	defer srv2.Close()

	// Closed listener address for unreachable dead peer.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	mgr1 := NewManager(st1, b1, "node-1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 500*time.Millisecond)
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-1", Name: "ns1", AdvertiseAddr: "127.0.0.1:8443", Role: string(config.RoleRPZPuller),
		Status: "online", LastSeenAt: 2990, UpdatedLamport: 1, UpdatedBy: "node-1",
	})
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-2", Name: "ns2", AdvertiseAddr: addr2, Role: string(config.RoleRPZMirror),
		Status: "offline", LastSeenAt: 0, UpdatedLamport: 2, UpdatedBy: "node-1",
	})
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-dead", Name: "ns-dead", AdvertiseAddr: deadAddr, Role: string(config.RoleResolver),
		Status: "online", LastSeenAt: 2995, UpdatedLamport: 3, UpdatedBy: "node-1",
	})

	now := time.Unix(3000, 0)
	mgr1.RunHeartbeatOnce(ctx, now)

	p2, err := st1.GetPeer(ctx, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Status != "online" || p2.LastSeenAt != now.Unix() || p2.EdgeVersion != "0.5.0" || p2.AppliedPolicyVersion != 4 {
		t.Fatalf("expected live peer node-2 online with updated telemetry, got %+v", p2)
	}

	pDead, err := st1.GetPeer(ctx, "node-dead")
	if err != nil {
		t.Fatal(err)
	}
	if pDead.Status != "offline" {
		t.Fatalf("expected unreachable peer node-dead marked offline, got %+v", pDead)
	}

	// Verify node-1 received policy & user from node-2 without auto-applying policy locally.
	targetVer, err := st1.MaxTargetPolicyVersion(ctx)
	if err != nil || targetVer != 4 {
		t.Fatalf("expected target policy version 4, got %d err=%v", targetVer, err)
	}
	appliedStr, _, _ := st1.GetMeta(ctx, "applied_policy_version")
	if appliedStr != "1" {
		t.Fatalf("applied_policy_version must stay 1 (Pending Sync), got %q", appliedStr)
	}
	if _, err := st1.GetUserByID(ctx, "u-ops"); err != nil {
		t.Fatalf("expected user u-ops synced from node-2: %v", err)
	}

	// Verify node-2 also recorded node-1 as online via MergeGossip.
	p1On2, err := st2.GetPeer(ctx, "node-1")
	if err != nil || p1On2.Status != "online" {
		t.Fatalf("expected node-2 to mark node-1 online, got %+v err=%v", p1On2, err)
	}
}

func TestStartHeartbeatCancellation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	st1, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()

	csr2, key2, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &pki.Bundle{CACertPEM: b1.CACertPEM, NodeCertPEM: cert2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}
	tlsCfg2, err := pki.NewSNITLSConfig(b2, "", "")
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(GossipResponse{ReceiverNodeID: "node-2", ReceiverLamport: 1})
	}))
	srv2.Listener = ln2
	srv2.TLS = tlsCfg2
	srv2.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv2.StartTLS()
	defer srv2.Close()

	mgr := NewManager(st1, b1, "node-1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 500*time.Millisecond)
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-2", Name: "ns2", AdvertiseAddr: ln2.Addr().String(), Role: string(config.RoleRPZMirror),
		UpdatedLamport: 1, UpdatedBy: "node-1",
	})

	// Non-positive interval returns immediately without panicking.
	mgr.StartHeartbeat(ctx, 0)
	mgr.StartHeartbeat(ctx, -time.Second)

	hbCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		mgr.StartHeartbeat(hbCtx, 25*time.Millisecond)
		close(done)
	}()

	deadline := time.After(2 * time.Second)
	for hits.Load() < 2 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("expected >= 2 heartbeat requests before cancel, got %d", hits.Load())
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("StartHeartbeat did not exit promptly after context cancellation")
	}
}

func TestRunHeartbeatOnceDoesNotClobberConcurrentInboundMerge(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	st1, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()

	csr2, key2, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &pki.Bundle{CACertPEM: b1.CACertPEM, NodeCertPEM: cert2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}
	tlsCfg2, err := pki.NewSNITLSConfig(b2, "", "")
	if err != nil {
		t.Fatal(err)
	}

	inFlight := make(chan struct{})
	release := make(chan struct{})
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-inFlight:
		default:
			close(inFlight)
		}
		<-release
		// Fail the outbound heartbeat RPC after the concurrent inbound MergeGossip has already landed.
		http.Error(w, "simulated transient error", http.StatusServiceUnavailable)
	}))
	srv2.Listener = ln2
	srv2.TLS = tlsCfg2
	srv2.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv2.StartTLS()
	defer srv2.Close()

	mgr1 := NewManager(st1, b1, "node-1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, time.Second)
	if err := st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-2", Name: "ns2", AdvertiseAddr: ln2.Addr().String(), Role: string(config.RoleRPZMirror),
		EdgeVersion: "0.1.0", Status: "online", LastSeenAt: 1000, AppliedPolicyVersion: 1,
		UpdatedLamport: 1, UpdatedBy: "node-1",
	}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		mgr1.RunHeartbeatOnce(ctx, time.Unix(1500, 0))
	}()

	// Wait until the outbound heartbeat RPC is actively in flight with the stale snapshot (LastSeenAt=1000).
	select {
	case <-inFlight:
	case <-time.After(2 * time.Second):
		close(release)
		wg.Wait()
		t.Fatal("timed out waiting for outbound heartbeat RPC")
	}

	// Simulate an inbound MergeGossip from node-2 arriving concurrently with a newer timestamp & telemetry.
	if _, err := mgr1.MergeGossip(ctx, GossipPayload{
		SenderNodeID:               "node-2",
		SenderLamport:              10,
		SenderEdgeVersion:          "0.2.0",
		SenderAppliedPolicyVersion: 5,
	}, time.Unix(2000, 0)); err != nil {
		close(release)
		wg.Wait()
		t.Fatalf("inbound MergeGossip failed: %v", err)
	}

	close(release)
	wg.Wait()

	p2, err := st1.GetPeer(ctx, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Status != "online" || p2.LastSeenAt != 2000 || p2.EdgeVersion != "0.2.0" || p2.AppliedPolicyVersion != 5 {
		t.Fatalf("stale outbound markPeerOffline clobbered newer inbound MergeGossip state: %+v", p2)
	}
}

func TestGossipUserUsernameCollisionAcrossUUIDs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)

	// Local users: "alice" (lower Lamport, will lose to incoming) and "bob" (higher Lamport, will win over incoming).
	if err := st.UpsertUser(ctx, store.User{
		ID: "u-alice-old", Username: "alice", PasswordHash: "hOld", Role: "viewer",
		UpdatedLamport: 5, UpdatedBy: "node-a",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertUser(ctx, store.User{
		ID: "u-bob-win", Username: "bob", PasswordHash: "hBobWin", Role: "operator",
		UpdatedLamport: 10, UpdatedBy: "node-a",
	}); err != nil {
		t.Fatal(err)
	}

	_, err = mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:  "node-b",
		SenderLamport: 12,
		State: store.GossipState{
			Users: []store.User{
				{
					ID: "u-alice-new", Username: "alice", PasswordHash: "hNew", Role: "admin",
					UpdatedLamport: 8, UpdatedBy: "node-b",
				},
				{
					ID: "u-bob-lose", Username: "bob", PasswordHash: "hBobLose", Role: "viewer",
					UpdatedLamport: 6, UpdatedBy: "node-b",
				},
			},
			Policies: []store.ClusterPolicy{
				{
					Key: "cluster_rpz", PayloadJSON: `{"domains":["converged.test"]}`, Version: 7,
					UpdatedLamport: 12, UpdatedBy: "node-b",
				},
			},
		},
	}, time.Unix(2000, 0))
	if err != nil {
		t.Fatalf("MergeGossip failed on username collision: %v", err)
	}

	// Incoming winner for "alice" is active, and superseded UUID is tombstoned & disambiguated.
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil || alice.ID != "u-alice-new" || alice.Role != "admin" || alice.Deleted {
		t.Fatalf("expected u-alice-new to hold username alice, got %+v err=%v", alice, err)
	}
	aliceOld, err := st.GetUserByID(ctx, "u-alice-old")
	if err != nil || !aliceOld.Deleted || aliceOld.Username != "alice__superseded_u-alice-old" {
		t.Fatalf("expected u-alice-old tombstoned & disambiguated, got %+v err=%v", aliceOld, err)
	}

	// Local winner for "bob" stayed intact and losing UUID was skipped.
	bob, err := st.GetUserByUsername(ctx, "bob")
	if err != nil || bob.ID != "u-bob-win" || bob.Role != "operator" || bob.Deleted {
		t.Fatalf("expected u-bob-win to remain owner of bob, got %+v err=%v", bob, err)
	}
	if _, err := st.GetUserByID(ctx, "u-bob-lose"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected losing u-bob-lose not to be inserted, got err=%v", err)
	}

	// Policy merge still completed despite username collisions in the same gossip payload.
	pol, err := st.GetClusterPolicy(ctx, "cluster_rpz")
	if err != nil || pol.Version != 7 {
		t.Fatalf("expected cluster_rpz v7 merged after user merge, got %+v err=%v", pol, err)
	}
}

func TestRunHeartbeatOnceStandaloneDoesNotIncrementLamport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 500*time.Millisecond)

	// Self peer, a deleted peer, and a peer with blank advertise_addr must all be skipped.
	_ = st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-1", Name: "ns1", AdvertiseAddr: "127.0.0.1:8443", Role: string(config.RoleRPZPuller),
		Status: "online", LastSeenAt: 100, UpdatedLamport: 1, UpdatedBy: "node-1",
	})
	_ = st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-deleted", Name: "ns-del", AdvertiseAddr: "127.0.0.1:9999", Role: string(config.RoleResolver),
		Deleted: true, UpdatedLamport: 2, UpdatedBy: "node-1",
	})
	_ = st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-noaddr", Name: "ns-noaddr", AdvertiseAddr: "   ", Role: string(config.RoleResolver),
		UpdatedLamport: 3, UpdatedBy: "node-1",
	})
	_ = st.SetMeta(ctx, "lamport_clock", "7")

	mgr.RunHeartbeatOnce(ctx, time.Unix(2000, 0))

	got, ok, err := st.GetMeta(ctx, "lamport_clock")
	if err != nil || !ok || got != "7" {
		t.Fatalf("expected standalone RunHeartbeatOnce not to increment lamport_clock (want 7), got %q ok=%v err=%v", got, ok, err)
	}
}

func TestRunHeartbeatOnceRejectsEmptyOrMismatchedReceiverNodeID(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	st1, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()

	startMockPeer := func(nodeID, respReceiverID string) string {
		csr, key, err := pki.GenerateNodeCSR(nodeID, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		cert, err := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		b := &pki.Bundle{CACertPEM: b1.CACertPEM, NodeCertPEM: cert, NodeKeyPEM: key, CASHA256: b1.CASHA256}
		tlsCfg, err := pki.NewSNITLSConfig(b, "", "")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GossipResponse{
				ReceiverNodeID:  respReceiverID,
				ReceiverLamport: 99,
				State: store.GossipState{
					Policies: []store.ClusterPolicy{
						{Key: "rogue_policy", PayloadJSON: `{"ok":false}`, Version: 1, UpdatedLamport: 99, UpdatedBy: nodeID},
					},
				},
			})
		}))
		srv.Listener = ln
		srv.TLS = tlsCfg
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return ln.Addr().String()
	}

	addrEmpty := startMockPeer("node-empty", "")
	addrWrong := startMockPeer("node-wrong", "someone-else")

	mgr := NewManager(st1, b1, "node-1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 500*time.Millisecond)
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-empty", Name: "ns-empty", AdvertiseAddr: addrEmpty, Role: string(config.RoleRPZMirror),
		Status: "online", LastSeenAt: 1000, UpdatedLamport: 1, UpdatedBy: "node-1",
	})
	_ = st1.UpsertPeer(ctx, store.Peer{
		NodeID: "node-wrong", Name: "ns-wrong", AdvertiseAddr: addrWrong, Role: string(config.RoleRPZMirror),
		Status: "online", LastSeenAt: 1000, UpdatedLamport: 1, UpdatedBy: "node-1",
	})

	mgr.RunHeartbeatOnce(ctx, time.Unix(2000, 0))

	for _, id := range []string{"node-empty", "node-wrong"} {
		p, err := st1.GetPeer(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Status != "offline" {
			t.Fatalf("expected peer %s with invalid receiver_node_id to be marked offline, got %+v", id, p)
		}
	}
	if _, err := st1.GetClusterPolicy(ctx, "rogue_policy"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected rogue_policy from unverified receiver_node_id not to be merged, got err=%v", err)
	}
}

func TestMergeGossipSkipsHeartbeatForDeletedSenderPeer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)

	_ = st.UpsertPeer(ctx, store.Peer{
		NodeID: "node-dead", Name: "dead", AdvertiseAddr: "10.0.0.9:8443", Role: string(config.RoleResolver),
		Status: "offline", LastSeenAt: 500, EdgeVersion: "0.1.0", AppliedPolicyVersion: 1,
		Deleted: true, UpdatedLamport: 10, UpdatedBy: "node-a",
	})

	_, err = mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:               "node-dead",
		SenderLamport:              12,
		SenderEdgeVersion:          "9.9.9",
		SenderAppliedPolicyVersion: 42,
	}, time.Unix(2000, 0))
	if err != nil {
		t.Fatalf("MergeGossip failed: %v", err)
	}

	p, err := st.GetPeer(ctx, "node-dead")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Deleted || p.Status != "offline" || p.LastSeenAt != 500 || p.EdgeVersion != "0.1.0" || p.AppliedPolicyVersion != 1 {
		t.Fatalf("expected deleted sender peer heartbeat to be skipped, got %+v", p)
	}
}

func TestComputePeerStatusEmptySelfID(t *testing.T) {
	mgr := &Manager{selfID: ""}
	if got := mgr.ComputePeerStatus(store.Peer{NodeID: "", LastSeenAt: 0}, time.Unix(1000, 0)); got != "offline" {
		t.Fatalf("expected empty selfID not to match empty peer NodeID as online, got %q", got)
	}
}

// A logout on one node bumps the user's token epoch without touching the LWW clock. When another
// node's row for that user has the newer clock (so it wins LWW) or an older one (so it loses),
// the highest epoch must still survive, and the password written by the winner must not change.
func TestGossipNeverLowersTheTokenEpochWhateverLWWDecides(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)

	_ = st.UpsertUser(ctx, store.User{ID: "u1", Username: "ops", PasswordHash: "hLocal", Role: "viewer", UpdatedLamport: 5, UpdatedBy: "node-a", TokenEpoch: 1})
	_ = st.UpsertUser(ctx, store.User{ID: "u2", Username: "dev", PasswordHash: "hLocal2", Role: "viewer", UpdatedLamport: 5, UpdatedBy: "node-a", TokenEpoch: 2})

	_, err = mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:  "node-z",
		SenderLamport: 9,
		State: store.GossipState{Users: []store.User{
			// Older clock (loses LWW) but a higher epoch: only the epoch may change.
			{ID: "u1", Username: "ops", PasswordHash: "hStale", Role: "admin", UpdatedLamport: 3, UpdatedBy: "node-z", TokenEpoch: 4},
			// Newer clock (wins LWW) but a lower epoch: the row is taken, the epoch is not lowered.
			{ID: "u2", Username: "dev", PasswordHash: "hNew", Role: "operator", UpdatedLamport: 8, UpdatedBy: "node-z", TokenEpoch: 0},
		}},
	}, time.Unix(2000, 0))
	if err != nil {
		t.Fatalf("MergeGossip failed: %v", err)
	}

	u1, _ := st.GetUserByID(ctx, "u1")
	if u1.TokenEpoch != 4 || u1.PasswordHash != "hLocal" || u1.Role != "viewer" || u1.UpdatedLamport != 5 {
		t.Fatalf("a losing row may only raise the epoch: %+v", u1)
	}
	u2, _ := st.GetUserByID(ctx, "u2")
	if u2.TokenEpoch != 2 || u2.PasswordHash != "hNew" || u2.Role != "operator" {
		t.Fatalf("a winning row must apply without lowering the epoch: %+v", u2)
	}
}
