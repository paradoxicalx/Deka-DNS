package syncer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/blockpage"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/telemetry"
	"github.com/klauspost/compress/zstd"
	"github.com/miekg/dns"
)

type mockEdgeIPC struct {
	sockPath string
	ln       net.Listener

	mu         sync.Mutex
	reloadPath []string
	failErr    string
}

func startMockEdgeIPC(t *testing.T, failErr string) *mockEdgeIPC {
	t.Helper()
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "edge.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock edge socket: %v", err)
	}

	m := &mockEdgeIPC{
		sockPath: sockPath,
		ln:       ln,
		failErr:  failErr,
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handleConn(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
	})
	return m
}

func (m *mockEdgeIPC) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}
	var req struct {
		Cmd  string `json:"cmd"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		_, _ = conn.Write([]byte(`{"ok":false,"error":"bad request"}` + "\n"))
		return
	}

	m.mu.Lock()
	failErr := m.failErr
	if req.Cmd == "RELOAD_SNAPSHOT" && failErr == "" {
		m.reloadPath = append(m.reloadPath, req.Path)
	}
	m.mu.Unlock()

	if failErr != "" {
		resp, _ := json.Marshal(map[string]any{
			"ok":    false,
			"error": failErr,
		})
		_, _ = conn.Write(append(resp, '\n'))
		return
	}

	resp, _ := json.Marshal(map[string]any{
		"ok":               true,
		"snapshot_version": 1,
		"komdigi_serial":   2026120501,
		"rpz_domain_count": 2,
		"reload_ms":        1,
	})
	_, _ = conn.Write(append(resp, '\n'))
}

func (m *mockEdgeIPC) reloads() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.reloadPath))
	copy(out, m.reloadPath)
	return out
}

func (m *mockEdgeIPC) setFailErr(errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failErr = errMsg
}

// putLegacyKomdigi stores the single-source komdigi_config policy that earlier versions used, so
// tests that predate multiple sources keep exercising the upgrade path.
func putLegacyKomdigi(t *testing.T, st *store.Store, cfg rpz.KomdigiConfig) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(context.Background(), store.ClusterPolicy{
		Key: KeyKomdigiConfig, PayloadJSON: string(raw), Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
}

func buildTestRPZBundle(t *testing.T, serial uint32, domains []string) ([]byte, string) {
	t.Helper()
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "# deka-rpz v1 serial=%d\n", serial)
	for _, d := range domains {
		raw.WriteString(d)
		raw.WriteByte('\n')
	}

	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	compressed := enc.EncodeAll(raw.Bytes(), nil)
	_ = enc.Close()

	sum := sha256.Sum256(compressed)
	return compressed, hex.EncodeToString(sum[:])
}

func newTestNode(t *testing.T, nodeID string, role config.NodeRole) (string, *store.Store, *pki.Bundle, *cluster.Manager) {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bundle, err := pki.InitClusterCA(filepath.Join(dataDir, "pki"), "cluster-test", nodeID, "127.0.0.1")
	if err != nil {
		t.Fatalf("init cluster CA: %v", err)
	}

	ctx := context.Background()
	if err := st.SetMeta(ctx, "node_id", nodeID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "applied_policy_version", "0"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        nodeID,
		Name:          nodeID,
		AdvertiseAddr: "127.0.0.1:8443",
		Role:          string(role),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	mgr := cluster.NewManager(st, bundle, nodeID, "cluster-test", nodeID, "127.0.0.1:8443", role, 3*time.Second)
	return dataDir, st, bundle, mgr
}

func TestApplyLocalNowPendingSyncToInSync(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleRPZPuller)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120501, []string{"judi.test", "phish.test"})
	if _, err := komdigi.ApplyMirroredBundle(ctx, rpz.DefaultKomdigiZone, 2026120501, bundleSHA, "ns1", bytes.NewReader(bundleBytes)); err != nil {
		t.Fatalf("seed RPZ bundle: %v", err)
	}

	bp, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatalf("new blockpage server: %v", err)
	}

	// Simulate policy writes advancing target_policy_version to 3 while applied_policy_version remains 0.
	policies := []store.ClusterPolicy{
		{
			Key:            KeyRRL,
			PayloadJSON:    `{"enabled":true,"per_ip_qps":100,"per_prefix_qps":1000,"burst":50,"slip_ratio":2,"ipv4_prefix_len":24,"ipv6_prefix_len":56}`,
			Version:        1,
			UpdatedLamport: 1,
			UpdatedBy:      "ns1",
		},
		{
			Key:            KeySubnetPolicies,
			PayloadJSON:    `[{"cidr":"192.168.88.0/24","group_name":"pppoe","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"block_page_redirect","whitelist_domains":[]}]`,
			Version:        2,
			UpdatedLamport: 2,
			UpdatedBy:      "ns1",
		},
		{
			Key:            KeyBlockPageConfig,
			PayloadJSON:    `{"enabled":true,"brand_name":"DekaISP Updated","title":"Blocked","message":"Situs diblokir","https_mode":"fast_close","default_block_ipv4":"103.180.196.169","block_ttl":90}`,
			Version:        3,
			UpdatedLamport: 3,
			UpdatedBy:      "ns1",
		},
	}
	for _, p := range policies {
		if err := st.UpsertClusterPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	putLegacyKomdigi(t, st, rpz.KomdigiConfig{Enabled: true, Zone: rpz.DefaultKomdigiZone, PrimaryServers: []string{"127.0.0.1:1"}, Mode: rpz.ModeDirectPull})

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, bp, 2*time.Second)

	diffBefore, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatalf("PolicyDiff before sync: %v", err)
	}
	if diffBefore.AppliedVersion != 0 || diffBefore.TargetVersion != 3 || diffBefore.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("unexpected PolicyDiff before sync: %+v", diffBefore)
	}

	res, err := coord.ApplyLocalNow(ctx, "operator1")
	if err != nil {
		t.Fatalf("ApplyLocalNow failed: %v", err)
	}
	if res.Status != "ok" || res.AppliedVersion != 3 || res.KomdigiSerial != 2026120501 || res.RPZDomainCount != 2 {
		t.Fatalf("unexpected SyncNodeResult: %+v", res)
	}

	// Verify active-edge.bin written with FlagZstd, version 3, and serial 2026120501.
	snapPath := filepath.Join(dataDir, "snapshots", "active-edge.bin")
	f, err := os.Open(snapPath)
	if err != nil {
		t.Fatalf("open active-edge.bin: %v", err)
	}
	hdr, err := edge.ReadSnapshotHeader(f)
	_ = f.Close()
	if err != nil {
		t.Fatalf("read snapshot header: %v", err)
	}
	if hdr.Flags&edge.FlagZstd == 0 || hdr.SnapshotVersion != 3 || hdr.KomdigiSerial != 2026120501 {
		t.Fatalf("unexpected snapshot header: %+v", hdr)
	}

	// Verify mock deka-edge received RELOAD_SNAPSHOT with snapPath.
	reloads := mockIPC.reloads()
	if len(reloads) != 1 || reloads[0] != snapPath {
		t.Fatalf("expected 1 RELOAD_SNAPSHOT for %q, got %v", snapPath, reloads)
	}

	// Verify blockpage updated live.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://judi.test/", nil)
	bp.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "DekaISP Updated") {
		t.Fatalf("expected updated brand name in block page, got %s", rec.Body.String())
	}

	// Verify applied_policy_version and self peer heartbeat updated, now in_sync.
	diffAfter, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatalf("PolicyDiff after sync: %v", err)
	}
	if diffAfter.AppliedVersion != 3 || diffAfter.TargetVersion != 3 || diffAfter.SyncStatus != cluster.PolicyInSync {
		t.Fatalf("unexpected PolicyDiff after sync: %+v", diffAfter)
	}

	peer, err := st.GetPeer(ctx, "ns1")
	if err != nil {
		t.Fatal(err)
	}
	if peer.AppliedPolicyVersion != 3 {
		t.Fatalf("expected peer AppliedPolicyVersion=3, got %d", peer.AppliedPolicyVersion)
	}

	logs, err := st.ListAuditLogs(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for _, l := range logs {
		if l.Action == "policy.sync_now" && l.Actor == "operator1" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected policy.sync_now audit log, got %+v", logs)
	}
}

func TestApplyLocalNowFailedReloadPreservesPendingSync(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns2", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "snapshot verify failed")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns2", st)

	bp, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyBlockPageConfig,
		PayloadJSON:    `{"enabled":true,"brand_name":"ShouldNotApply","https_mode":"disabled"}`,
		Version:        4,
		UpdatedLamport: 4,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, bp, 2*time.Second)
	res, err := coord.ApplyLocalNow(ctx, "admin")
	if err == nil {
		t.Fatal("expected ApplyLocalNow error when RELOAD_SNAPSHOT fails")
	}
	if res.Status != "failed" || res.Error == "" {
		t.Fatalf("expected failed SyncNodeResult, got %+v", res)
	}

	diff, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff.AppliedVersion != 0 || diff.TargetVersion != 4 || diff.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("applied_policy_version must stay 0 (pending_sync) on failure, got %+v", diff)
	}

	// Blockpage must remain unchanged.
	rec := httptest.NewRecorder()
	bp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://blocked.test/", nil))
	if strings.Contains(rec.Body.String(), "ShouldNotApply") {
		t.Fatal("blockpage config mutated despite failed RELOAD_SNAPSHOT")
	}
}

func TestPullKomdigiOrMirrorClusterMirror(t *testing.T) {
	ctx := context.Background()
	mirrorDir, st, _, mgr := newTestNode(t, "ns2", config.RoleRPZMirror)

	// Create shared Cluster CA + signed certs for puller ("ns1") and mirror ("ns2").
	caDir := t.TempDir()
	caBundle, err := pki.InitClusterCA(caDir, "cluster-rpz", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCSR, mirrorKey, err := pki.GenerateNodeCSR("ns2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCert, err := pki.SignNodeCSR(caBundle.CACertPEM, caBundle.CAKeyPEM, mirrorCSR, "ns2")
	if err != nil {
		t.Fatal(err)
	}
	mirrorBundle := &pki.Bundle{
		CACertPEM:   caBundle.CACertPEM,
		NodeCertPEM: mirrorCert,
		NodeKeyPEM:  mirrorKey,
		CASHA256:    caBundle.CASHA256,
	}

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120555, []string{"kasino.test", "slot.test"})

	var headerMu sync.Mutex
	serveSHA := bundleSHA

	pullerTLS, err := pki.NewSNITLSConfig(caBundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pullerSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/internal/rpz/bundle" {
			http.NotFound(w, r)
			return
		}
		if peerID, ok := pki.ExtractPeerNodeID(r.TLS); !ok || peerID != "ns2" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		headerMu.Lock()
		sha := serveSHA
		headerMu.Unlock()
		w.Header().Set("Content-Type", "application/zstd")
		w.Header().Set("X-Deka-RPZ-SHA256", sha)
		w.Header().Set("X-Deka-RPZ-Serial", "2026120555")
		_, _ = w.Write(bundleBytes)
	}))
	pullerSrv.TLS = pullerTLS
	pullerSrv.StartTLS()
	defer pullerSrv.Close()

	pullerAddr := strings.TrimPrefix(pullerSrv.URL, "https://")
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        "ns1",
		Name:          "ns1",
		AdvertiseAddr: pullerAddr,
		Role:          string(config.RoleRPZPuller),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(mirrorDir, "ns2", st)
	putLegacyKomdigi(t, st, rpz.KomdigiConfig{Enabled: true, Zone: rpz.DefaultKomdigiZone, Mode: rpz.ModeClusterMirror})
	coord := NewCoordinator(mirrorDir, st, mgr, mirrorBundle, edgeClient, komdigi, nil, 2*time.Second)

	// 1. Valid mirror pull downloads bundle, validates SHA-256, and triggers RELOAD_SNAPSHOT.
	res, err := coord.PullKomdigiOrMirror(ctx, "admin")
	if err != nil {
		t.Fatalf("PullKomdigiOrMirror valid failed: %v", err)
	}
	if res.Serial != 2026120555 || res.DomainCount != 2 || res.BundleSHA256 != bundleSHA {
		t.Fatalf("unexpected mirror SyncResult: %+v", res)
	}
	if len(mockIPC.reloads()) != 1 {
		t.Fatalf("expected 1 RELOAD_SNAPSHOT after mirror pull, got %d", len(mockIPC.reloads()))
	}

	// 2. Tampered SHA-256 header must be rejected without touching existing bundle or reloading.
	headerMu.Lock()
	serveSHA = strings.Repeat("0", 64)
	headerMu.Unlock()

	if _, err := coord.PullKomdigiOrMirror(ctx, "admin"); err == nil {
		t.Fatal("expected error on tampered X-Deka-RPZ-SHA256")
	}
	if len(mockIPC.reloads()) != 1 {
		t.Fatalf("expected RELOAD_SNAPSHOT count to remain 1 on tampered bundle, got %d", len(mockIPC.reloads()))
	}
	domains, serial, err := komdigi.LoadDomains(rpz.DefaultKomdigiZone)
	if err != nil || serial != 2026120555 || len(domains) != 2 {
		t.Fatalf("existing RPZ bundle corrupted after tampered mirror: domains=%v serial=%d err=%v", domains, serial, err)
	}
	mirrorState, err := st.GetKomdigiSyncState(ctx, rpz.DefaultKomdigiZone)
	if err != nil || mirrorState.SOASerial != 2026120555 || mirrorState.LastError == "" {
		t.Fatalf("expected preserved SOASerial=2026120555 and non-empty LastError after tampered mirror, got %+v err=%v", mirrorState, err)
	}
}

func TestPullKomdigiOrMirrorDirectPull(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleRPZPuller)

	// In-process mock AXFR/SOA server.
	mux := dns.NewServeMux()
	zoneFQDN := dns.Fqdn(rpz.DefaultKomdigiZone)
	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:      "ns1.komdigi.test.",
		Mbox:    "noc.komdigi.test.",
		Serial:  2026120599,
		Refresh: 300,
		Retry:   60,
		Expire:  86400,
		Minttl:  60,
	}
	mux.HandleFunc(zoneFQDN, func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}
		if r.Question[0].Qtype == dns.TypeAXFR {
			ch := make(chan *dns.Envelope, 1)
			ch <- &dns.Envelope{RR: []dns.RR{
				soa,
				&dns.CNAME{Hdr: dns.RR_Header{Name: "bad.test." + zoneFQDN, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "."},
				soa,
			}}
			close(ch)
			tr := &dns.Transfer{}
			_ = tr.Out(w, r, ch)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true
		resp.Answer = []dns.RR{soa}
		_ = w.WriteMsg(resp)
	})

	var (
		pc   net.PacketConn
		ln   net.Listener
		addr string
	)
	for attempt := 0; attempt < 10; attempt++ {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = ln.Addr().String()
		pc, err = net.ListenPacket("udp", addr)
		if err == nil {
			break
		}
		_ = ln.Close()
		ln = nil
	}
	if ln == nil || pc == nil {
		t.Fatal("failed to allocate matching UDP/TCP loopback port")
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux}
	tcpSrv := &dns.Server{Listener: ln, Handler: mux}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})

	cfgJSON, _ := json.Marshal(rpz.KomdigiConfig{
		Enabled:        true,
		Zone:           rpz.DefaultKomdigiZone,
		PrimaryServers: []string{addr},
		Mode:           rpz.ModeDirectPull,
	})
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyKomdigiConfig,
		PayloadJSON:    string(cfgJSON),
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)
	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)

	res, err := coord.PullKomdigiOrMirror(ctx, "admin")
	if err != nil {
		t.Fatalf("PullKomdigiOrMirror direct_pull failed: %v", err)
	}
	if res.Serial != 2026120599 || res.DomainCount != 1 || !res.Changed {
		t.Fatalf("unexpected direct_pull result: %+v", res)
	}
	if len(mockIPC.reloads()) != 1 {
		t.Fatalf("expected 1 RELOAD_SNAPSHOT after direct_pull, got %d", len(mockIPC.reloads()))
	}
}

func TestApplyLocalNowConcurrentAndCorruptPolicy(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWhitelist,
		PayloadJSON:    `["safe.deka.net.id","trusted.example"]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyCustomBlocklist,
		PayloadJSON:    `[{"domain":"bad.local","action":"nx_domain"}]`,
		Version:        2,
		UpdatedLamport: 2,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := coord.ApplyLocalNow(ctx, "admin")
			if err != nil {
				errs <- err
				return
			}
			if res.AppliedVersion != 2 || res.Status != "ok" {
				errs <- fmt.Errorf("unexpected result: %+v", res)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ApplyLocalNow error: %v", err)
	}
	if len(mockIPC.reloads()) != workers {
		t.Fatalf("expected %d serialized reloads, got %d", workers, len(mockIPC.reloads()))
	}

	// Corrupt policy JSON must fail cleanly without advancing applied_policy_version.
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyLocalOverrides,
		PayloadJSON:    `{corrupt`,
		Version:        3,
		UpdatedLamport: 3,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	res, err := coord.ApplyLocalNow(ctx, "admin")
	if err == nil || res.Status != "failed" {
		t.Fatalf("expected error on corrupt policy JSON, got res=%+v err=%v", res, err)
	}
	diff, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff.AppliedVersion != 2 || diff.TargetVersion != 3 || diff.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("expected AppliedVersion=2 TargetVersion=3 pending_sync, got %+v", diff)
	}
}

func TestApplyLocalNowAllCanonicalKeysAndInvalidBlockPage(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)
	bp, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	allPolicies := []store.ClusterPolicy{
		{Key: KeyRRL, PayloadJSON: `{"enabled":true,"per_ip_qps":50}`, Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1"},
		{Key: KeyReverseZones, PayloadJSON: `[{"zone":"196.180.103.in-addr.arpa.","ttl":3600,"soa":{"mname":"ns.deka.net.id.","rname":"noc.deka.net.id.","serial":1,"refresh":3600,"retry":600,"expire":604800,"minimum":300},"ns_records":["ns.deka.net.id."],"glue":[],"overrides":{}}]`, Version: 2, UpdatedLamport: 2, UpdatedBy: "ns1"},
		{Key: KeySubnetPolicies, PayloadJSON: `[{"cidr":"10.0.0.0/8","group_name":"lan","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"nx_domain","whitelist_domains":[]}]`, Version: 3, UpdatedLamport: 3, UpdatedBy: "ns1"},
		{Key: KeyLocalOverrides, PayloadJSON: `[{"name":"portal.local.","ttl":60,"a":["10.0.0.1"],"aaaa":[],"txt":[]}]`, Version: 4, UpdatedLamport: 4, UpdatedBy: "ns1"},
		{Key: KeyWhitelist, PayloadJSON: `["allowed.test"]`, Version: 5, UpdatedLamport: 5, UpdatedBy: "ns1"},
		{Key: KeyCustomBlocklist, PayloadJSON: `[{"domain":"blocked.test","action":"no_data"}]`, Version: 6, UpdatedLamport: 6, UpdatedBy: "ns1"},
		{Key: KeyKomdigiConfig, PayloadJSON: `{"enabled":false,"zone":"trustpositifkominfo","mode":"cluster_mirror"}`, Version: 7, UpdatedLamport: 7, UpdatedBy: "ns1"},
		{Key: KeyBlockPageConfig, PayloadJSON: `{"enabled":true,"brand_name":"DekaNet","https_mode":"disabled","default_block_ipv4":"103.180.196.169","block_ttl":120}`, Version: 8, UpdatedLamport: 8, UpdatedBy: "ns1"},
		{Key: KeyUnboundConfig, PayloadJSON: `{"num_threads":4,"msg_cache_size_mb":64}`, Version: 9, UpdatedLamport: 9, UpdatedBy: "ns1"},
	}
	for _, p := range allPolicies {
		if err := st.UpsertClusterPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, bp, 2*time.Second)
	res, err := coord.ApplyLocalNow(ctx, "admin")
	if err != nil {
		t.Fatalf("ApplyLocalNow with all 9 keys failed: %v", err)
	}
	if res.AppliedVersion != 9 || res.Status != "ok" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Invalid blockpage template must abort before touching applied_policy_version or calling RELOAD_SNAPSHOT.
	reloadsBefore := len(mockIPC.reloads())
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyBlockPageConfig,
		PayloadJSON:    `{"enabled":true,"custom_html":"{{.InvalidField}}","https_mode":"disabled"}`,
		Version:        10,
		UpdatedLamport: 10,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	failRes, err := coord.ApplyLocalNow(ctx, "admin")
	if err == nil || failRes.Status != "failed" {
		t.Fatalf("expected error on invalid blockpage template, got res=%+v err=%v", failRes, err)
	}
	if len(mockIPC.reloads()) != reloadsBefore {
		t.Fatalf("RELOAD_SNAPSHOT must not be called when blockpage validation fails")
	}
	diff, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff.AppliedVersion != 9 || diff.TargetVersion != 10 || diff.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("expected AppliedVersion=9 TargetVersion=10 pending_sync, got %+v", diff)
	}
}

func TestPullKomdigiOrMirrorPreservesPendingSyncOnResolver(t *testing.T) {
	ctx := context.Background()
	resolverDir, st, _, mgr := newTestNode(t, "ns3", config.RoleResolver)

	caDir := t.TempDir()
	caBundle, err := pki.InitClusterCA(caDir, "cluster-rpz", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	resCSR, resKey, err := pki.GenerateNodeCSR("ns3", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	resCert, err := pki.SignNodeCSR(caBundle.CACertPEM, caBundle.CAKeyPEM, resCSR, "ns3")
	if err != nil {
		t.Fatal(err)
	}
	resBundle := &pki.Bundle{
		CACertPEM:   caBundle.CACertPEM,
		NodeCertPEM: resCert,
		NodeKeyPEM:  resKey,
		CASHA256:    caBundle.CASHA256,
	}

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120601, []string{"mirrored.test"})
	pullerTLS, err := pki.NewSNITLSConfig(caBundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pullerSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Deka-RPZ-SHA256", bundleSHA)
		w.Header().Set("X-Deka-RPZ-Serial", "2026120601")
		_, _ = w.Write(bundleBytes)
	}))
	pullerSrv.TLS = pullerTLS
	pullerSrv.StartTLS()
	defer pullerSrv.Close()

	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        "ns1",
		Name:          "ns1",
		AdvertiseAddr: strings.TrimPrefix(pullerSrv.URL, "https://"),
		Role:          string(config.RoleRPZPuller),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	// Resolver has cluster_mirror configured and pending policy version 5 (applied stays 0).
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyKomdigiConfig,
		PayloadJSON:    `{"enabled":true,"zone":"trustpositifkominfo","mode":"cluster_mirror"}`,
		Version:        5,
		UpdatedLamport: 5,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(resolverDir, "ns3", st)
	coord := NewCoordinator(resolverDir, st, mgr, resBundle, edgeClient, komdigi, nil, 2*time.Second)

	res, err := coord.PullKomdigiOrMirror(ctx, "poller")
	if err != nil {
		t.Fatalf("PullKomdigiOrMirror resolver mirror failed: %v", err)
	}
	if res.Serial != 2026120601 || res.DomainCount != 1 {
		t.Fatalf("unexpected resolver mirror result: %+v", res)
	}
	if len(mockIPC.reloads()) != 1 {
		t.Fatalf("expected 1 RELOAD_SNAPSHOT, got %d", len(mockIPC.reloads()))
	}

	// Pending Sync invariant: applied_policy_version MUST remain 0!
	diff, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff.AppliedVersion != 0 || diff.TargetVersion != 5 || diff.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("PullKomdigiOrMirror must NOT silently clear pending_sync, got %+v", diff)
	}
}

func decodeSnapshotFile(t *testing.T, path string) (edge.SnapshotHeader, edge.SnapshotMeta, []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read snapshot %q: %v", path, err)
	}
	hdr, err := edge.ReadSnapshotHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("read snapshot header: %v", err)
	}
	payload := raw[edge.HeaderLen:]
	if hdr.Flags&edge.FlagZstd != 0 {
		dec, err := zstd.NewReader(nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, err = dec.DecodeAll(payload, nil)
		dec.Close()
		if err != nil {
			t.Fatalf("decompress snapshot payload: %v", err)
		}
	}
	if len(payload) < 8 {
		t.Fatalf("snapshot payload too short: %d", len(payload))
	}
	metaLen := binary.BigEndian.Uint32(payload[0:4])
	var meta edge.SnapshotMeta
	if err := json.Unmarshal(payload[4:4+metaLen], &meta); err != nil {
		t.Fatalf("unmarshal snapshot meta: %v", err)
	}
	rpzOffset := 4 + int(metaLen)
	rpzCount := int(binary.BigEndian.Uint32(payload[rpzOffset : rpzOffset+4]))
	rawLines := strings.TrimSuffix(string(payload[rpzOffset+4:]), "\n")
	var domains []string
	if rawLines != "" {
		domains = strings.Split(rawLines, "\n")
	}
	if len(domains) != rpzCount {
		t.Fatalf("rpz count mismatch: header=%d lines=%d", rpzCount, len(domains))
	}
	return hdr, meta, domains
}

func TestPullKomdigiOrMirrorDoesNotApplyPendingPoliciesToEdge(t *testing.T) {
	ctx := context.Background()
	mirrorDir, st, _, mgr := newTestNode(t, "ns2", config.RoleRPZMirror)

	caDir := t.TempDir()
	caBundle, err := pki.InitClusterCA(caDir, "cluster-rpz", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCSR, mirrorKey, err := pki.GenerateNodeCSR("ns2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCert, err := pki.SignNodeCSR(caBundle.CACertPEM, caBundle.CAKeyPEM, mirrorCSR, "ns2")
	if err != nil {
		t.Fatal(err)
	}
	mirrorBundle := &pki.Bundle{
		CACertPEM:   caBundle.CACertPEM,
		NodeCertPEM: mirrorCert,
		NodeKeyPEM:  mirrorKey,
		CASHA256:    caBundle.CASHA256,
	}

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120602, []string{"new-rpz.test"})
	pullerTLS, err := pki.NewSNITLSConfig(caBundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pullerSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Deka-RPZ-SHA256", bundleSHA)
		w.Header().Set("X-Deka-RPZ-Serial", "2026120602")
		_, _ = w.Write(bundleBytes)
	}))
	pullerSrv.TLS = pullerTLS
	pullerSrv.StartTLS()
	defer pullerSrv.Close()

	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        "ns1",
		Name:          "ns1",
		AdvertiseAddr: strings.TrimPrefix(pullerSrv.URL, "https://"),
		Role:          string(config.RoleRPZPuller),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(mirrorDir, "ns2", st)
	putLegacyKomdigi(t, st, rpz.KomdigiConfig{Enabled: true, Zone: rpz.DefaultKomdigiZone, Mode: rpz.ModeClusterMirror})
	coord := NewCoordinator(mirrorDir, st, mgr, mirrorBundle, edgeClient, komdigi, nil, 2*time.Second)

	// Step 1: Apply initial approved policy v1 (whitelist: ["approved.test"]).
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWhitelist,
		PayloadJSON:    `["approved.test"]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("initial ApplyLocalNow failed: %v", err)
	}

	// Step 2: Receive gossiped pending policy edits (v5) while node has not clicked Sync Now.
	for _, p := range []store.ClusterPolicy{
		{Key: KeyWhitelist, PayloadJSON: `["approved.test","pending-secret.test"]`, Version: 2, UpdatedLamport: 2, UpdatedBy: "ns1"},
		{Key: KeyCustomBlocklist, PayloadJSON: `[{"domain":"pending-block.test","action":"nx_domain"}]`, Version: 3, UpdatedLamport: 3, UpdatedBy: "ns1"},
		{Key: KeySubnetPolicies, PayloadJSON: `[{"cidr":"10.99.0.0/16","group_name":"pending","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"nx_domain","whitelist_domains":[]}]`, Version: 5, UpdatedLamport: 5, UpdatedBy: "ns1"},
	} {
		if err := st.UpsertClusterPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	// Step 3: PullKomdigiOrMirror updates RPZ domains, but MUST NOT apply pending policies to active-edge.bin!
	res, err := coord.PullKomdigiOrMirror(ctx, "poller")
	if err != nil {
		t.Fatalf("PullKomdigiOrMirror failed: %v", err)
	}
	if res.Serial != 2026120602 || res.DomainCount != 1 {
		t.Fatalf("unexpected mirror result: %+v", res)
	}

	diff, err := coord.PolicyDiff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff.AppliedVersion != 1 || diff.TargetVersion != 5 || diff.SyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("expected AppliedVersion=1 TargetVersion=5 pending_sync, got %+v", diff)
	}

	hdr, meta, domains := decodeSnapshotFile(t, filepath.Join(mirrorDir, "snapshots", "active-edge.bin"))
	if hdr.SnapshotVersion != 1 || hdr.KomdigiSerial != 2026120602 {
		t.Fatalf("unexpected snapshot header after mirror: %+v", hdr)
	}
	if len(domains) != 1 || domains[0] != "new-rpz.test" {
		t.Fatalf("expected updated RPZ domain [new-rpz.test], got %v", domains)
	}
	if len(meta.WhitelistDomains) != 1 || meta.WhitelistDomains[0] != "approved.test" {
		t.Fatalf("pending whitelist leaked into active-edge.bin: %v", meta.WhitelistDomains)
	}
	if len(meta.CustomBlocklist) != 0 || len(meta.SubnetPolicies) != 0 {
		t.Fatalf("pending custom_blocklist/subnet_policies leaked into active-edge.bin: %+v", meta)
	}
}

func TestPullKomdigiOrMirrorRetriesAfterTransientEdgeReloadFailure(t *testing.T) {
	ctx := context.Background()
	mirrorDir, st, _, mgr := newTestNode(t, "ns2", config.RoleRPZMirror)

	caDir := t.TempDir()
	caBundle, err := pki.InitClusterCA(caDir, "cluster-rpz", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCSR, mirrorKey, err := pki.GenerateNodeCSR("ns2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mirrorCert, err := pki.SignNodeCSR(caBundle.CACertPEM, caBundle.CAKeyPEM, mirrorCSR, "ns2")
	if err != nil {
		t.Fatal(err)
	}
	mirrorBundle := &pki.Bundle{
		CACertPEM:   caBundle.CACertPEM,
		NodeCertPEM: mirrorCert,
		NodeKeyPEM:  mirrorKey,
		CASHA256:    caBundle.CASHA256,
	}

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120603, []string{"retry.test"})
	pullerTLS, err := pki.NewSNITLSConfig(caBundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pullerSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Deka-RPZ-SHA256", bundleSHA)
		w.Header().Set("X-Deka-RPZ-Serial", "2026120603")
		_, _ = w.Write(bundleBytes)
	}))
	pullerSrv.TLS = pullerTLS
	pullerSrv.StartTLS()
	defer pullerSrv.Close()

	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        "ns1",
		Name:          "ns1",
		AdvertiseAddr: strings.TrimPrefix(pullerSrv.URL, "https://"),
		Role:          string(config.RoleRPZPuller),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "edge temporarily restarting")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(mirrorDir, "ns2", st)
	putLegacyKomdigi(t, st, rpz.KomdigiConfig{Enabled: true, Zone: rpz.DefaultKomdigiZone, Mode: rpz.ModeClusterMirror})
	coord := NewCoordinator(mirrorDir, st, mgr, mirrorBundle, edgeClient, komdigi, nil, 2*time.Second)

	// First pull downloads bundle (Changed=true) but ReloadSnapshot fails transiently.
	if _, err := coord.PullKomdigiOrMirror(ctx, "poller"); err == nil {
		t.Fatal("expected error when RELOAD_SNAPSHOT fails transiently")
	}
	if len(mockIPC.reloads()) != 0 {
		t.Fatalf("expected 0 successful reloads, got %d", len(mockIPC.reloads()))
	}

	// Edge recovers; next pull has Changed=false on .list.zst, but MUST retry RELOAD_SNAPSHOT!
	mockIPC.setFailErr("")
	res, err := coord.PullKomdigiOrMirror(ctx, "poller")
	if err != nil {
		t.Fatalf("recovery PullKomdigiOrMirror failed: %v", err)
	}
	if res.Changed {
		t.Fatalf("expected Changed=false on second pull of identical bundle")
	}
	if len(mockIPC.reloads()) != 1 {
		t.Fatalf("expected pending RELOAD_SNAPSHOT retry on recovery pull, got %d", len(mockIPC.reloads()))
	}
}

func TestApplyLocalNowNormalizesEmptyDefaultBlockIPs(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyBlockPageConfig,
		PayloadJSON:    `{"enabled":true,"brand_name":"DekaNet","https_mode":"disabled","default_block_ipv4":" 10.0.0.10 ","default_block_ipv6":""}`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("ApplyLocalNow failed: %v", err)
	}

	_, meta, _ := decodeSnapshotFile(t, filepath.Join(dataDir, "snapshots", "active-edge.bin"))
	if meta.DefaultBlockIPv4 == nil || *meta.DefaultBlockIPv4 != "10.0.0.10" {
		t.Fatalf("expected trimmed DefaultBlockIPv4=10.0.0.10, got %v", meta.DefaultBlockIPv4)
	}
	if meta.DefaultBlockIPv6 != nil {
		t.Fatalf("expected empty DefaultBlockIPv6 to normalize to nil, got %q", *meta.DefaultBlockIPv6)
	}
}

func TestApplyLocalNowPreservesAndRemovesSnapshotOnReloadFailure(t *testing.T) {
	ctx := context.Background()

	// Case A: Prior valid active-edge.bin exists -> failed ReloadSnapshot restores exact previous bytes.
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)
	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)
	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWhitelist,
		PayloadJSON:    `["initial-good.test"]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("initial ApplyLocalNow failed: %v", err)
	}

	snapPath := filepath.Join(dataDir, "snapshots", "active-edge.bin")
	wantBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read initial active-edge.bin: %v", err)
	}

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeySubnetPolicies,
		PayloadJSON:    `[{"cidr":"bad-cidr","group_name":"broken","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"nx_domain","whitelist_domains":[]}]`,
		Version:        2,
		UpdatedLamport: 2,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	mockIPC.setFailErr("invalid CIDR \"bad-cidr\"")
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected ApplyLocalNow to fail when deka-edge rejects snapshot")
	}

	gotBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read active-edge.bin after failed reload: %v", err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("active-edge.bin was overwritten despite failed ReloadSnapshot (len=%d, want=%d)", len(gotBytes), len(wantBytes))
	}

	// Case B: No prior active-edge.bin exists -> failed ReloadSnapshot removes broken file.
	dataDir2, st2, bundle2, mgr2 := newTestNode(t, "ns2", config.RoleResolver)
	mockIPC2 := startMockEdgeIPC(t, "rejected by edge")
	edgeClient2 := edge.NewClient(mockIPC2.sockPath, 2*time.Second)
	komdigi2 := rpz.NewKomdigiSyncer(dataDir2, "ns2", st2)
	coord2 := NewCoordinator(dataDir2, st2, mgr2, bundle2, edgeClient2, komdigi2, nil, 2*time.Second)

	if err := st2.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWhitelist,
		PayloadJSON:    `["example.test"]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord2.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected ApplyLocalNow error when ReloadSnapshot fails with no prior snapshot")
	}
	snapPath2 := filepath.Join(dataDir2, "snapshots", "active-edge.bin")
	if _, err := os.Stat(snapPath2); !os.IsNotExist(err) {
		t.Fatalf("expected broken active-edge.bin to be removed when no prior file existed, stat err=%v", err)
	}
}

func TestApplyLocalNowPartialBlockPageConfigPreservesDefaults(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)
	bp, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyBlockPageConfig,
		PayloadJSON:    `{"brand_name":"Custom ISP","default_block_ipv4":"103.180.196.169"}`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, bp, 2*time.Second)
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("ApplyLocalNow failed: %v", err)
	}

	rec := httptest.NewRecorder()
	bp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://blocked.test/", nil))
	body := rec.Body.String()
	defaults := blockpage.DefaultConfig()
	for _, want := range []string{"Custom ISP", defaults.Title, defaults.Message, defaults.RegulationText} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q preserved in blockpage response after partial config sync, got:\n%s", want, body)
		}
	}
}

func TestPullKomdigiOrMirrorRecordsLastErrorOnFailure(t *testing.T) {
	ctx := context.Background()
	mirrorDir, st, mirrorBundle, mgr := newTestNode(t, "ns2", config.RoleRPZMirror)

	// Unreachable rpz_puller peer triggers cluster_mirror failure.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:        "ns1",
		Name:          "ns1",
		AdvertiseAddr: deadAddr,
		Role:          string(config.RoleRPZPuller),
		Status:        "online",
		LastSeenAt:    time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(mirrorDir, "ns2", st)
	putLegacyKomdigi(t, st, rpz.KomdigiConfig{Enabled: true, Zone: rpz.DefaultKomdigiZone, Mode: rpz.ModeClusterMirror})
	coord := NewCoordinator(mirrorDir, st, mgr, mirrorBundle, edgeClient, komdigi, nil, 500*time.Millisecond)

	if _, err := coord.PullKomdigiOrMirror(ctx, "poller"); err == nil {
		t.Fatal("expected PullKomdigiOrMirror to fail against unreachable puller")
	}

	syncState, err := st.GetKomdigiSyncState(ctx, rpz.DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if syncState.LastError == "" {
		t.Fatalf("expected non-empty LastError in komdigi_sync_state after cluster_mirror failure")
	}
}

func TestApplyLocalNowTelemetryAndAlertsCanonicalKeys(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleResolver)

	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)

	sampler := telemetry.NewSampler(telemetry.DefaultConfig())
	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)
	coord.SetTelemetrySampler(sampler)

	policies := []store.ClusterPolicy{
		{
			Key:            KeyTelemetryConfig,
			PayloadJSON:    `{"mode":"full","raw_max_per_sec":1000,"raw_retention_hours":48}`,
			Version:        1,
			UpdatedLamport: 1,
			UpdatedBy:      "ns1",
		},
		{
			Key:            KeyAlertRules,
			PayloadJSON:    `{"enabled":true,"servfail_spike_threshold":25,"notify_on_resolved":false}`,
			Version:        2,
			UpdatedLamport: 2,
			UpdatedBy:      "ns1",
		},
		{
			Key:            KeyWebhooks,
			PayloadJSON:    `[{"id":"wh-1","name":"Ops","type":"generic_json","url":"https://hooks.example.test/alert","enabled":true,"min_severity":"warning"}]`,
			Version:        3,
			UpdatedLamport: 3,
			UpdatedBy:      "ns1",
		},
	}
	for _, p := range policies {
		if err := st.UpsertClusterPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	res, err := coord.ApplyLocalNow(ctx, "admin")
	if err != nil {
		t.Fatalf("ApplyLocalNow failed: %v", err)
	}
	if res.Status != "ok" || res.AppliedVersion != 3 {
		t.Fatalf("unexpected SyncNodeResult: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "snapshots", "active-edge.bin")); err != nil {
		t.Fatalf("expected active-edge.bin written: %v", err)
	}
	gotCfg := sampler.Config()
	if gotCfg.Mode != telemetry.ModeFull || gotCfg.RawMaxPerSec != 1000 || gotCfg.RawRetentionHours != 48 {
		t.Fatalf("expected sampler updated to full/1000/48, got %+v", gotCfg)
	}

	// Failed RELOAD_SNAPSHOT must NOT mutate live sampler config.
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyTelemetryConfig,
		PayloadJSON:    `{"mode":"rollups_only","raw_max_per_sec":10}`,
		Version:        4,
		UpdatedLamport: 4,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	mockIPC.setFailErr("edge rejected reload")
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected ApplyLocalNow failure when edge rejects reload")
	}
	if sampler.Config().Mode != telemetry.ModeFull {
		t.Fatalf("sampler config mutated despite failed RELOAD_SNAPSHOT: %+v", sampler.Config())
	}
	mockIPC.setFailErr("")

	// Invalid JSON / mode on telemetry_config, alert_rules, webhooks must fail validation before RELOAD_SNAPSHOT.
	reloadsBefore := len(mockIPC.reloads())
	badCases := []store.ClusterPolicy{
		{Key: KeyTelemetryConfig, PayloadJSON: `{"mode":"bogus"}`, Version: 5, UpdatedLamport: 5, UpdatedBy: "ns1"},
		{Key: KeyTelemetryConfig, PayloadJSON: `{"mode":"adaptive","raw_max_per_sec":250}`, Version: 6, UpdatedLamport: 6, UpdatedBy: "ns1"},
	}
	if err := st.UpsertClusterPolicy(ctx, badCases[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected error for invalid telemetry_config mode")
	}
	if len(mockIPC.reloads()) != reloadsBefore {
		t.Fatal("RELOAD_SNAPSHOT must not run on invalid telemetry_config")
	}

	if err := st.UpsertClusterPolicy(ctx, badCases[1]); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyAlertRules,
		PayloadJSON:    `{corrupt`,
		Version:        7,
		UpdatedLamport: 7,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected error for corrupt alert_rules JSON")
	}
	if len(mockIPC.reloads()) != reloadsBefore {
		t.Fatal("RELOAD_SNAPSHOT must not run on corrupt alert_rules")
	}

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyAlertRules,
		PayloadJSON:    `{"enabled":true}`,
		Version:        8,
		UpdatedLamport: 8,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWebhooks,
		PayloadJSON:    `{corrupt`,
		Version:        9,
		UpdatedLamport: 9,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected error for corrupt webhooks JSON")
	}
	if len(mockIPC.reloads()) != reloadsBefore {
		t.Fatal("RELOAD_SNAPSHOT must not run on corrupt webhooks")
	}

	// Out-of-range numeric bounds on telemetry_config must fail closed before touching active-edge.bin or applied_policy_version.
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            KeyWebhooks,
		PayloadJSON:    `[]`,
		Version:        10,
		UpdatedLamport: 10,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("reset baseline ApplyLocalNow failed: %v", err)
	}
	snapPath := filepath.Join(dataDir, "snapshots", "active-edge.bin")
	snapBefore, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read active-edge.bin baseline: %v", err)
	}
	reloadsBefore = len(mockIPC.reloads())

	invalidBounds := []string{
		`{"mode":"adaptive","raw_retention_hours":999}`,
		`{"mode":"adaptive","raw_max_per_sec":-5}`,
		`{"mode":"adaptive","max_db_bytes":-1}`,
		`{"mode":"adaptive","metrics_raw_hours":-1}`,
		`{"mode":"adaptive","rollup_retention_days":-1}`,
	}
	for idx, payload := range invalidBounds {
		ver := int64(11 + idx)
		if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
			Key:            KeyTelemetryConfig,
			PayloadJSON:    payload,
			Version:        ver,
			UpdatedLamport: ver,
			UpdatedBy:      "ns1",
		}); err != nil {
			t.Fatal(err)
		}
		if res, err := coord.ApplyLocalNow(ctx, "admin"); err == nil || res.Status != "failed" {
			t.Fatalf("case %d (%s): expected ApplyLocalNow failure, got res=%+v err=%v", idx, payload, res, err)
		}
		if len(mockIPC.reloads()) != reloadsBefore {
			t.Fatalf("case %d (%s): RELOAD_SNAPSHOT must not run on out-of-range telemetry_config", idx, payload)
		}
		snapAfter, readErr := os.ReadFile(snapPath)
		if readErr != nil || !bytes.Equal(snapBefore, snapAfter) {
			t.Fatalf("case %d (%s): active-edge.bin modified on validation failure (err=%v)", idx, payload, readErr)
		}
		diff, diffErr := coord.PolicyDiff(ctx)
		if diffErr != nil || diff.AppliedVersion != 10 {
			t.Fatalf("case %d (%s): applied_policy_version changed from 10 to %+v (err=%v)", idx, payload, diff, diffErr)
		}
	}
}

