package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/blockpage"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/diag"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/reverse"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/deka-dns/deka-dns/internal/unbound"
	"github.com/miekg/dns"
)

type mockEdgeDaemon struct {
	sockPath string
	ln       net.Listener

	mu          sync.Mutex
	reloadDelay time.Duration
	reloadPaths []string
	flushCount  int
	snapVersion uint64
	serial      uint32
}

func startMockEdgeDaemon(t *testing.T) *mockEdgeDaemon {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "edge.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock edge unix socket: %v", err)
	}
	m := &mockEdgeDaemon{
		sockPath: sockPath,
		ln:       ln,
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serveConn(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockEdgeDaemon) serveConn(conn net.Conn) {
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
		_, _ = io.WriteString(conn, `{"ok":false,"error":"invalid json"}`+"\n")
		return
	}

	switch req.Cmd {
	case "RELOAD_SNAPSHOT":
		m.mu.Lock()
		delay := m.reloadDelay
		m.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		m.mu.Lock()
		m.reloadPaths = append(m.reloadPaths, req.Path)
		m.snapVersion++
		ver := m.snapVersion
		m.serial = 2026120601
		ser := m.serial
		m.mu.Unlock()
		resp, _ := json.Marshal(map[string]any{
			"ok":               true,
			"snapshot_version": ver,
			"komdigi_serial":   ser,
			"rpz_domain_count": 2,
			"reload_ms":        2,
		})
		_, _ = conn.Write(append(resp, '\n'))
	case "FLUSH_CACHE":
		m.mu.Lock()
		m.flushCount++
		m.mu.Unlock()
		_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
	case "STATS":
		m.mu.Lock()
		ver := m.snapVersion
		ser := m.serial
		m.mu.Unlock()
		resp, _ := json.Marshal(map[string]any{
			"ok": true,
			"stats": map[string]any{
				"snapshot_version": ver,
				"komdigi_serial":   ser,
				"rpz_domain_count": 2,
				"cache_entries":    12,
				"counters": map[string]any{
					"total_queries": 42,
					"cache_hits":    30,
					"cache_misses":  12,
				},
			},
		})
		_, _ = conn.Write(append(resp, '\n'))
	default:
		_, _ = io.WriteString(conn, `{"ok":false,"error":"unsupported cmd"}`+"\n")
	}
}

func (m *mockEdgeDaemon) reloads() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]string, len(m.reloadPaths))
	copy(cp, m.reloadPaths)
	return cp
}

func (m *mockEdgeDaemon) flushes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flushCount
}

type mockUnboundRunner struct {
	mu   sync.Mutex
	cmds [][]string
}

func (r *mockUnboundRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	entry := append([]string{name}, args...)
	r.cmds = append(r.cmds, entry)
	r.mu.Unlock()
	if name == "unbound-control" && len(args) > 0 && args[len(args)-1] == "stats_noreset" {
		return []byte("total.num.queries=10\n"), nil
	}
	return []byte("ok\n"), nil
}

func startMockDNSResponder(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{
						Name:   r.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					A: net.ParseIP(answerIP).To4(),
				})
			}
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return addr
}

// listenSamePort opens UDP and TCP listeners on one loopback port. The kernel only picks a port that
// is free for the first of them, so it tries again when the other protocol already has it in use.
func listenSamePort(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}
		_ = pc.Close()
		lastErr = err
	}
	t.Fatalf("no loopback port free for both UDP and TCP: %v", lastErr)
	return nil, nil
}

func startMockKomdigiServer(t *testing.T, zone string, serial uint32, domains []string) string {
	t.Helper()
	zoneFQDN := dns.Fqdn(zone)

	pc, tcpLn := listenSamePort(t)
	addr := pc.LocalAddr().String()

	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      "ns1.komdigi.test.",
		Mbox:    "hostmaster.komdigi.test.",
		Serial:  serial,
		Refresh: 300,
		Retry:   60,
		Expire:  3600,
		Minttl:  60,
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}
		q := r.Question[0]
		if q.Qtype == dns.TypeSOA {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = []dns.RR{soa}
			_ = w.WriteMsg(m)
			return
		}
		if q.Qtype == dns.TypeAXFR {
			rrs := make([]dns.RR, 0, len(domains)+2)
			rrs = append(rrs, soa)
			for _, dom := range domains {
				rrs = append(rrs, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: dns.Fqdn(dom + "." + zone), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: ".",
				})
			}
			rrs = append(rrs, soa)
			ch := make(chan *dns.Envelope, 1)
			ch <- &dns.Envelope{RR: rrs}
			close(ch)
			tr := new(dns.Transfer)
			_ = tr.Out(w, r, ch)
			return
		}
	})

	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return addr
}

func TestDNSClusterRoutesKomdigiSyncAndImperativeSyncE2E(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	// Start mock Komdigi AXFR primary + mock local DNS responders for ns1 and ns2.
	komdigiAddr := startMockKomdigiServer(t, rpz.DefaultKomdigiZone, 2026120601, []string{"judi-slot.test", "phishing.test"})
	dnsAddr1 := startMockDNSResponder(t, "198.51.100.11")
	dnsAddr2 := startMockDNSResponder(t, "198.51.100.12")

	// Node 1 (ns1, rpz_puller).
	n1Dir := filepath.Join(dir, "ns1")
	st1, err := store.Open(filepath.Join(n1Dir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	_ = st1.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	_ = st1.SetMeta(ctx, "applied_policy_version", "0")
	b1, err := pki.InitClusterCA(filepath.Join(n1Dir, "pki"), "c1", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tls1, _ := pki.NewSNITLSConfig(b1, "", "")
	ln1, err := tls.Listen("tcp", "127.0.0.1:0", tls1)
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	addr1 := ln1.Addr().String()

	// Node 2 (ns2, rpz_mirror).
	n2Dir := filepath.Join(dir, "ns2")
	st2, err := store.Open(filepath.Join(n2Dir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	_ = st2.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	_ = st2.SetMeta(ctx, "applied_policy_version", "0")
	csr2, key2, _ := pki.GenerateNodeCSR("ns2", "127.0.0.1")
	leaf2, _ := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "ns2")
	b2 := &pki.Bundle{CACertPEM: b1.CACertPEM, CAKeyPEM: b1.CAKeyPEM, NodeCertPEM: leaf2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}
	tls2, _ := pki.NewSNITLSConfig(b2, "", "")
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", tls2)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	addr2 := ln2.Addr().String()

	mgr1 := cluster.NewManager(st1, b1, "ns1", "c1", "ns1", addr1, config.RoleRPZPuller, 800*time.Millisecond)
	mgr2 := cluster.NewManager(st2, b2, "ns2", "c1", "ns2", addr2, config.RoleRPZMirror, 800*time.Millisecond)

	now := time.Now().UTC().Unix()
	for _, st := range []*store.Store{st1, st2} {
		_ = st.UpsertPeer(ctx, store.Peer{NodeID: "ns1", Name: "ns1", AdvertiseAddr: addr1, Role: string(config.RoleRPZPuller), Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "ns1"})
		_ = st.UpsertPeer(ctx, store.Peer{NodeID: "ns2", Name: "ns2", AdvertiseAddr: addr2, Role: string(config.RoleRPZMirror), Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "ns1"})
		_ = st.UpsertPeer(ctx, store.Peer{NodeID: "ns3", Name: "ns3", AdvertiseAddr: "127.0.0.1:1", Role: string(config.RoleResolver), Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "ns1"})
	}

	edgeMock1 := startMockEdgeDaemon(t)
	edgeMock2 := startMockEdgeDaemon(t)
	edgeClient1 := edge.NewClient(edgeMock1.sockPath, time.Second)
	edgeClient2 := edge.NewClient(edgeMock2.sockPath, time.Second)
	komdigi1 := rpz.NewSyncer(n1Dir, "ns1", st1)
	komdigi2 := rpz.NewSyncer(n2Dir, "ns2", st2)
	ub1 := unbound.NewManager(filepath.Join(n1Dir, "unbound.conf"), "127.0.0.1:8953", "127.0.0.1:5353", st1, &mockUnboundRunner{}, func(context.Context, string) error { return nil })
	ub2 := unbound.NewManager(filepath.Join(n2Dir, "unbound.conf"), "127.0.0.1:8953", "127.0.0.1:5353", st2, &mockUnboundRunner{}, func(context.Context, string) error { return nil })
	bp1, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	bp2, err := blockpage.NewServer(blockpage.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	coord1 := syncer.NewCoordinator(n1Dir, st1, mgr1, b1, edgeClient1, komdigi1, bp1, 800*time.Millisecond)
	coord2 := syncer.NewCoordinator(n2Dir, st2, mgr2, b2, edgeClient2, komdigi2, bp2, 800*time.Millisecond)

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, err := NewServer(st1, b1, tm, mgr1, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(st2, b2, tm, mgr2, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	srv1.SetDNSServices(&DNSServices{
		Edge:        edgeClient1,
		EdgeDNSAddr: dnsAddr1,
		RPZ:         komdigi1,
		Unbound:     ub1,
		BlockPage:   bp1,
		Syncer:      coord1,
	})
	srv2.SetDNSServices(&DNSServices{
		Edge:        edgeClient2,
		EdgeDNSAddr: dnsAddr2,
		RPZ:         komdigi2,
		Unbound:     ub2,
		BlockPage:   bp2,
		Syncer:      coord2,
	})

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{
		Jar:       adminJar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}

	// Setup admin + viewer user, then login admin.
	// These fixtures register their peers up front, and first-run setup is refused on a node that
	// already has peers. Seed the admin the way a seed node has it before anyone joins.
	seedFirstAdmin(t, st1)
	var resp *http.Response
	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	resp.Body.Close()

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/users", "application/json", strings.NewReader(`{"username":"viewer1","password":"viewer-password-123","role":"viewer"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	viewerJar, _ := cookiejar.New(nil)
	viewerClient := &http.Client{
		Jar:       viewerJar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, _ = viewerClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"viewer1","password":"viewer-password-123"}`))
	resp.Body.Close()

	// 1. Configure Komdigi policy pointing at mock Komdigi AXFR primary and propagate via gossip.
	komdigiPayload, _ := json.Marshal(rpz.KomdigiConfig{
		Enabled:             true,
		Zone:                rpz.DefaultKomdigiZone,
		PrimaryServers:      []string{komdigiAddr},
		PollIntervalSeconds: 300,
		Mode:                rpz.ModeDirectPull,
	})
	putKomdigiReq, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/"+syncer.KeyKomdigiConfig, bytes.NewReader(komdigiPayload))
	resp, err = adminClient.Do(putKomdigiReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("put komdigi_config failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	mgr1.RunHeartbeatOnce(ctx, time.Now().UTC())

	// ns1 (rpz_puller) syncs directly from mock Komdigi AXFR.
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/local/komdigi/sync", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("ns1 komdigi sync failed: status=%v err=%v", resp, err)
	}
	var syncRes1 rpz.SyncResult
	_ = json.NewDecoder(resp.Body).Decode(&syncRes1)
	resp.Body.Close()
	if syncRes1.Serial != 2026120601 || syncRes1.DomainCount != 2 || syncRes1.TransferMode != "axfr" {
		t.Fatalf("unexpected ns1 komdigi sync result: %+v", syncRes1)
	}

	// Non-mTLS browser request to /api/v1/internal/rpz/bundle MUST be rejected with 401/403.
	resp, err = adminClient.Get("https://" + addr1 + "/api/v1/internal/rpz/bundle")
	if err != nil || (resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401/403 for non-mTLS /api/v1/internal/rpz/bundle, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// ns2 (rpz_mirror) mirrors via mTLS GET /api/v1/internal/rpz/bundle from ns1.
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/nodes/ns2/komdigi/sync", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("ns2 komdigi mirror failed: status=%v err=%v", resp, err)
	}
	var syncRes2 rpz.SyncResult
	_ = json.NewDecoder(resp.Body).Decode(&syncRes2)
	resp.Body.Close()
	if syncRes2.Serial != 2026120601 || syncRes2.DomainCount != 2 || syncRes2.TransferMode != string(rpz.ModeClusterMirror) {
		t.Fatalf("unexpected ns2 komdigi mirror result: %+v", syncRes2)
	}

	resp, err = viewerClient.Get("https://" + addr1 + "/api/v1/nodes/ns2/komdigi/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer komdigi status failed: status=%v err=%v", resp, err)
	}
	var kState2 store.KomdigiSyncState
	_ = json.NewDecoder(resp.Body).Decode(&kState2)
	resp.Body.Close()
	if kState2.SOASerial != 2026120601 || kState2.LastSyncMode != string(rpz.ModeClusterMirror) || kState2.BundleSHA256 != syncRes1.BundleSHA256 {
		t.Fatalf("unexpected ns2 komdigi status: %+v", kState2)
	}

	// 2. PUT subnet_policies bumps target_policy_version -> ns2 stays pending_sync even after gossip until sync-all-pending.
	subnetPayload := `[{"cidr":"10.20.0.0/24","group_name":"pppoe","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"block_page_redirect","whitelist_domains":[]}]`
	putSubnetReq, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/"+syncer.KeySubnetPolicies, strings.NewReader(subnetPayload))
	resp, err = adminClient.Do(putSubnetReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("put subnet_policies failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	mgr1.RunHeartbeatOnce(ctx, time.Now().UTC())
	mgr2.RunHeartbeatOnce(ctx, time.Now().UTC())

	resp, err = viewerClient.Get("https://" + addr1 + "/api/v1/nodes/ns2/policy-diff")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /nodes/ns2/policy-diff failed: status=%v err=%v", resp, err)
	}
	var diffBefore syncer.PolicyDiff
	_ = json.NewDecoder(resp.Body).Decode(&diffBefore)
	resp.Body.Close()
	if diffBefore.SyncStatus != cluster.PolicyPendingSync || diffBefore.TargetVersion != 2 || diffBefore.AppliedVersion != 0 {
		t.Fatalf("expected ns2 pending_sync with target=2 applied=0 after gossip, got %+v", diffBefore)
	}

	// RBAC: viewer cannot call sync-now (local or node-proxied) or sync-all-pending.
	for _, target := range []string{
		"https://" + addr1 + "/api/v1/local/sync-now",
		"https://" + addr1 + "/api/v1/nodes/ns2/sync-now",
		"https://" + addr1 + "/api/v1/cluster/sync-all-pending",
		"https://" + addr1 + "/api/v1/local/komdigi/sync",
		"https://" + addr1 + "/api/v1/local/unbound/apply",
		"https://" + addr1 + "/api/v1/cluster/blockpage/preview",
	} {
		resp, err = viewerClient.Post(target, "application/json", strings.NewReader(`{}`))
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for viewer POST %s, got status=%v err=%v", target, resp, err)
		}
		resp.Body.Close()
	}

	// Admin calls POST /api/v1/cluster/sync-all-pending -> pushes to online ns1+ns2 and reports ns3 unreachable without failing 200 OK.
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/sync-all-pending", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync-all-pending failed: status=%v err=%v", resp, err)
	}
	var syncAll ClusterSyncAllResponse
	_ = json.NewDecoder(resp.Body).Decode(&syncAll)
	resp.Body.Close()
	if len(syncAll.Synced) != 2 || len(syncAll.Unreachable) != 1 || syncAll.Unreachable[0].NodeID != "ns3" {
		t.Fatalf("unexpected sync-all-pending response: %+v", syncAll)
	}
	for _, item := range syncAll.Synced {
		if item.Status != "ok" || item.AppliedVersion != 2 {
			t.Fatalf("expected ok applied_version=2 for %s, got %+v", item.NodeID, item)
		}
	}

	// Both ns1 and ns2 now report in_sync.
	for _, path := range []string{"/api/v1/local/policy-diff", "/api/v1/nodes/ns2/policy-diff"} {
		resp, err = viewerClient.Get("https://" + addr1 + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		var d syncer.PolicyDiff
		_ = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		if d.SyncStatus != cluster.PolicyInSync || d.AppliedVersion != 2 {
			t.Fatalf("expected %s in_sync applied=2, got %+v", path, d)
		}
	}
	if len(edgeMock1.reloads()) == 0 || len(edgeMock2.reloads()) == 0 {
		t.Fatalf("expected RELOAD_SNAPSHOT calls on both edge mocks: ns1=%v ns2=%v", edgeMock1.reloads(), edgeMock2.reloads())
	}

	// 3. Cluster dig + local dig + edge stats/flush + unbound apply/snapshots/rollback/flush.
	resp, err = viewerClient.Post("https://"+addr1+"/api/v1/cluster/dig", "application/json", strings.NewReader(`{"domain":"example.test","qtype":"A"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cluster dig failed: status=%v err=%v", resp, err)
	}
	var digResp ClusterDigResponse
	_ = json.NewDecoder(resp.Body).Decode(&digResp)
	resp.Body.Close()
	if len(digResp.Results) != 2 || len(digResp.Unreachable) != 1 || digResp.Unreachable[0].NodeID != "ns3" {
		t.Fatalf("unexpected cluster dig response: %+v", digResp)
	}
	for _, dr := range digResp.Results {
		if dr.Rcode != "NOERROR" || len(dr.Answers) != 1 {
			t.Fatalf("expected NOERROR + 1 answer for %s, got %+v", dr.NodeID, dr)
		}
	}

	resp, err = viewerClient.Post("https://"+addr1+"/api/v1/local/dig", "application/json", strings.NewReader(`{"domain":"example.test","qtype":"A"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("local dig failed: %v", err)
	}
	var localDig diag.DigResult
	_ = json.NewDecoder(resp.Body).Decode(&localDig)
	resp.Body.Close()
	if localDig.NodeID != "ns1" || localDig.Rcode != "NOERROR" {
		t.Fatalf("unexpected local dig: %+v", localDig)
	}

	resp, err = viewerClient.Get("https://" + addr1 + "/api/v1/local/edge/stats")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("edge stats failed: %v", err)
	}
	var edgeStats edge.StatsResponse
	_ = json.NewDecoder(resp.Body).Decode(&edgeStats)
	resp.Body.Close()
	if edgeStats.Counters.TotalQueries != 42 {
		t.Fatalf("unexpected edge stats: %+v", edgeStats)
	}

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/nodes/ns2/edge/flush-cache", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("edge flush-cache failed: %v", err)
	}
	resp.Body.Close()
	if edgeMock2.flushes() != 1 {
		t.Fatalf("expected ns2 edge flush count 1, got %d", edgeMock2.flushes())
	}

	ubApplyBody := `{"config":{"listen_addr":"127.0.0.1@5353","control_addr":"127.0.0.1@8953","num_threads":2,"msg_cache_size_mb":32,"rrset_cache_size_mb":64,"outgoing_range":4096,"prefetch":true,"prefetch_key":true,"qname_minimisation":true,"serve_expired":true,"serve_expired_ttl":86400,"edns_buffer_size":2048,"forwarders":["203.119.13.77","203.119.13.78"],"forward_first":true},"note":"initial tune"}`
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/local/unbound/apply", "application/json", strings.NewReader(ubApplyBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("unbound apply failed: status=%v err=%v", resp, err)
	}
	var ubSnap store.UnboundSnapshot
	_ = json.NewDecoder(resp.Body).Decode(&ubSnap)
	resp.Body.Close()
	if ubSnap.ID == "" {
		t.Fatalf("expected snapshot ID from unbound apply")
	}

	ubBadBody := `{"config":{"listen_addr":"127.0.0.1@5353","control_addr":"127.0.0.1@8953","num_threads":2,"msg_cache_size_mb":32,"rrset_cache_size_mb":64,"outgoing_range":4096,"forwarders":["127.0.0.1"]}}`
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/local/unbound/apply", "application/json", strings.NewReader(ubBadBody))
	if err != nil {
		t.Fatalf("unbound apply bad forwarder request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unbound apply bad forwarder status = %d, want 422", resp.StatusCode)
	}

	resp, err = viewerClient.Get("https://" + addr1 + "/api/v1/local/unbound/snapshots")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("unbound snapshots failed: %v", err)
	}
	var ubSnaps []store.UnboundSnapshot
	_ = json.NewDecoder(resp.Body).Decode(&ubSnaps)
	resp.Body.Close()
	if len(ubSnaps) != 1 || ubSnaps[0].ID != ubSnap.ID {
		t.Fatalf("unexpected unbound snapshots: %+v", ubSnaps)
	}

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/local/unbound/rollback/"+ubSnap.ID, "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("unbound rollback failed: %v", err)
	}
	resp.Body.Close()

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/local/unbound/flush", "application/json", strings.NewReader(`{"zone":"example.test"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("unbound flush failed: %v", err)
	}
	resp.Body.Close()

	// 4. Import preview, BIND reverse import, and blockpage preview (XSS escaping).
	importReq, _ := json.Marshal(map[string]string{
		"content":   "0.0.0.0 bad1.test\n*.bad2.test.rpz CNAME .\nbad1.test\nnot a domain\n",
		"zone_hint": "rpz",
	})
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/rpz/import-preview", "application/json", bytes.NewReader(importReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("rpz import-preview failed: status=%v err=%v", resp, err)
	}
	var rpzPrev rpz.ImportPreview
	_ = json.NewDecoder(resp.Body).Decode(&rpzPrev)
	resp.Body.Close()
	if len(rpzPrev.ValidDomains) != 2 || rpzPrev.DuplicateCount != 1 || rpzPrev.InvalidCount != 1 {
		t.Fatalf("unexpected rpz import preview: %+v", rpzPrev)
	}

	ovReq, _ := json.Marshal(map[string]any{
		"content":     "$TTL 128\n*.reddit.com. CNAME rpz-passthru.\ngoogle.com CNAME forcesafesearch.google.com.\n",
		"default_ttl": 300,
	})
	resp, err = viewerClient.Post("https://"+addr1+"/api/v1/cluster/rpz/override-import-preview", "application/json", bytes.NewReader(ovReq))
	if err != nil {
		t.Fatalf("viewer override-import-preview request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer override-import-preview status = %d, want 403", resp.StatusCode)
	}
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/rpz/override-import-preview", "application/json", bytes.NewReader(ovReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("rpz override-import-preview failed: status=%v err=%v", resp, err)
	}
	var ovPrev rpz.OverrideImportPreview
	_ = json.NewDecoder(resp.Body).Decode(&ovPrev)
	resp.Body.Close()
	if len(ovPrev.Overrides) != 1 || ovPrev.Overrides[0].Name != "google.com" || len(ovPrev.WhitelistDomains) != 1 || ovPrev.WhitelistDomains[0] != "reddit.com" {
		t.Fatalf("unexpected override import preview: %+v", ovPrev)
	}

	bindZone := `$TTL 3600
$ORIGIN 196.180.103.in-addr.arpa.
@ IN SOA ns1.deka.net.id. hostmaster.deka.net.id. ( 2026120601 3600 600 86400 300 )
@ IN NS ns1.deka.net.id.
1 IN PTR 103-180-196-1.dynamic.deka.net.id.
2 IN PTR 103-180-196-2.dynamic.deka.net.id.
3 IN PTR gateway.deka.net.id.
`
	bindReq, _ := json.Marshal(map[string]string{
		"content":     bindZone,
		"origin_hint": "196.180.103.in-addr.arpa.",
	})
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/reverse/import-bind", "application/json", bytes.NewReader(bindReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("reverse import-bind failed: status=%v err=%v", resp, err)
	}
	rawBindResp, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read bind import body: %v", err)
	}
	var bindMap map[string]any
	if err := json.Unmarshal(rawBindResp, &bindMap); err != nil {
		t.Fatalf("unmarshal bind import map: %v", err)
	}
	for _, wantKey := range []string{"zone", "imported_ptr_count", "detected_template", "override_count"} {
		if _, ok := bindMap[wantKey]; !ok {
			t.Fatalf("expected snake_case key %q in import-bind JSON response, got %s", wantKey, string(rawBindResp))
		}
	}
	var bindRes reverse.BindImportResult
	if err := json.Unmarshal(rawBindResp, &bindRes); err != nil {
		t.Fatalf("unmarshal bind import result: %v", err)
	}
	if bindRes.ImportedPTRCount != 3 || bindRes.Zone.Zone != "196.180.103.in-addr.arpa." {
		t.Fatalf("unexpected bind import result: %+v", bindRes)
	}

	bpReq, _ := json.Marshal(map[string]any{
		"config": blockpage.Config{
			Enabled:   true,
			BrandName: `<script>alert("xss")</script>`,
			LogoURL:   `javascript:alert(1)`,
			Title:     `Blocked <b>Site</b>`,
			Message:   `Test <img src=x onerror=alert(1)>`,
			HTTPSMode: blockpage.HTTPSDisabled,
		},
		"sample_domain":    "judi.test",
		"sample_client_ip": "103.180.196.55",
	})
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/blockpage/preview", "application/json", bytes.NewReader(bpReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("blockpage preview failed: status=%v err=%v", resp, err)
	}
	var bpResp struct {
		HTML string `json:"html"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&bpResp)
	resp.Body.Close()
	if strings.Contains(bpResp.HTML, `<script>alert("xss")</script>`) || strings.Contains(bpResp.HTML, "javascript:alert(1)") {
		t.Fatalf("expected XSS payload to be escaped/sanitized in preview HTML: %s", bpResp.HTML)
	}
	if !strings.Contains(bpResp.HTML, "&lt;script&gt;") || !strings.Contains(bpResp.HTML, "judi.test") {
		t.Fatalf("expected escaped script tag and sample domain in preview HTML: %s", bpResp.HTML)
	}

	// Partial nested config in blockpage/preview preserves DefaultConfig() fields (Title/Message).
	partialBPReq := `{"config":{"brand_name":"Custom ISP"},"sample_domain":"partial.test"}`
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/blockpage/preview", "application/json", strings.NewReader(partialBPReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("partial blockpage preview failed: status=%v err=%v", resp, err)
	}
	var partialBPResp struct {
		HTML string `json:"html"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&partialBPResp)
	resp.Body.Close()
	if !strings.Contains(partialBPResp.HTML, "Custom ISP") ||
		!strings.Contains(partialBPResp.HTML, blockpage.DefaultConfig().Title) ||
		!strings.Contains(partialBPResp.HTML, blockpage.DefaultConfig().Message) {
		t.Fatalf("expected partial nested config to preserve default Title/Message: %s", partialBPResp.HTML)
	}

	// 5. Nil DNSServices returns clean 503 Service Unavailable (no panics).
	srv1.SetDNSServices(nil)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/local/edge/stats"},
		{http.MethodGet, "/api/v1/local/policy-diff"},
		{http.MethodPost, "/api/v1/local/sync-now"},
		{http.MethodPost, "/api/v1/cluster/sync-all-pending"},
		{http.MethodPost, "/api/v1/cluster/dig"},
		{http.MethodPost, "/api/v1/cluster/blockpage/preview"},
	} {
		req, _ := http.NewRequest(tc.method, "https://"+addr1+tc.path, strings.NewReader(`{}`))
		resp, err := adminClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s with nil DNSServices failed: %v", tc.method, tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for %s %s with nil DNSServices, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	_ = fmt.Sprintf("verified %s", addr2)
}

func TestSyncAllPendingSlowSyncAndGossipPushFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")
	shortPeerTimeout := 150 * time.Millisecond

	// Node 1 (ns1).
	n1Dir := filepath.Join(dir, "ns1")
	st1, err := store.Open(filepath.Join(n1Dir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	_ = st1.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	_ = st1.SetMeta(ctx, "applied_policy_version", "0")
	b1, err := pki.InitClusterCA(filepath.Join(n1Dir, "pki"), "c1", "ns1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tls1, _ := pki.NewSNITLSConfig(b1, "", "")
	ln1, err := tls.Listen("tcp", "127.0.0.1:0", tls1)
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	addr1 := ln1.Addr().String()

	// Node 2 (ns2) with configurable gossip failure + sync-now call tracking + slow edge reload (> shortPeerTimeout).
	n2Dir := filepath.Join(dir, "ns2")
	st2, err := store.Open(filepath.Join(n2Dir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	_ = st2.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	_ = st2.SetMeta(ctx, "applied_policy_version", "0")
	csr2, key2, _ := pki.GenerateNodeCSR("ns2", "127.0.0.1")
	leaf2, _ := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "ns2")
	b2 := &pki.Bundle{CACertPEM: b1.CACertPEM, CAKeyPEM: b1.CAKeyPEM, NodeCertPEM: leaf2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}
	tls2, _ := pki.NewSNITLSConfig(b2, "", "")
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", tls2)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	addr2 := ln2.Addr().String()

	mgr1 := cluster.NewManager(st1, b1, "ns1", "c1", "ns1", addr1, config.RoleRPZPuller, shortPeerTimeout)
	mgr2 := cluster.NewManager(st2, b2, "ns2", "c1", "ns2", addr2, config.RoleRPZMirror, shortPeerTimeout)

	now := time.Now().UTC().Unix()
	for _, st := range []*store.Store{st1, st2} {
		_ = st.UpsertPeer(ctx, store.Peer{NodeID: "ns1", Name: "ns1", AdvertiseAddr: addr1, Role: string(config.RoleRPZPuller), Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "ns1"})
		_ = st.UpsertPeer(ctx, store.Peer{NodeID: "ns2", Name: "ns2", AdvertiseAddr: addr2, Role: string(config.RoleRPZMirror), Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "ns1"})
	}

	edgeMock1 := startMockEdgeDaemon(t)
	edgeMock2 := startMockEdgeDaemon(t)
	edgeMock2.mu.Lock()
	edgeMock2.reloadDelay = 250 * time.Millisecond // > shortPeerTimeout (150ms)
	edgeMock2.mu.Unlock()

	edgeClient1 := edge.NewClient(edgeMock1.sockPath, time.Second)
	edgeClient2 := edge.NewClient(edgeMock2.sockPath, time.Second)
	komdigi1 := rpz.NewSyncer(n1Dir, "ns1", st1)
	komdigi2 := rpz.NewSyncer(n2Dir, "ns2", st2)
	bp1, _ := blockpage.NewServer(blockpage.DefaultConfig())
	bp2, _ := blockpage.NewServer(blockpage.DefaultConfig())
	coord1 := syncer.NewCoordinator(n1Dir, st1, mgr1, b1, edgeClient1, komdigi1, bp1, shortPeerTimeout)
	coord2 := syncer.NewCoordinator(n2Dir, st2, mgr2, b2, edgeClient2, komdigi2, bp2, shortPeerTimeout)

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, err := NewServer(st1, b1, tm, mgr1, shortPeerTimeout)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(st2, b2, tm, mgr2, shortPeerTimeout)
	if err != nil {
		t.Fatal(err)
	}
	srv1.SetDNSServices(&DNSServices{Edge: edgeClient1, EdgeDNSAddr: "127.0.0.1:53", RPZ: komdigi1, BlockPage: bp1, Syncer: coord1})
	srv2.SetDNSServices(&DNSServices{Edge: edgeClient2, EdgeDNSAddr: "127.0.0.1:53", RPZ: komdigi2, BlockPage: bp2, Syncer: coord2})

	var failGossip atomic.Bool
	var ns2SyncNowCalls atomic.Int32
	ns2Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/internal/gossip" && failGossip.Load() {
			writeError(w, http.StatusInternalServerError, "GOSSIP_REJECTED", "simulated gossip error")
			return
		}
		if r.URL.Path == "/api/v1/local/sync-now" {
			ns2SyncNowCalls.Add(1)
		}
		srv2.Handler().ServeHTTP(w, r)
	})

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: ns2Handler}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	// These fixtures register their peers up front, and first-run setup is refused on a node that
	// already has peers. Seed the admin the way a seed node has it before anyone joins.
	seedFirstAdmin(t, st1)
	var resp *http.Response
	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	resp.Body.Close()

	// 1. Update policy without pre-gossip; failGossip=true must fail ns2 cleanly WITHOUT calling sync-now.
	failGossip.Store(true)
	putReq, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/"+syncer.KeyWhitelist, strings.NewReader(`["example.test"]`))
	resp, err = adminClient.Do(putReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("put whitelist failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/sync-all-pending", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync-all-pending failed: status=%v err=%v", resp, err)
	}
	var resFailGossip ClusterSyncAllResponse
	_ = json.NewDecoder(resp.Body).Decode(&resFailGossip)
	resp.Body.Close()

	if ns2SyncNowCalls.Load() != 0 {
		t.Fatalf("expected sync-now NOT to be called on ns2 when gossip push failed, got %d calls", ns2SyncNowCalls.Load())
	}
	if len(resFailGossip.Synced) != 2 {
		t.Fatalf("expected 2 entries in Synced (ns1 ok, ns2 failed), got %+v", resFailGossip)
	}
	var ns2Entry *syncer.SyncNodeResult
	for i := range resFailGossip.Synced {
		if resFailGossip.Synced[i].NodeID == "ns2" {
			ns2Entry = &resFailGossip.Synced[i]
		}
	}
	if ns2Entry == nil || ns2Entry.Status != "failed" || !strings.Contains(ns2Entry.Error, "gossip push failed") {
		t.Fatalf("expected ns2 failed entry with gossip push error, got %+v", ns2Entry)
	}

	// 2. Clear failGossip: slow sync-now (250ms > 150ms peerTimeout) must succeed cleanly!
	failGossip.Store(false)
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/sync-all-pending", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync-all-pending slow sync failed: status=%v err=%v", resp, err)
	}
	var resSlowSync ClusterSyncAllResponse
	_ = json.NewDecoder(resp.Body).Decode(&resSlowSync)
	resp.Body.Close()

	if len(resSlowSync.Unreachable) != 0 || len(resSlowSync.Synced) != 1 || resSlowSync.Synced[0].NodeID != "ns2" || resSlowSync.Synced[0].Status != "ok" {
		t.Fatalf("expected slow ns2 sync (> peerTimeout) to succeed cleanly and ns1 skipped, got %+v", resSlowSync)
	}

	// 3. When all peers are in_sync, sync-all-pending skips all peers without advancing lamport clock.
	lamportBefore, _, _ := st1.GetMeta(ctx, "lamport_clock")
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/sync-all-pending", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync-all-pending noop failed: status=%v err=%v", resp, err)
	}
	var resNoop ClusterSyncAllResponse
	_ = json.NewDecoder(resp.Body).Decode(&resNoop)
	resp.Body.Close()
	lamportAfter, _, _ := st1.GetMeta(ctx, "lamport_clock")
	if len(resNoop.Skipped) != 2 || len(resNoop.Synced) != 0 || lamportBefore != lamportAfter {
		t.Fatalf("expected all peers skipped without bumping lamport (%s -> %s), got %+v", lamportBefore, lamportAfter, resNoop)
	}
}
