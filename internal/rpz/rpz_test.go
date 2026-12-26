package rpz

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/klauspost/compress/zstd"
	"github.com/miekg/dns"
)

func TestKomdigiDefaultsAndBundlePathSafety(t *testing.T) {
	if DefaultKomdigiZone != "trustpositifkominfo" {
		t.Fatalf("DefaultKomdigiZone = %q, want %q", DefaultKomdigiZone, "trustpositifkominfo")
	}
	if DefaultServer1 != "139.255.196.202:53" {
		t.Fatalf("DefaultServer1 = %q, want %q", DefaultServer1, "139.255.196.202:53")
	}
	if DefaultServer2 != "182.23.79.202:53" {
		t.Fatalf("DefaultServer2 = %q, want %q", DefaultServer2, "182.23.79.202:53")
	}
	if DefaultPollInterval != 5*time.Minute {
		t.Fatalf("DefaultPollInterval = %v, want %v", DefaultPollInterval, 5*time.Minute)
	}

	cfg := DefaultKomdigiConfig()
	if cfg.Zone != DefaultKomdigiZone || len(cfg.PrimaryServers) != 2 ||
		cfg.PrimaryServers[0] != DefaultServer1 || cfg.PrimaryServers[1] != DefaultServer2 ||
		cfg.PollIntervalSeconds != 300 || cfg.Mode != ModeDirectPull {
		t.Fatalf("unexpected DefaultKomdigiConfig: %+v", cfg)
	}

	dataDir := t.TempDir()
	syncer := NewSyncer(dataDir, "node-1", nil)

	wantPath := filepath.Join(dataDir, "rpz", "trustpositifkominfo.list.zst")
	if got := syncer.BundlePath("trustpositifkominfo."); got != wantPath {
		t.Fatalf("BundlePath trailing dot = %q, want %q", got, wantPath)
	}
	if got := syncer.BundlePath("trustpositifkominfo"); got != wantPath {
		t.Fatalf("BundlePath = %q, want %q", got, wantPath)
	}

	for _, badZone := range []string{"", "   ", ".", "..", ".hidden", "../evil", "a/b", `a\b`, "zone..name", "zone.."} {
		if got := syncer.BundlePath(badZone); got != "" {
			t.Fatalf("BundlePath(%q) = %q, want empty string", badZone, got)
		}
	}

	domains, serial, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains missing file returned err: %v", err)
	}
	if domains != nil || serial != 0 {
		t.Fatalf("LoadDomains missing file = (%v, %d), want (nil, 0)", domains, serial)
	}
}

func TestNormalizeRPZTrigger(t *testing.T) {
	tests := []struct {
		owner string
		zone  string
		want  string
		ok    bool
	}{
		{"judi1.test.trustpositifkominfo.", "trustpositifkominfo", "judi1.test", true},
		{"*.JUDI2.TEST.trustpositifkominfo.", "trustpositifkominfo.", "judi2.test", true},
		{"sub.domain.co.id.trustpositifkominfo.", "trustpositifkominfo", "sub.domain.co.id", true},
		{"trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"*.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"other.example.com.", "trustpositifkominfo", "", false},
		{"32.1.2.3.4.rpz-ip.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"ns1.evil.com.rpz-nsdname.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"32.1.2.3.4.rpz-nsip.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"24.0.0.10.127.rpz-client-ip.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"foo.*.bar.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"*.*.bad.test.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"bad..test.trustpositifkominfo.", "trustpositifkominfo", "", false},
		{"", "trustpositifkominfo", "", false},
		{"*.Example.COM.", "", "example.com", true},
	}

	for _, tc := range tests {
		got, ok := NormalizeRPZTrigger(tc.owner, tc.zone)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeRPZTrigger(%q, %q) = (%q, %v), want (%q, %v)", tc.owner, tc.zone, got, ok, tc.want, tc.ok)
		}
	}
}

type mockRPZServer struct {
	mu             sync.Mutex
	serial         uint32
	mode           string // "axfr", "ixfr", "ixfr_fallback_axfr", "drop_mid_transfer"
	axfrDomains    []string
	ixfrFrom       uint32
	ixfrDeletes    []string
	ixfrAdds       []string
	soaDelay       time.Duration
	lastIxfrSerial atomic.Uint32
	xfrCount       atomic.Int32
	soaCount       atomic.Int32
	tcpAddr        string
	udpServer      *dns.Server
	tcpListener    net.Listener
	udpConn        net.PacketConn
	tcpServer      *dns.Server
	xfrGate        chan struct{}
}

func (m *mockRPZServer) setXfrGate(g chan struct{}) {
	m.mu.Lock()
	m.xfrGate = g
	m.mu.Unlock()
}

func startMockRPZServer(t *testing.T) *mockRPZServer {
	t.Helper()
	return startMockRPZServerWith(t, nil)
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

// startMockRPZServerWith starts the mock; wrap, when set, decorates the TCP listener so tests can
// observe the server side of each connection.
func startMockRPZServerWith(t *testing.T, wrap func(net.Listener) net.Listener) *mockRPZServer {
	t.Helper()

	pc, ln := listenSamePort(t)
	addr := pc.LocalAddr().String()

	m := &mockRPZServer{
		tcpAddr:     addr,
		udpConn:     pc,
		tcpListener: ln,
	}
	if wrap != nil {
		ln = wrap(ln)
	}

	mux := dns.NewServeMux()
	mux.HandleFunc("trustpositifkominfo.", m.handleDNS)

	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	m.udpServer = &dns.Server{
		PacketConn:        pc,
		Handler:           mux,
		NotifyStartedFunc: func() { close(udpReady) },
	}
	m.tcpServer = &dns.Server{
		Listener:          ln,
		Handler:           mux,
		NotifyStartedFunc: func() { close(tcpReady) },
	}

	go func() { _ = m.udpServer.ActivateAndServe() }()
	go func() { _ = m.tcpServer.ActivateAndServe() }()

	<-udpReady
	<-tcpReady

	t.Cleanup(func() {
		_ = m.udpServer.Shutdown()
		_ = m.tcpServer.Shutdown()
	})
	return m
}

func makeSOA(serial uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   "trustpositifkominfo.",
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		Ns:      "ns1.komdigi.go.id.",
		Mbox:    "hostmaster.komdigi.go.id.",
		Serial:  serial,
		Refresh: 300,
		Retry:   60,
		Expire:  86400,
		Minttl:  300,
	}
}

func makeCNAME(owner, target string) *dns.CNAME {
	return &dns.CNAME{
		Hdr: dns.RR_Header{
			Name:   owner,
			Rrtype: dns.TypeCNAME,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		Target: target,
	}
}

func (m *mockRPZServer) setState(serial uint32, mode string, axfrDomains []string, ixfrFrom uint32, dels, adds []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serial = serial
	m.mode = mode
	m.axfrDomains = append([]string(nil), axfrDomains...)
	m.ixfrFrom = ixfrFrom
	m.ixfrDeletes = append([]string(nil), dels...)
	m.ixfrAdds = append([]string(nil), adds...)
}

func (m *mockRPZServer) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) == 0 {
		return
	}
	q := r.Question[0]

	m.mu.Lock()
	serial := m.serial
	mode := m.mode
	axfrDomains := append([]string(nil), m.axfrDomains...)
	ixfrFrom := m.ixfrFrom
	dels := append([]string(nil), m.ixfrDeletes...)
	adds := append([]string(nil), m.ixfrAdds...)
	soaDelay := m.soaDelay
	gate := m.xfrGate
	m.mu.Unlock()

	if q.Qtype == dns.TypeSOA {
		if soaDelay > 0 {
			time.Sleep(soaDelay)
		}
		m.soaCount.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true
		resp.Answer = []dns.RR{makeSOA(serial)}
		_ = w.WriteMsg(resp)
		return
	}

	if q.Qtype != dns.TypeAXFR && q.Qtype != dns.TypeIXFR {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(resp)
		return
	}

	if q.Qtype == dns.TypeIXFR && len(r.Ns) > 0 {
		if reqSOA, ok := r.Ns[0].(*dns.SOA); ok {
			m.lastIxfrSerial.Store(reqSOA.Serial)
		}
	}

	m.xfrCount.Add(1)
	if gate != nil {
		<-gate
	}

	if mode == "drop_mid_transfer" {
		// Send opening SOA + 1 record, then close the TCP connection abruptly without closing SOA.
		partial := new(dns.Msg)
		partial.SetReply(r)
		partial.Authoritative = true
		partial.Answer = []dns.RR{
			makeSOA(serial),
			makeCNAME("broken-mid.test.trustpositifkominfo.", "."),
		}
		_ = w.WriteMsg(partial)
		_ = w.Close()
		return
	}

	ch := make(chan *dns.Envelope)
	tr := new(dns.Transfer)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = tr.Out(w, r, ch)
	}()

	if q.Qtype == dns.TypeIXFR && mode == "ixfr_malformed_3rr" {
		ch <- &dns.Envelope{RR: []dns.RR{
			makeSOA(serial),
			makeSOA(ixfrFrom),
			makeSOA(serial),
		}}
		close(ch)
		wg.Wait()
		_ = w.Close()
		return
	}

	if q.Qtype == dns.TypeIXFR && mode == "ixfr_2rr_new_serial" {
		ch <- &dns.Envelope{RR: []dns.RR{
			makeSOA(serial),
			makeSOA(serial),
		}}
		close(ch)
		wg.Wait()
		return
	}

	if q.Qtype == dns.TypeIXFR && mode == "ixfr_2rr_same_serial" {
		ch <- &dns.Envelope{RR: []dns.RR{
			makeSOA(ixfrFrom),
			makeSOA(ixfrFrom),
		}}
		close(ch)
		wg.Wait()
		return
	}

	if q.Qtype == dns.TypeIXFR && mode == "ixfr" {
		rrs := []dns.RR{
			makeSOA(serial),
			makeSOA(ixfrFrom),
		}
		for _, d := range dels {
			rrs = append(rrs, makeCNAME(d, "."))
		}
		rrs = append(rrs, makeSOA(serial))
		for _, a := range adds {
			rrs = append(rrs, makeCNAME(a, "."))
		}
		rrs = append(rrs, makeSOA(serial))
		ch <- &dns.Envelope{RR: rrs}
		close(ch)
		wg.Wait()
		return
	}

	// Full AXFR (also used for mode == "ixfr_fallback_axfr").
	rrs := []dns.RR{
		makeSOA(serial),
		&dns.NS{
			Hdr: dns.RR_Header{
				Name:   "trustpositifkominfo.",
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
				Ttl:    300,
			},
			Ns: "ns1.komdigi.go.id.",
		},
		makeCNAME("32.1.2.3.4.rpz-ip.trustpositifkominfo.", "."),
		makeCNAME("allowed.test.trustpositifkominfo.", "rpz-passthru."),
	}
	for _, dom := range axfrDomains {
		rrs = append(rrs, makeCNAME(dom, "."))
	}
	rrs = append(rrs, makeSOA(serial))
	ch <- &dns.Envelope{RR: rrs}
	close(ch)
	wg.Wait()
}

func TestKomdigiSyncAXFRIXFRFallbackAndFailure(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := startMockRPZServer(t)
	syncer := NewSyncer(dataDir, "ns1", st)

	// Find an unreachable local port to also verify primary server failover.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cfg := KomdigiConfig{
		Enabled:             true,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{deadAddr, srv.tcpAddr},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
	}

	// 1. Serial 100: full AXFR pull.
	srv.setState(100, "axfr", []string{
		"judi1.test.trustpositifkominfo.",
		"*.judi2.test.trustpositifkominfo.",
		"bad3.test.trustpositifkominfo.",
	}, 0, nil, nil)

	res, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce serial 100 failed: %v", err)
	}
	if !res.Changed || res.Serial != 100 || res.DomainCount != 3 || res.TransferMode != "axfr" || res.BundleSHA256 == "" {
		t.Fatalf("unexpected SyncOnce serial 100 result: %+v", res)
	}

	domains, serial, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains serial 100 failed: %v", err)
	}
	if serial != 100 {
		t.Fatalf("LoadDomains serial = %d, want 100", serial)
	}
	want100 := []string{"bad3.test", "judi1.test", "judi2.test"}
	if !reflect.DeepEqual(domains, want100) {
		t.Fatalf("domains serial 100 = %v, want %v", domains, want100)
	}

	// 2. Second SyncOnce at Serial 100: zero transfer, Changed == false.
	xfrBefore := srv.xfrCount.Load()
	res2, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce noop failed: %v", err)
	}
	if res2.Changed {
		t.Fatalf("expected Changed=false on serial 100 noop, got %+v", res2)
	}
	if res2.Serial != 100 || res2.DomainCount != 3 {
		t.Fatalf("unexpected noop result: %+v", res2)
	}
	if srv.xfrCount.Load() != xfrBefore {
		t.Fatalf("expected zero zone transfers on unchanged serial, got delta %d", srv.xfrCount.Load()-xfrBefore)
	}

	// 3. Bump to Serial 101 serving true incremental IXFR (delete bad3.test, add judi4.test).
	srv.setState(101, "ixfr", nil, 100,
		[]string{"bad3.test.trustpositifkominfo."},
		[]string{"judi4.test.trustpositifkominfo."},
	)

	res3, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce serial 101 IXFR failed: %v", err)
	}
	if !res3.Changed || res3.Serial != 101 || res3.TransferMode != "ixfr" || res3.DomainCount != 3 {
		t.Fatalf("unexpected SyncOnce serial 101 result: %+v", res3)
	}

	domains, serial, err = syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains serial 101 failed: %v", err)
	}
	if serial != 101 {
		t.Fatalf("LoadDomains serial = %d, want 101", serial)
	}
	want101 := []string{"judi1.test", "judi2.test", "judi4.test"}
	if !reflect.DeepEqual(domains, want101) {
		t.Fatalf("domains serial 101 = %v, want %v", domains, want101)
	}

	// 4. Bump to Serial 102 returning full AXFR in response to IXFR request.
	srv.setState(102, "ixfr_fallback_axfr", []string{
		"judi1.test.trustpositifkominfo.",
		"judi4.test.trustpositifkominfo.",
		"judi5.test.trustpositifkominfo.",
	}, 0, nil, nil)

	res4, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce serial 102 AXFR fallback failed: %v", err)
	}
	if !res4.Changed || res4.Serial != 102 || res4.TransferMode != "axfr" || res4.DomainCount != 3 {
		t.Fatalf("unexpected SyncOnce serial 102 result: %+v", res4)
	}

	domains, serial, err = syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains serial 102 failed: %v", err)
	}
	want102 := []string{"judi1.test", "judi4.test", "judi5.test"}
	if serial != 102 || !reflect.DeepEqual(domains, want102) {
		t.Fatalf("domains serial 102 = (%v, %d), want (%v, 102)", domains, serial, want102)
	}

	// 5. Simulate mid-transfer failure at Serial 103: previous bundle at Serial 102 must remain intact.
	srv.setState(103, "drop_mid_transfer", nil, 0, nil, nil)
	if _, err := syncer.SyncOnce(ctx, cfg); err == nil {
		t.Fatal("expected error on mid-transfer drop at serial 103, got nil")
	}

	domains, serial, err = syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains after failed serial 103 failed: %v", err)
	}
	if serial != 102 || !reflect.DeepEqual(domains, want102) {
		t.Fatalf("domains after failed transfer = (%v, %d), want intact (%v, 102)", domains, serial, want102)
	}

	dbState, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if dbState.SOASerial != 102 || dbState.LastError == "" {
		t.Fatalf("expected preserved SOASerial=102 and non-empty LastError, got %+v", dbState)
	}
}

func TestApplyMirroredBundle(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	syncer := NewSyncer(dataDir, "ns2", st)

	// Build a valid compressed bundle.
	var raw bytes.Buffer
	enc, err := zstd.NewWriter(&raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = enc.Write([]byte("# deka-rpz v1 serial=205\nalpha.test\nbeta.test\n"))
	_ = enc.Close()

	bundleBytes := raw.Bytes()
	sum := sha256.Sum256(bundleBytes)
	goodSHA := hex.EncodeToString(sum[:])

	// Reject SHA-256 mismatch.
	if _, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 205, strings.Repeat("0", 64), "ns1", bytes.NewReader(bundleBytes)); err == nil {
		t.Fatal("expected SHA-256 mismatch error, got nil")
	}
	if _, err := os.Stat(syncer.BundlePath(DefaultKomdigiZone)); !os.IsNotExist(err) {
		t.Fatalf("expected no bundle file written on SHA-256 failure, got err=%v", err)
	}

	// Reject corrupt zstd even when SHA-256 matches.
	corrupt := []byte("not-valid-zstd-payload")
	corruptSum := sha256.Sum256(corrupt)
	if _, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 205, hex.EncodeToString(corruptSum[:]), "ns1", bytes.NewReader(corrupt)); err == nil {
		t.Fatal("expected corrupt zstd error, got nil")
	}

	// Reject invalid domain lines inside valid zstd even when SHA-256 matches.
	var badDomBuf bytes.Buffer
	badEnc, err := zstd.NewWriter(&badDomBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badEnc.Write([]byte("# deka-rpz v1 serial=205\nbad domain with spaces\n"))
	_ = badEnc.Close()
	badDomSum := sha256.Sum256(badDomBuf.Bytes())
	if _, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 205, hex.EncodeToString(badDomSum[:]), "ns1", bytes.NewReader(badDomBuf.Bytes())); err == nil {
		t.Fatal("expected invalid domain error in mirrored bundle, got nil")
	}

	// Reject header serial mismatch.
	if _, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 999, goodSHA, "ns1", bytes.NewReader(bundleBytes)); err == nil {
		t.Fatal("expected serial mismatch error in mirrored bundle, got nil")
	}

	// Reject path-traversal zone names.
	if _, err := syncer.ApplyMirroredBundle(ctx, "../evil", 205, goodSHA, "ns1", bytes.NewReader(bundleBytes)); err == nil {
		t.Fatal("expected invalid zone error, got nil")
	}

	// Accept valid mirrored bundle.
	res, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 205, strings.ToUpper(goodSHA), "ns1", bytes.NewReader(bundleBytes))
	if err != nil {
		t.Fatalf("ApplyMirroredBundle valid failed: %v", err)
	}
	if !res.Changed || res.Serial != 205 || res.DomainCount != 2 || res.BundleSHA256 != goodSHA || res.TransferMode != string(ModeClusterMirror) {
		t.Fatalf("unexpected ApplyMirroredBundle result: %+v", res)
	}

	domains, serial, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains after mirror failed: %v", err)
	}
	want := []string{"alpha.test", "beta.test"}
	if serial != 205 || !reflect.DeepEqual(domains, want) {
		t.Fatalf("mirrored LoadDomains = (%v, %d), want (%v, 205)", domains, serial, want)
	}

	dbState, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if dbState.SOASerial != 205 || dbState.SourceNodeID != "ns1" || dbState.LastSyncMode != string(ModeClusterMirror) {
		t.Fatalf("unexpected mirrored dbState: %+v", dbState)
	}

	// Accept headerless zstd domain list and recover serial from SQLite state in LoadDomains.
	var headerlessBuf bytes.Buffer
	hEnc, err := zstd.NewWriter(&headerlessBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = hEnc.Write([]byte("gamma.test\ndelta.test\n"))
	_ = hEnc.Close()
	hSum := sha256.Sum256(headerlessBuf.Bytes())
	res2, err := syncer.ApplyMirroredBundle(ctx, DefaultKomdigiZone, 206, hex.EncodeToString(hSum[:]), "ns1", bytes.NewReader(headerlessBuf.Bytes()))
	if err != nil {
		t.Fatalf("ApplyMirroredBundle headerless failed: %v", err)
	}
	if !res2.Changed || res2.Serial != 206 || res2.DomainCount != 2 {
		t.Fatalf("unexpected headerless result: %+v", res2)
	}
	domains2, serial2, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains headerless failed: %v", err)
	}
	if serial2 != 206 || !reflect.DeepEqual(domains2, []string{"delta.test", "gamma.test"}) {
		t.Fatalf("headerless LoadDomains = (%v, %d), want ([delta.test gamma.test], 206)", domains2, serial2)
	}
}

func TestApplyTransferRecordsMultiDiffIXFR(t *testing.T) {
	rrs := []dns.RR{
		makeSOA(102),
		makeSOA(100),
		makeCNAME("a.test.trustpositifkominfo.", "."),
		makeSOA(101),
		makeCNAME("b.test.trustpositifkominfo.", "."),
		makeSOA(101),
		makeCNAME("c.test.trustpositifkominfo.", "."),
		makeSOA(102),
		makeCNAME("d.test.trustpositifkominfo.", "."),
		makeSOA(102),
	}
	got, serial, mode, err := applyTransferRecords(DefaultKomdigiZone, true, 100, []string{"a.test", "c.test", "keep.test"}, rrs)
	if err != nil {
		t.Fatalf("applyTransferRecords failed: %v", err)
	}
	want := []string{"b.test", "d.test", "keep.test"}
	if serial != 102 || mode != "ixfr" || !reflect.DeepEqual(got, want) {
		t.Fatalf("got (%v, %d, %q), want (%v, 102, %q)", got, serial, mode, want, "ixfr")
	}
}

func TestKomdigiSyncIXFRMalformed3RRAnd2RRGuards(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := startMockRPZServer(t)
	syncer := NewSyncer(dataDir, "ns1", st)
	cfg := KomdigiConfig{
		Enabled:             true,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{srv.tcpAddr},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
	}

	// Pre-seed valid domains at serial 100.
	want100 := []string{"alpha.test", "beta.test", "gamma.test"}
	srv.setState(100, "axfr", []string{
		"alpha.test.trustpositifkominfo.",
		"beta.test.trustpositifkominfo.",
		"gamma.test.trustpositifkominfo.",
	}, 0, nil, nil)
	resInit, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("initial AXFR failed: %v", err)
	}
	if resInit.Serial != 100 || resInit.DomainCount != 3 {
		t.Fatalf("unexpected initial AXFR result: %+v", resInit)
	}

	// 1. 3-RR malformed IXFR [SOA(101), SOA(100), SOA(101)] must error and preserve serial 100 domains.
	srv.setState(101, "ixfr_malformed_3rr", nil, 100, nil, nil)
	if _, err := syncer.SyncOnce(ctx, cfg); err == nil {
		t.Fatal("expected error for 3-RR malformed IXFR, got nil")
	}
	domains, serial, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil || serial != 100 || !reflect.DeepEqual(domains, want100) {
		t.Fatalf("3-RR malformed IXFR corrupted bundle: got (%v, %d, err=%v), want (%v, 100)", domains, serial, err, want100)
	}
	dbState, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil || dbState.LastError == "" || dbState.SOASerial != 100 {
		t.Fatalf("expected LastError recorded and SOASerial=100 preserved, got %+v err=%v", dbState, err)
	}

	// 2. 2-RR mismatched-serial IXFR [SOA(101), SOA(101)] must error and preserve serial 100 domains.
	srv.setState(101, "ixfr_2rr_new_serial", nil, 100, nil, nil)
	if _, err := syncer.SyncOnce(ctx, cfg); err == nil {
		t.Fatal("expected error for 2-RR new-serial IXFR without delta records, got nil")
	}
	domains, serial, err = syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil || serial != 100 || !reflect.DeepEqual(domains, want100) {
		t.Fatalf("2-RR new-serial IXFR corrupted bundle: got (%v, %d, err=%v), want (%v, 100)", domains, serial, err, want100)
	}

	// 3. 2-RR unchanged-serial IXFR [SOA(100), SOA(100)] must behave as noop and preserve serial 100 domains.
	srv.setState(101, "ixfr_2rr_same_serial", nil, 100, nil, nil)
	resNoop, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("2-RR unchanged-serial IXFR should noop cleanly, got err: %v", err)
	}
	if resNoop.Changed || resNoop.TransferMode != "noop" || resNoop.Serial != 100 || resNoop.DomainCount != 3 {
		t.Fatalf("unexpected 2-RR unchanged-serial IXFR result: %+v", resNoop)
	}
	domains, serial, err = syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil || serial != 100 || !reflect.DeepEqual(domains, want100) {
		t.Fatalf("2-RR unchanged-serial IXFR modified bundle: got (%v, %d, err=%v), want (%v, 100)", domains, serial, err, want100)
	}

	// 4. Direct applyTransferRecords assertions for 3-RR malformed IXFR, 2-RR mismatched/unchanged IXFR, and 3-RR same-serial IXFR.
	if _, _, _, err := applyTransferRecords(DefaultKomdigiZone, true, 100, want100, []dns.RR{
		makeSOA(101), makeSOA(100), makeSOA(101),
	}); err == nil || !strings.Contains(err.Error(), "missing add SOA") {
		t.Fatalf("expected missing add SOA error for 3-RR malformed IXFR, got %v", err)
	}
	if _, _, _, err := applyTransferRecords(DefaultKomdigiZone, true, 100, want100, []dns.RR{
		makeSOA(101), makeSOA(101), makeSOA(101),
	}); err == nil {
		t.Fatal("expected error for 3-RR same-serial IXFR")
	}
	if _, _, _, err := applyTransferRecords(DefaultKomdigiZone, true, 100, want100, []dns.RR{
		makeSOA(101), makeSOA(101),
	}); err == nil {
		t.Fatal("expected error for 2-RR mismatched-serial IXFR")
	}
	noopDomains, noopSerial, noopMode, err := applyTransferRecords(DefaultKomdigiZone, true, 100, want100, []dns.RR{
		makeSOA(100), makeSOA(100),
	})
	if err != nil || noopMode != "noop" || noopSerial != 100 || !reflect.DeepEqual(noopDomains, want100) {
		t.Fatalf("expected direct 2-RR unchanged IXFR noop, got (%v, %d, %q, err=%v)", noopDomains, noopSerial, noopMode, err)
	}

	// 5. Direct unit check for RecordSyncError preserving existing SOASerial while setting LastError.
	syncer.RecordSyncError(ctx, DefaultKomdigiZone, fmt.Errorf("mirror peer unreachable"))
	dbState2, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil || dbState2.SOASerial != 100 || !strings.Contains(dbState2.LastError, "mirror peer unreachable") {
		t.Fatalf("RecordSyncError failed to preserve serial or set LastError: %+v err=%v", dbState2, err)
	}
}

func TestParseBulkBlocklist(t *testing.T) {
	t.Run("plain_domains", func(t *testing.T) {
		input := strings.Join([]string{
			"# Komdigi custom additions",
			"",
			"EVIL1.TEST",
			"*.evil2.test.",
			"evil1.test",
			"*.EVIL2.TEST",
			"not_a_domain",
			"http://bad.example.com/path",
			"192.168.1.1",
			"bad3.test # inline comment",
		}, "\n")

		prev, err := ParseBulkBlocklist(strings.NewReader(input), "")
		if err != nil {
			t.Fatalf("ParseBulkBlocklist plain failed: %v", err)
		}
		if prev.Format != "plain" {
			t.Fatalf("Format = %q, want %q", prev.Format, "plain")
		}
		want := []string{"evil1.test", "evil2.test", "bad3.test"}
		if !reflect.DeepEqual(prev.ValidDomains, want) {
			t.Fatalf("ValidDomains = %v, want %v", prev.ValidDomains, want)
		}
		if prev.DuplicateCount != 2 {
			t.Fatalf("DuplicateCount = %d, want 2", prev.DuplicateCount)
		}
		if prev.InvalidCount != 3 {
			t.Fatalf("InvalidCount = %d, want 3", prev.InvalidCount)
		}
	})

	t.Run("etc_hosts", func(t *testing.T) {
		input := strings.Join([]string{
			"# /etc/hosts blocklist",
			"127.0.0.1 localhost",
			"::1 localhost",
			"0.0.0.0 ad1.test # tracker",
			"127.0.0.1 AD2.TEST",
			"0.0.0.0 ad1.test",
			"0.0.0.0 bad_host_no_dot",
		}, "\n")

		prev, err := ParseBulkBlocklist(strings.NewReader(input), "")
		if err != nil {
			t.Fatalf("ParseBulkBlocklist hosts failed: %v", err)
		}
		if prev.Format != "hosts" {
			t.Fatalf("Format = %q, want %q", prev.Format, "hosts")
		}
		want := []string{"ad1.test", "ad2.test"}
		if !reflect.DeepEqual(prev.ValidDomains, want) {
			t.Fatalf("ValidDomains = %v, want %v", prev.ValidDomains, want)
		}
		if prev.DuplicateCount != 1 {
			t.Fatalf("DuplicateCount = %d, want 1", prev.DuplicateCount)
		}
		if prev.InvalidCount != 1 {
			t.Fatalf("InvalidCount = %d, want 1", prev.InvalidCount)
		}
	})

	t.Run("bind_rpz", func(t *testing.T) {
		input := strings.Join([]string{
			"$TTL 300",
			"$ORIGIN trustpositifkominfo.",
			"@ IN SOA ns1.komdigi.go.id. hostmaster.komdigi.go.id. (",
			"    100 ; serial",
			"    300 ; refresh",
			"    60  ; retry",
			"    86400 ; expire",
			"    300 ) ; minimum",
			"@ IN NS ns1.komdigi.go.id.",
			"judi1.test.trustpositifkominfo. IN CNAME .",
			"*.judi2.test 300 IN CNAME . ; wildcard",
			"judi1.test CNAME .",
			"allowed.test. IN CNAME rpz-passthru.",
			"32.1.2.3.4.rpz-ip.trustpositifkominfo. CNAME .",
		}, "\n")

		prev, err := ParseBulkBlocklist(strings.NewReader(input), "trustpositifkominfo")
		if err != nil {
			t.Fatalf("ParseBulkBlocklist rpz failed: %v", err)
		}
		if prev.Format != "rpz" {
			t.Fatalf("Format = %q, want %q", prev.Format, "rpz")
		}
		want := []string{"judi1.test", "judi2.test"}
		if !reflect.DeepEqual(prev.ValidDomains, want) {
			t.Fatalf("ValidDomains = %v, want %v", prev.ValidDomains, want)
		}
		if prev.DuplicateCount != 1 {
			t.Fatalf("DuplicateCount = %d, want 1", prev.DuplicateCount)
		}
		if prev.InvalidCount != 1 {
			t.Fatalf("InvalidCount = %d, want 1", prev.InvalidCount)
		}
	})
}

func TestKomdigiSyncerConcurrentSyncOnce(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := startMockRPZServer(t)
	srv.setState(100, "axfr", []string{
		"judi1.test.trustpositifkominfo.",
		"judi2.test.trustpositifkominfo.",
	}, 0, nil, nil)

	syncer := NewSyncer(dataDir, "ns1", st)
	cfg := KomdigiConfig{
		Enabled:             true,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{srv.tcpAddr},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	results := make(chan SyncResult, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, syncErr := syncer.SyncOnce(ctx, cfg)
			if syncErr != nil {
				errs <- syncErr
				return
			}
			results <- res
		}()
	}
	wg.Wait()
	close(errs)
	close(results)

	for syncErr := range errs {
		t.Fatalf("concurrent SyncOnce failed: %v", syncErr)
	}

	changedCount := 0
	for res := range results {
		if res.Serial != 100 || res.DomainCount != 2 {
			t.Fatalf("unexpected concurrent result: %+v", res)
		}
		if res.Changed {
			changedCount++
		}
	}
	if changedCount != 1 {
		t.Fatalf("expected exactly 1 Changed=true result across concurrent calls, got %d", changedCount)
	}
	if srv.xfrCount.Load() != 1 {
		t.Fatalf("expected exactly 1 AXFR transfer across concurrent calls, got %d", srv.xfrCount.Load())
	}

	domains, serial, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains failed: %v", err)
	}
	if serial != 100 || !reflect.DeepEqual(domains, []string{"judi1.test", "judi2.test"}) {
		t.Fatalf("final LoadDomains = (%v, %d), want ([judi1.test judi2.test], 100)", domains, serial)
	}
}

func TestKomdigiSyncerDiskSerialPrecedenceOverStaleDB(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := startMockRPZServer(t)
	syncer := NewSyncer(dataDir, "ns1", st)
	cfg := KomdigiConfig{
		Enabled:             true,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{srv.tcpAddr},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
	}

	// Simulate disk bundle already updated to serial 101 while SQLite remains stale at 100.
	bundleSHA101, err := writeBundleAtomic(syncer.BundlePath(DefaultKomdigiZone), 101, []string{"judi1.test", "judi4.test"})
	if err != nil {
		t.Fatalf("writeBundleAtomic: %v", err)
	}
	if err := st.UpsertKomdigiSyncState(ctx, store.KomdigiSyncState{
		Zone:         DefaultKomdigiZone,
		SOASerial:    100,
		DomainCount:  2,
		LastSyncAt:   1000,
		LastSyncMode: "axfr",
		SourceNodeID: "ns1",
		BundleSHA256: "stale-sha",
	}); err != nil {
		t.Fatalf("UpsertKomdigiSyncState: %v", err)
	}

	// 1. Remote server is at 101: must recognize disk serial 101, skip transfer, and heal DB.
	srv.setState(101, "axfr", []string{"judi1.test.trustpositifkominfo.", "judi4.test.trustpositifkominfo."}, 0, nil, nil)
	resNoop, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce noop failed: %v", err)
	}
	if resNoop.Changed || resNoop.Serial != 101 || resNoop.TransferMode != "noop" || resNoop.BundleSHA256 != bundleSHA101 {
		t.Fatalf("expected noop at disk serial 101, got %+v", resNoop)
	}
	if srv.xfrCount.Load() != 0 {
		t.Fatalf("expected 0 transfers when disk serial matches remote 101, got %d", srv.xfrCount.Load())
	}
	healed, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if healed.SOASerial != 101 || healed.BundleSHA256 != bundleSHA101 {
		t.Fatalf("expected healed DB serial 101 and sha %s, got %+v", bundleSHA101, healed)
	}

	// 2. Reset DB back to stale 100 while disk is 101, advance server to 102 via IXFR (101 -> 102):
	// SyncOnce must request IXFR=101 (not 100) and apply delta cleanly against disk domains.
	if err := st.UpsertKomdigiSyncState(ctx, store.KomdigiSyncState{
		Zone:         DefaultKomdigiZone,
		SOASerial:    100,
		DomainCount:  2,
		LastSyncAt:   1000,
		LastSyncMode: "axfr",
		SourceNodeID: "ns1",
		BundleSHA256: "stale-sha",
	}); err != nil {
		t.Fatalf("UpsertKomdigiSyncState stale: %v", err)
	}

	srv.setState(102, "ixfr", nil, 101,
		[]string{"judi1.test.trustpositifkominfo."},
		[]string{"judi5.test.trustpositifkominfo."},
	)
	resIXFR, err := syncer.SyncOnce(ctx, cfg)
	if err != nil {
		t.Fatalf("SyncOnce IXFR from disk serial 101 failed: %v", err)
	}
	if !resIXFR.Changed || resIXFR.Serial != 102 || resIXFR.TransferMode != "ixfr" {
		t.Fatalf("unexpected IXFR result: %+v", resIXFR)
	}
	if gotReqSerial := srv.lastIxfrSerial.Load(); gotReqSerial != 101 {
		t.Fatalf("expected IXFR request serial 101 (from disk bundle), got %d", gotReqSerial)
	}
	domains102, serial102, err := syncer.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains 102 failed: %v", err)
	}
	if serial102 != 102 || !reflect.DeepEqual(domains102, []string{"judi4.test", "judi5.test"}) {
		t.Fatalf("LoadDomains 102 = (%v, %d), want ([judi4.test judi5.test], 102)", domains102, serial102)
	}
}

func TestKomdigiSyncerTimeoutPersistsLastError(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := startMockRPZServer(t)
	srv.setState(100, "axfr", []string{"judi1.test.trustpositifkominfo."}, 0, nil, nil)

	syncer := NewSyncer(dataDir, "ns1", st)
	cfg := KomdigiConfig{
		Enabled:             true,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{srv.tcpAddr},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
	}

	if _, err := syncer.SyncOnce(ctx, cfg); err != nil {
		t.Fatalf("initial SyncOnce failed: %v", err)
	}

	// Make SOA responses sleep longer than the caller context deadline.
	srv.mu.Lock()
	srv.soaDelay = 250 * time.Millisecond
	srv.mu.Unlock()
	t.Cleanup(func() {
		srv.mu.Lock()
		srv.soaDelay = 0
		srv.mu.Unlock()
	})

	timeoutCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()

	if _, err := syncer.SyncOnce(timeoutCtx, cfg); err == nil {
		t.Fatal("expected timeout error from SyncOnce, got nil")
	}

	dbState, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if dbState.SOASerial != 100 {
		t.Fatalf("expected preserved SOASerial=100, got %d", dbState.SOASerial)
	}
	if dbState.LastError == "" {
		t.Fatal("expected LastError to be persisted even when caller context timed out")
	}
}

func ExampleSyncResult() {
	fmt.Println(DefaultKomdigiZone)
	// Output: trustpositifkominfo
}
