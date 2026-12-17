package unbound

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/miekg/dns"
)

type recordedCmd struct {
	name string
	args []string
}

type mockRunner struct {
	mu   sync.Mutex
	cmds []recordedCmd
	fn   func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	m.mu.Lock()
	cp := make([]string, len(args))
	copy(cp, args)
	m.cmds = append(m.cmds, recordedCmd{name: name, args: cp})
	fn := m.fn
	m.mu.Unlock()

	if fn != nil {
		return fn(ctx, name, args...)
	}
	return nil, nil
}

func (m *mockRunner) commands() []recordedCmd {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCmd, len(m.cmds))
	copy(out, m.cmds)
	return out
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestAutoTuneConfig(t *testing.T) {
	small := AutoTuneConfig(0, 0)
	if small.ListenAddr != "127.0.0.1@5353" {
		t.Fatalf("expected default ListenAddr 127.0.0.1@5353, got %q", small.ListenAddr)
	}
	if small.ControlAddr != "127.0.0.1@8953" {
		t.Fatalf("expected default ControlAddr 127.0.0.1@8953, got %q", small.ControlAddr)
	}
	if small.ServeExpiredTTL != 86400 {
		t.Fatalf("expected ServeExpiredTTL 86400, got %d", small.ServeExpiredTTL)
	}
	if small.NumThreads < 1 || small.MsgCacheSizeMB < 16 || small.RRSetCacheSizeMB < 32 {
		t.Fatalf("unexpected small auto-tune values: %+v", small)
	}
	if !small.Prefetch || !small.PrefetchKey || !small.QnameMinimisation || !small.ServeExpired {
		t.Fatalf("expected resolver hardening/prefetch flags enabled: %+v", small)
	}

	large := AutoTuneConfig(8, 16384)
	if large.NumThreads != 8 {
		t.Fatalf("expected 8 threads, got %d", large.NumThreads)
	}
	if large.RRSetCacheSizeMB != large.MsgCacheSizeMB*2 {
		t.Fatalf("expected rrset cache = 2x msg cache, got msg=%d rrset=%d", large.MsgCacheSizeMB, large.RRSetCacheSizeMB)
	}
	if large.MsgCacheSizeMB <= small.MsgCacheSizeMB {
		t.Fatalf("expected larger RAM to scale cache: small=%d large=%d", small.MsgCacheSizeMB, large.MsgCacheSizeMB)
	}
	if !large.SoReuseport {
		t.Fatalf("expected SoReuseport true for multi-core")
	}
}

func TestRenderConfigLoopbackAndSecurity(t *testing.T) {
	cfg := AutoTuneConfig(4, 4096)
	rendered, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}

	required := []string{
		"interface: 127.0.0.1@5353",
		"access-control: 127.0.0.0/8 allow",
		"access-control: 0.0.0.0/0 refuse",
		"access-control: ::1/128 allow",
		"access-control: ::/0 refuse",
		"harden-glue: yes",
		"harden-dnssec-stripped: yes",
		"qname-minimisation: yes",
		"prefetch: yes",
		"prefetch-key: yes",
		"serve-expired: yes",
		"serve-expired-ttl: 86400",
		"control-enable: yes",
		"control-interface: 127.0.0.1",
		"control-port: 8953",
	}
	for _, want := range required {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered config missing %q:\n%s", want, rendered)
		}
	}

	lines := strings.Split(strings.TrimSpace(rendered), "\n")
	if len(lines) > 45 {
		t.Errorf("rendered config should remain concise (~35 lines), got %d lines", len(lines))
	}

	validAddrs := []struct {
		listen      string
		control     string
		wantListen  string
		wantCtrlIP  string
		wantCtrlPrt string
	}{
		{"127.0.0.1:5353", "127.0.0.1:8953", "interface: 127.0.0.1@5353", "control-interface: 127.0.0.1", "control-port: 8953"},
		{"127.0.0.1", "127.0.0.1", "interface: 127.0.0.1@5353", "control-interface: 127.0.0.1", "control-port: 8953"},
		{"::1@5353", "::1@8953", "interface: ::1@5353", "control-interface: ::1", "control-port: 8953"},
		{"[::1]:5354", "[::1]@8954", "interface: ::1@5354", "control-interface: ::1", "control-port: 8954"},
		{"::1", "::1", "interface: ::1@5353", "control-interface: ::1", "control-port: 8953"},
	}
	for _, tc := range validAddrs {
		c := AutoTuneConfig(2, 2048)
		c.ListenAddr = tc.listen
		c.ControlAddr = tc.control
		out, err := RenderConfig(c)
		if err != nil {
			t.Fatalf("expected valid loopback (%q, %q), got error: %v", tc.listen, tc.control, err)
		}
		if !strings.Contains(out, tc.wantListen) || !strings.Contains(out, tc.wantCtrlIP) || !strings.Contains(out, tc.wantCtrlPrt) {
			t.Fatalf("unexpected rendered output for (%q, %q):\n%s", tc.listen, tc.control, out)
		}
	}

	invalidAddrs := []string{
		"",
		"0.0.0.0@5353",
		"0.0.0.0:5353",
		"::@5353",
		"[::]:5353",
		"192.168.1.10@5353",
		"10.0.0.1:5353",
		"127.0.0.2@5353",
		"localhost@5353",
		"::ffff:127.0.0.1@5353",
		"127.0.0.1@0",
		"127.0.0.1@70000",
		"127.0.0.1@5353\naccess-control: 0.0.0.0/0 allow",
	}
	for _, bad := range invalidAddrs {
		c1 := AutoTuneConfig(2, 2048)
		c1.ListenAddr = bad
		if _, err := RenderConfig(c1); err == nil {
			t.Errorf("expected RenderConfig to reject non-loopback/invalid ListenAddr %q", bad)
		}

		c2 := AutoTuneConfig(2, 2048)
		c2.ControlAddr = bad
		if _, err := RenderConfig(c2); err == nil {
			t.Errorf("expected RenderConfig to reject non-loopback/invalid ControlAddr %q", bad)
		}
	}
}

func TestManagerApplyCheckconfFailsLeavesExistingConfigUntouched(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "deka-dns.conf")
	const initialConf = "# initial-working-config\n"
	if err := os.WriteFile(confPath, []byte(initialConf), 0o644); err != nil {
		t.Fatalf("write initial conf: %v", err)
	}

	st := openTestStore(t)
	var stagedPath string
	runner := &mockRunner{
		fn: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "unbound-checkconf" && len(args) > 0 {
				stagedPath = args[0]
				return []byte("syntax error in config"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}

	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		return nil
	})

	_, err := mgr.Apply(context.Background(), AutoTuneConfig(2, 2048), "admin", "bad config")
	if err == nil {
		t.Fatal("expected Apply to fail when unbound-checkconf fails")
	}

	gotBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read active conf: %v", err)
	}
	if string(gotBytes) != initialConf {
		t.Fatalf("active config was modified! got %q, want %q", string(gotBytes), initialConf)
	}

	if stagedPath == "" || stagedPath == confPath {
		t.Fatalf("expected unbound-checkconf to run against staging temp file, got %q", stagedPath)
	}
	if _, err := os.Stat(stagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected staging temp file %q to be cleaned up, stat err=%v", stagedPath, err)
	}

	for _, cmd := range runner.commands() {
		if cmd.name == "unbound-control" {
			t.Fatalf("unbound-control must not be called when unbound-checkconf fails: %+v", cmd)
		}
	}

	snaps, err := st.ListUnboundSnapshots(context.Background(), 50)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 0 {
		t.Fatalf("expected 0 snapshots persisted on checkconf failure, got %d", len(snaps))
	}
}

func TestManagerApplyProbeFailsAutoRollbackWithPriorConfig(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "deka-dns.conf")
	const initialConf = "# previous-working-config\n"
	if err := os.WriteFile(confPath, []byte(initialConf), 0o644); err != nil {
		t.Fatalf("write initial conf: %v", err)
	}

	st := openTestStore(t)
	runner := &mockRunner{}
	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		return errors.New("dns probe timeout")
	})

	_, err := mgr.Apply(context.Background(), AutoTuneConfig(4, 4096), "admin", "broken runtime")
	if err == nil {
		t.Fatal("expected Apply to fail when DNSProber fails")
	}

	gotBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read active conf: %v", err)
	}
	if string(gotBytes) != initialConf {
		t.Fatalf("expected active config auto-rolled back to %q, got %q", initialConf, string(gotBytes))
	}

	reloadCount := 0
	for _, cmd := range runner.commands() {
		if cmd.name == "unbound-control" && slices.Contains(cmd.args, "reload") {
			reloadCount++
		}
	}
	if reloadCount != 2 {
		t.Fatalf("expected 2 unbound-control reload calls (apply + rollback), got %d (%+v)", reloadCount, runner.commands())
	}

	snaps, err := st.ListUnboundSnapshots(context.Background(), 50)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != 0 {
		t.Fatalf("expected failed Apply not to persist broken snapshot, got %d", len(snaps))
	}
}

func TestManagerApplyProbeFailsAutoRollbackWithoutPriorConfig(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "nested", "deka-dns.conf")

	st := openTestStore(t)
	runner := &mockRunner{}
	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		return errors.New("probe failed")
	})

	_, err := mgr.Apply(context.Background(), AutoTuneConfig(2, 2048), "admin", "first apply fails")
	if err == nil {
		t.Fatal("expected Apply to fail when probe fails")
	}

	if _, statErr := os.Stat(confPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected broken config %q to be removed when no prior file existed, stat err=%v", confPath, statErr)
	}
}

func TestManagerApplySuccessRetention50AndRollback(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "deka-dns.conf")

	st := openTestStore(t)
	runner := &mockRunner{}
	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		return nil
	})

	ctx := context.Background()
	var keptIDs []string
	for i := 1; i <= 55; i++ {
		cfg := AutoTuneConfig(i%8+1, 2048+i*64)
		snap, err := mgr.Apply(ctx, cfg, "operator", "apply")
		if err != nil {
			t.Fatalf("Apply %d failed: %v", i, err)
		}
		keptIDs = append(keptIDs, snap.ID)
	}

	snaps, err := st.ListUnboundSnapshots(ctx, 100)
	if err != nil {
		t.Fatalf("ListUnboundSnapshots failed: %v", err)
	}
	if len(snaps) != 50 {
		t.Fatalf("expected 50 retained snapshots, got %d", len(snaps))
	}

	targetSnap, err := st.GetUnboundSnapshot(ctx, keptIDs[10])
	if err != nil {
		t.Fatalf("GetUnboundSnapshot(%q) failed: %v", keptIDs[10], err)
	}

	restored, err := mgr.Rollback(ctx, targetSnap.ID, "admin")
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if restored.ConfigText != targetSnap.ConfigText {
		t.Fatalf("Rollback ConfigText mismatch")
	}
	if restored.CreatedBy != "admin" {
		t.Fatalf("expected CreatedBy=admin, got %q", restored.CreatedBy)
	}

	diskBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read confPath: %v", err)
	}
	if string(diskBytes) != targetSnap.ConfigText {
		t.Fatalf("disk config does not match target snapshot")
	}

	if _, err := mgr.Rollback(ctx, "nonexistent-id", "admin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected store.ErrNotFound for missing snapshot, got %v", err)
	}

	// Verify Rollback also auto-restores pre-rollback config if post-rollback probe fails.
	failProbe := false
	mgrProbeSwitch := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		if failProbe {
			return errors.New("probe failed during rollback")
		}
		return nil
	})
	otherSnap, err := st.GetUnboundSnapshot(ctx, keptIDs[20])
	if err != nil {
		t.Fatalf("GetUnboundSnapshot(%q) failed: %v", keptIDs[20], err)
	}
	failProbe = true
	if _, err := mgrProbeSwitch.Rollback(ctx, otherSnap.ID, "admin"); err == nil {
		t.Fatal("expected Rollback to fail when post-rollback probe fails")
	}
	diskAfterFailedRollback, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read confPath after failed rollback: %v", err)
	}
	if string(diskAfterFailedRollback) != targetSnap.ConfigText {
		t.Fatalf("expected failed Rollback to restore pre-rollback config")
	}
}

func TestManagerApplyReloadFailsAutoRollbackAndPathInjectionRejected(t *testing.T) {
	c := AutoTuneConfig(2, 2048)
	c.RootHintsPath = "/etc/unbound/root.hints\"\nserver:\n  access-control: 0.0.0.0/0 allow"
	if _, err := RenderConfig(c); err == nil {
		t.Fatal("expected RenderConfig to reject quote/newline injection in RootHintsPath")
	}
	c2 := AutoTuneConfig(2, 2048)
	c2.AutoTrustAnchorPath = "/var/lib/unbound/root.key\n"
	if _, err := RenderConfig(c2); err == nil {
		t.Fatal("expected RenderConfig to reject newline in AutoTrustAnchorPath")
	}

	dir := t.TempDir()
	confPath := filepath.Join(dir, "deka-dns.conf")
	const initialConf = "# initial-before-reload-fail\n"
	if err := os.WriteFile(confPath, []byte(initialConf), 0o644); err != nil {
		t.Fatalf("write initial conf: %v", err)
	}

	st := openTestStore(t)
	reloadCalls := 0
	runner := &mockRunner{
		fn: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "unbound-control" && slices.Contains(args, "reload") {
				reloadCalls++
				if reloadCalls == 1 {
					return []byte("reload failed"), errors.New("exit status 1")
				}
			}
			return nil, nil
		},
	}
	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", st, runner, func(ctx context.Context, addr string) error {
		return nil
	})

	if _, err := mgr.Apply(context.Background(), AutoTuneConfig(2, 2048), "admin", "reload fail"); err == nil {
		t.Fatal("expected Apply to fail when unbound-control reload fails")
	}
	got, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read confPath: %v", err)
	}
	if string(got) != initialConf {
		t.Fatalf("expected active config restored after reload failure, got %q", string(got))
	}
	if reloadCalls != 2 {
		t.Fatalf("expected 2 reload calls (failed apply + rollback), got %d", reloadCalls)
	}
}

func TestManagerFlushAndStats(t *testing.T) {
	st := openTestStore(t)
	runner := &mockRunner{
		fn: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "unbound-control" && slices.Contains(args, "stats_noreset") {
				return []byte("# comment\ntotal.num.queries=1234\ntotal.num.cachehits=900\n\nnum.query.type.A=800\n"), nil
			}
			return nil, nil
		},
	}
	mgr := NewManager(filepath.Join(t.TempDir(), "deka-dns.conf"), "127.0.0.1@8953", "127.0.0.1:5353", st, runner, nil)

	ctx := context.Background()
	stats, err := mgr.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if stats["total.num.queries"] != "1234" || stats["total.num.cachehits"] != "900" || stats["num.query.type.A"] != "800" {
		t.Fatalf("unexpected parsed stats: %+v", stats)
	}

	if err := mgr.FlushZone(ctx, "example.com."); err != nil {
		t.Fatalf("FlushZone failed: %v", err)
	}
	if err := mgr.FlushAll(ctx); err != nil {
		t.Fatalf("FlushAll failed: %v", err)
	}
	if err := mgr.FlushZone(ctx, ""); err == nil {
		t.Fatal("expected error for empty zone")
	}
	if err := mgr.FlushZone(ctx, "-flag"); err == nil {
		t.Fatal("expected error for flag-like zone")
	}

	cmds := runner.commands()
	var sawFlushExample, sawFlushRoot bool
	for _, c := range cmds {
		if c.name == "unbound-control" {
			if slices.Contains(c.args, "flush_zone") && slices.Contains(c.args, "example.com.") {
				sawFlushExample = true
			}
			if slices.Contains(c.args, "flush_zone") && slices.Contains(c.args, ".") {
				sawFlushRoot = true
			}
		}
	}
	if !sawFlushExample || !sawFlushRoot {
		t.Fatalf("expected flush_zone example.com. and flush_zone ., got commands: %+v", cmds)
	}
}

func TestDefaultDNSProberAgainstLocalUDPServer(t *testing.T) {
	startDNS := func(rcode int) (string, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		srv := &dns.Server{
			PacketConn: pc,
			Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				resp := new(dns.Msg)
				resp.SetReply(r)
				resp.Rcode = rcode
				if rcode == dns.RcodeSuccess && len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("127.0.0.1"),
					})
				}
				_ = w.WriteMsg(resp)
			}),
		}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = srv.ActivateAndServe() }()
		<-ready
		return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
	}

	okAddr, stopOK := startDNS(dns.RcodeSuccess)
	defer stopOK()
	mgrOK := NewManager(filepath.Join(t.TempDir(), "deka.conf"), "127.0.0.1@8953", okAddr, nil, nil, nil)
	if err := mgrOK.prober(context.Background(), okAddr); err != nil {
		t.Fatalf("expected default prober to succeed on RcodeSuccess, got: %v", err)
	}

	failAddr, stopFail := startDNS(dns.RcodeServerFailure)
	defer stopFail()
	mgrFail := NewManager(filepath.Join(t.TempDir(), "deka.conf"), "127.0.0.1@8953", failAddr, nil, nil, nil)
	if err := mgrFail.prober(context.Background(), failAddr); err == nil {
		t.Fatal("expected default prober to fail on RcodeServerFailure")
	}
}

func TestConfigJSONSnakeCaseRoundTrip(t *testing.T) {
	cfg := AutoTuneConfig(4, 4096)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal Config failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal Config map failed: %v", err)
	}
	wantKeys := []string{
		"listen_addr",
		"control_addr",
		"num_threads",
		"msg_cache_size_mb",
		"rrset_cache_size_mb",
		"outgoing_range",
		"so_reuseport",
		"prefetch",
		"prefetch_key",
		"qname_minimisation",
		"serve_expired",
		"serve_expired_ttl",
		"root_hints_path",
		"auto_trust_anchor_path",
	}
	for _, k := range wantKeys {
		if _, ok := m[k]; !ok {
			t.Fatalf("expected snake_case JSON key %q in unbound.Config, got %s", k, string(raw))
		}
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal Config round-trip failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, cfg) {
		t.Fatalf("Config JSON round-trip mismatch: got %+v, want %+v", decoded, cfg)
	}
}

func TestRenderConfigDefaultOmitsForwardZone(t *testing.T) {
	cfg := AutoTuneConfig(4, 4096)
	rendered, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	for _, forbidden := range []string{"forward-zone:", "forward-addr:", "edns-buffer-size:", "max-udp-size:", "module-config:"} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("default config must omit %q, got:\n%s", forbidden, rendered)
		}
	}
}

func TestRenderConfigWithForwardersAndOptions(t *testing.T) {
	cfg := AutoTuneConfig(4, 4096)
	cfg.EDNSBufferSize = 2048
	cfg.DisableDNSSEC = true
	cfg.Forwarders = []string{
		"203.119.13.77",
		"203.119.13.78:53",
		"[2001:4860:4860::8888]@53",
		"203.119.13.77",
		"   ",
	}
	cfg.ForwardFirst = true

	rendered, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig with forwarders failed: %v", err)
	}

	required := []string{
		"edns-buffer-size: 2048",
		"max-udp-size: 2048",
		`module-config: "iterator"`,
		"harden-dnssec-stripped: no",
		"forward-zone:",
		`name: "."`,
		"forward-first: yes",
		"forward-addr: 203.119.13.77",
		"forward-addr: 203.119.13.78@53",
		"forward-addr: 2001:4860:4860::8888@53",
	}
	for _, line := range required {
		if !strings.Contains(rendered, line) {
			t.Fatalf("rendered config missing %q:\n%s", line, rendered)
		}
	}
	if strings.Contains(rendered, "auto-trust-anchor-file:") {
		t.Fatalf("auto-trust-anchor-file must be omitted when DisableDNSSEC=true:\n%s", rendered)
	}
	if strings.Count(rendered, "forward-addr: 203.119.13.77") != 1 {
		t.Fatalf("duplicate forwarder was not deduplicated:\n%s", rendered)
	}
}

func TestRenderConfigRejectsInvalidForwardersAndBufferSize(t *testing.T) {
	badForwarders := []string{
		"127.0.0.1",
		"::1",
		"127.0.0.1@5353",
		"0.0.0.0",
		"::",
		"dns.google",
		"8.8.8.8\nserver:",
		"203.119.13.77:99999",
		"203.119.13.77@0",
	}
	for _, fw := range badForwarders {
		cfg := AutoTuneConfig(2, 1024)
		cfg.Forwarders = []string{fw}
		if _, err := RenderConfig(cfg); err == nil {
			t.Fatalf("expected RenderConfig to reject forwarder %q", fw)
		}
	}

	for _, badBuf := range []int{-1, 256, 8192} {
		cfg := AutoTuneConfig(2, 1024)
		cfg.EDNSBufferSize = badBuf
		if _, err := RenderConfig(cfg); err == nil {
			t.Fatalf("expected RenderConfig to reject edns_buffer_size=%d", badBuf)
		}
	}
}
