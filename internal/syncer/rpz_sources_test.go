package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/miekg/dns"
)

// zoneServer is a small in-process authoritative server that answers SOA and AXFR for one zone.
type zoneServer struct {
	zone   string
	addr   string
	mu     sync.Mutex
	serial uint32
	names  []string
	hits   atomic.Int32
	udp    *dns.Server
	tcp    *dns.Server
}

func startZoneServer(t *testing.T, zone string, serial uint32, names []string) *zoneServer {
	t.Helper()
	z := &zoneServer{zone: dns.Fqdn(zone), serial: serial, names: append([]string(nil), names...)}
	mux := dns.NewServeMux()
	mux.HandleFunc(z.zone, z.handle)

	var (
		pc net.PacketConn
		ln net.Listener
	)
	for attempt := 0; attempt < 10; attempt++ {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		z.addr = ln.Addr().String()
		pc, err = net.ListenPacket("udp", z.addr)
		if err == nil {
			break
		}
		_ = ln.Close()
		ln = nil
	}
	if ln == nil || pc == nil {
		t.Fatal("failed to allocate a matching UDP/TCP loopback port")
	}
	udpReady, tcpReady := make(chan struct{}), make(chan struct{})
	z.udp = &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: func() { close(udpReady) }}
	z.tcp = &dns.Server{Listener: ln, Handler: mux, NotifyStartedFunc: func() { close(tcpReady) }}
	go func() { _ = z.udp.ActivateAndServe() }()
	go func() { _ = z.tcp.ActivateAndServe() }()
	<-udpReady
	<-tcpReady
	t.Cleanup(z.stop)
	return z
}

func (z *zoneServer) stop() {
	_ = z.udp.Shutdown()
	_ = z.tcp.Shutdown()
}

func (z *zoneServer) set(serial uint32, names []string) {
	z.mu.Lock()
	z.serial = serial
	z.names = append([]string(nil), names...)
	z.mu.Unlock()
}

func (z *zoneServer) handle(w dns.ResponseWriter, r *dns.Msg) {
	z.hits.Add(1)
	if len(r.Question) == 0 {
		return
	}
	z.mu.Lock()
	serial := z.serial
	names := append([]string(nil), z.names...)
	z.mu.Unlock()

	soa := &dns.SOA{
		Hdr: dns.RR_Header{Name: z.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns.example.test.", Mbox: "noc.example.test.",
		Serial: serial, Refresh: 300, Retry: 60, Expire: 86400, Minttl: 60,
	}
	if qt := r.Question[0].Qtype; qt == dns.TypeAXFR || qt == dns.TypeIXFR {
		rrs := []dns.RR{soa}
		for _, n := range names {
			rrs = append(rrs, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: n + "." + z.zone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: ".",
			})
		}
		rrs = append(rrs, soa)
		ch := make(chan *dns.Envelope, 1)
		ch <- &dns.Envelope{RR: rrs}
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
}

func putSources(t *testing.T, st *store.Store, version int64, sources []rpz.Source) {
	t.Helper()
	raw, err := json.Marshal(sources)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(context.Background(), store.ClusterPolicy{
		Key: KeyRPZSources, PayloadJSON: string(raw), Version: version, UpdatedLamport: version, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
}

func directSource(id, zone, addr string, enabled bool) rpz.Source {
	return rpz.Source{
		ID: id, Name: id, Zone: zone, Servers: []string{addr},
		PollIntervalSeconds: 300, Mode: rpz.ModeDirectPull, Enabled: enabled,
	}
}

type rpzFixture struct {
	coord *Coordinator
	st    *store.Store
	ipc   *mockEdgeIPC
}

func newRPZFixture(t *testing.T) rpzFixture {
	t.Helper()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleRPZPuller)
	ipc := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(ipc.sockPath, 2*time.Second)
	syncer := rpz.NewKomdigiSyncer(dataDir, "ns1", st)
	return rpzFixture{
		coord: NewCoordinator(dataDir, st, mgr, bundle, edgeClient, syncer, nil, 2*time.Second),
		st:    st,
		ipc:   ipc,
	}
}

func TestRPZSourcesMergeIntoOneSnapshot(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test", "shared.test"})
	b := startZoneServer(t, "beta.block", 20, []string{"two.test", "shared.test"})
	putSources(t, fx.st, 1, []rpz.Source{
		directSource("alpha", "alpha.block", a.addr, true),
		directSource("beta", "beta.block", b.addr, true),
	})

	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil {
		t.Fatalf("PullRPZSources: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected one result per enabled source, got %d", len(results))
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("source %s failed: %v", r.SourceID, r.Err)
		}
	}
	if n := len(fx.ipc.reloads()); n != 1 {
		t.Fatalf("both sources must be applied with a single edge reload, got %d", n)
	}

	hdr, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath())
	want := []string{"one.test", "shared.test", "two.test"}
	if !sort.StringsAreSorted(domains) || strings.Join(domains, ",") != strings.Join(want, ",") {
		t.Fatalf("snapshot must hold the deduplicated union, got %v", domains)
	}
	wantSerial := rpz.CombinedSerial([]rpz.SourceSerial{{ID: "alpha", Serial: 10}, {ID: "beta", Serial: 20}})
	if hdr.KomdigiSerial != wantSerial {
		t.Fatalf("header serial = %d, want the combined serial %d", hdr.KomdigiSerial, wantSerial)
	}
}

func TestRPZSourceFailureKeepsTheOtherSourcesAndTheLastGoodList(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test"})
	b := startZoneServer(t, "beta.block", 20, []string{"two.test"})
	putSources(t, fx.st, 1, []rpz.Source{
		directSource("alpha", "alpha.block", a.addr, true),
		directSource("beta", "beta.block", b.addr, true),
	})
	if _, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{}); err != nil {
		t.Fatalf("first pull: %v", err)
	}

	b.stop()
	a.set(11, []string{"one.test", "three.test"})
	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil {
		t.Fatalf("a failing source must not fail the whole pull: %v", err)
	}
	byID := map[string]SourcePullResult{}
	for _, r := range results {
		byID[r.SourceID] = r
	}
	if byID["alpha"].Err != nil || !byID["alpha"].Result.Changed {
		t.Fatalf("alpha must still update: %+v", byID["alpha"])
	}
	if byID["beta"].Err == nil {
		t.Fatal("beta is down, its result must carry the error")
	}

	_, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath())
	if strings.Join(domains, ",") != "one.test,three.test,two.test" {
		t.Fatalf("beta's last good list must stay blocked while alpha updates, got %v", domains)
	}
	stBeta, err := fx.st.GetKomdigiSyncState(ctx, "beta")
	if err != nil || strings.TrimSpace(stBeta.LastError) == "" || stBeta.DomainCount != 1 {
		t.Fatalf("beta must record its error and keep its last good state: %+v err=%v", stBeta, err)
	}
	stAlpha, err := fx.st.GetKomdigiSyncState(ctx, "alpha")
	if err != nil || stAlpha.LastError != "" || stAlpha.SOASerial != 11 {
		t.Fatalf("alpha state wrong: %+v err=%v", stAlpha, err)
	}
}

func TestRPZDisabledSourceIsNeitherSyncedNorBlocked(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test"})
	b := startZoneServer(t, "beta.block", 20, []string{"two.test"})
	putSources(t, fx.st, 1, []rpz.Source{
		directSource("alpha", "alpha.block", a.addr, true),
		directSource("beta", "beta.block", b.addr, false),
	})

	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil || len(results) != 1 || results[0].SourceID != "alpha" {
		t.Fatalf("only the enabled source may be pulled, got %+v err=%v", results, err)
	}
	if b.hits.Load() != 0 {
		t.Fatalf("a disabled source must not be contacted, saw %d request(s)", b.hits.Load())
	}
	_, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath())
	if strings.Join(domains, ",") != "one.test" {
		t.Fatalf("a disabled source must not be compiled, got %v", domains)
	}
}

func TestRPZSourcesPolicyTakesPrecedenceOverTheLegacyConfig(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	legacy := startZoneServer(t, rpz.DefaultKomdigiZone, 5, []string{"legacy.test"})
	fresh := startZoneServer(t, "fresh.block", 9, []string{"fresh.test"})

	legacyJSON, _ := json.Marshal(rpz.KomdigiConfig{
		Enabled: true, Zone: rpz.DefaultKomdigiZone, PrimaryServers: []string{legacy.addr}, Mode: rpz.ModeDirectPull,
	})
	if err := fx.st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: KeyKomdigiConfig, PayloadJSON: string(legacyJSON), Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	putSources(t, fx.st, 2, []rpz.Source{directSource("fresh", "fresh.block", fresh.addr, true)})

	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil || len(results) != 1 || results[0].SourceID != "fresh" {
		t.Fatalf("the new policy must win, got %+v err=%v", results, err)
	}
	if legacy.hits.Load() != 0 {
		t.Fatal("the legacy configuration must be ignored once rpz_sources exists")
	}
}

func TestRPZLegacyConfigIsReadAsOneSource(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	legacy := startZoneServer(t, rpz.DefaultKomdigiZone, 5, []string{"legacy.test"})
	legacyJSON, _ := json.Marshal(rpz.KomdigiConfig{
		Enabled: true, Zone: rpz.DefaultKomdigiZone, PrimaryServers: []string{legacy.addr}, Mode: rpz.ModeDirectPull,
	})
	if err := fx.st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: KeyKomdigiConfig, PayloadJSON: string(legacyJSON), Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	sources, err := fx.coord.LoadRPZSources(ctx)
	if err != nil || len(sources) != 1 || sources[0].ID != rpz.DefaultKomdigiZone || !sources[0].Enabled {
		t.Fatalf("legacy config must load as one enabled source, got %+v err=%v", sources, err)
	}
	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil || len(results) != 1 || results[0].Err != nil || results[0].Result.DomainCount != 1 {
		t.Fatalf("legacy source must sync, got %+v err=%v", results, err)
	}
}

func TestRPZWithNoSourcesMakesNoConnectionAndNoReload(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	sources, err := fx.coord.LoadRPZSources(ctx)
	if err != nil || len(sources) != 0 {
		t.Fatalf("a fresh cluster has no sources, got %+v err=%v", sources, err)
	}
	results, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{})
	if err != nil || len(results) != 0 {
		t.Fatalf("nothing to pull, got %+v err=%v", results, err)
	}
	if n := len(fx.ipc.reloads()); n != 0 {
		t.Fatalf("no sources must not trigger an edge reload, got %d", n)
	}
}

func TestPullRPZSourcesDueOnlyHonoursEachPollInterval(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test"})
	putSources(t, fx.st, 1, []rpz.Source{directSource("alpha", "alpha.block", a.addr, true)})

	first, err := fx.coord.PullRPZSources(ctx, "system", SourceSelector{DueOnly: true})
	if err != nil || len(first) != 1 {
		t.Fatalf("a source that was never attempted is due, got %+v err=%v", first, err)
	}
	again, err := fx.coord.PullRPZSources(ctx, "system", SourceSelector{DueOnly: true})
	if err != nil || len(again) != 0 {
		t.Fatalf("a source inside its interval is not due, got %+v err=%v", again, err)
	}
	manual, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{ID: "alpha"})
	if err != nil || len(manual) != 1 {
		t.Fatalf("a manual pull ignores the interval, got %+v err=%v", manual, err)
	}
}

func TestPullRPZSourcesRejectsUnknownAndDisabledIDs(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test"})
	putSources(t, fx.st, 1, []rpz.Source{directSource("alpha", "alpha.block", a.addr, false)})

	if _, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{ID: "nope"}); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("expected ErrUnknownSource, got %v", err)
	}
	if _, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{ID: "alpha"}); !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("expected ErrSourceDisabled, got %v", err)
	}
	if a.hits.Load() != 0 {
		t.Fatal("a disabled source must not be contacted even on a manual pull")
	}
}

func TestValidatePolicyPayloadChecksRPZSources(t *testing.T) {
	good, _ := json.Marshal([]rpz.Source{directSource("alpha", "alpha.block", "192.0.2.1:53", true)})
	if err := ValidatePolicyPayload(KeyRPZSources, string(good)); err != nil {
		t.Fatalf("valid sources rejected: %v", err)
	}
	if err := ValidatePolicyPayload(KeyRPZSources, "[]"); err != nil {
		t.Fatalf("an empty list is valid: %v", err)
	}
	dup, _ := json.Marshal([]rpz.Source{
		directSource("alpha", "alpha.block", "192.0.2.1:53", true),
		directSource("alpha", "beta.block", "192.0.2.2:53", true),
	})
	if err := ValidatePolicyPayload(KeyRPZSources, string(dup)); err == nil {
		t.Fatal("duplicate ids must be rejected at write time")
	}
	if err := ValidatePolicyPayload(KeyRPZSources, `{"not":"a list"}`); err == nil {
		t.Fatal("a non-list payload must be rejected")
	}
	bad, _ := json.Marshal([]rpz.Source{directSource("../x", "alpha.block", "192.0.2.1:53", true)})
	if err := ValidatePolicyPayload(KeyRPZSources, string(bad)); err == nil {
		t.Fatal("an unsafe id must be rejected")
	}
}

// Adding a source is a policy change, so it must wait for Sync Now like every other policy: the
// background poller keeps working from the list that was last applied.
func TestRPZBackgroundPullUsesAppliedSourcesNotPendingOnes(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, "alpha.block", 10, []string{"one.test"})
	b := startZoneServer(t, "beta.block", 20, []string{"two.test"})

	putSources(t, fx.st, 1, []rpz.Source{directSource("alpha", "alpha.block", a.addr, true)})
	if _, err := fx.coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("first apply: %v", err)
	}

	// An admin adds beta; the node has not applied it yet.
	putSources(t, fx.st, 2, []rpz.Source{
		directSource("alpha", "alpha.block", a.addr, true),
		directSource("beta", "beta.block", b.addr, true),
	})
	results, err := fx.coord.PullRPZSources(ctx, "system", SourceSelector{})
	if err != nil {
		t.Fatalf("pull before apply: %v", err)
	}
	if len(results) != 1 || results[0].SourceID != "alpha" {
		t.Fatalf("only the applied source may be pulled, got %+v", results)
	}
	if b.hits.Load() != 0 {
		t.Fatalf("a source that is only pending must not be contacted, saw %d request(s)", b.hits.Load())
	}
	if _, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{ID: "beta"}); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("a pending source cannot be pulled by id either, got %v", err)
	}

	// Sync Now applies the new list; the next pull then covers beta and the edge starts blocking it.
	if _, err := fx.coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	results, err = fx.coord.PullRPZSources(ctx, "system", SourceSelector{})
	if err != nil || len(results) != 2 {
		t.Fatalf("after apply both sources are pulled, got %+v err=%v", results, err)
	}
	_, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath())
	if strings.Join(domains, ",") != "one.test,two.test" {
		t.Fatalf("snapshot must now hold both lists, got %v", domains)
	}
}

// The old toggle was labelled "enable filtering" but kept blocking from an already downloaded
// list after it was switched off. Switching a source off now removes it from the snapshot.
func TestRPZDisablingASourceStopsBlockingAfterSyncNow(t *testing.T) {
	ctx := context.Background()
	fx := newRPZFixture(t)
	a := startZoneServer(t, rpz.DefaultKomdigiZone, 10, []string{"one.test"})
	putLegacyKomdigi(t, fx.st, rpz.KomdigiConfig{
		Enabled: true, Zone: rpz.DefaultKomdigiZone, PrimaryServers: []string{a.addr}, Mode: rpz.ModeDirectPull,
	})
	if _, err := fx.coord.PullRPZSources(ctx, "admin", SourceSelector{}); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if _, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath()); len(domains) != 1 {
		t.Fatalf("expected the list to be blocking, got %v", domains)
	}

	putLegacyKomdigi(t, fx.st, rpz.KomdigiConfig{
		Enabled: false, Zone: rpz.DefaultKomdigiZone, PrimaryServers: []string{a.addr}, Mode: rpz.ModeDirectPull,
	})
	if _, err := fx.coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, _, domains := decodeSnapshotFile(t, fx.coord.snapshotPath()); len(domains) != 0 {
		t.Fatalf("a disabled source must not block, got %v", domains)
	}
}
