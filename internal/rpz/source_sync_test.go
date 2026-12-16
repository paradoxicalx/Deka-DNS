package rpz

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/store"
)

func openSourceTestStore(t *testing.T) (string, *store.Store) {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return dataDir, st
}

// Two sources may publish a zone under the same DNS name from different servers. The id, not
// the zone, is the storage key, so neither may overwrite the other's bundle or sync state.
func TestSyncSourceKeepsSameZoneFromTwoServersApart(t *testing.T) {
	ctx := context.Background()
	dataDir, st := openSourceTestStore(t)
	syncer := NewKomdigiSyncer(dataDir, "ns1", st)

	srvA := startMockRPZServer(t)
	srvB := startMockRPZServer(t)
	srvA.setState(10, "axfr", []string{"alpha.test.trustpositifkominfo.", "shared.test.trustpositifkominfo."}, 0, nil, nil)
	srvB.setState(20, "axfr", []string{"beta.test.trustpositifkominfo."}, 0, nil, nil)

	mk := func(id, addr string) Source {
		return Source{ID: id, Name: id, Zone: DefaultKomdigiZone, Servers: []string{addr}, PollIntervalSeconds: 300, Mode: ModeDirectPull, Enabled: true}
	}
	resA, err := syncer.SyncSource(ctx, mk("list-a", srvA.tcpAddr))
	if err != nil {
		t.Fatalf("sync list-a: %v", err)
	}
	resB, err := syncer.SyncSource(ctx, mk("list-b", srvB.tcpAddr))
	if err != nil {
		t.Fatalf("sync list-b: %v", err)
	}
	if resA.Serial != 10 || resA.DomainCount != 2 || resB.Serial != 20 || resB.DomainCount != 1 {
		t.Fatalf("unexpected results: a=%+v b=%+v", resA, resB)
	}

	domA, serA, err := syncer.LoadDomains("list-a")
	if err != nil {
		t.Fatalf("load list-a: %v", err)
	}
	domB, serB, err := syncer.LoadDomains("list-b")
	if err != nil {
		t.Fatalf("load list-b: %v", err)
	}
	if strings.Join(domA, ",") != "alpha.test,shared.test" || serA != 10 {
		t.Fatalf("list-a was overwritten: %v serial %d", domA, serA)
	}
	if strings.Join(domB, ",") != "beta.test" || serB != 20 {
		t.Fatalf("list-b was overwritten: %v serial %d", domB, serB)
	}

	stA, err := st.GetKomdigiSyncState(ctx, "list-a")
	if err != nil || stA.SOASerial != 10 || stA.DomainCount != 2 {
		t.Fatalf("list-a sync state wrong: %+v err=%v", stA, err)
	}
	stB, err := st.GetKomdigiSyncState(ctx, "list-b")
	if err != nil || stB.SOASerial != 20 || stB.DomainCount != 1 {
		t.Fatalf("list-b sync state wrong: %+v err=%v", stB, err)
	}
	if _, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone); err == nil {
		t.Fatal("no state may be written under the zone name when the source id differs")
	}
}

// A source whose id equals the old zone name must keep using the bundle and state that earlier
// versions wrote, so upgrading needs no data move.
func TestSyncOnceStillKeysByZoneForTheLegacyWrapper(t *testing.T) {
	ctx := context.Background()
	dataDir, st := openSourceTestStore(t)
	syncer := NewKomdigiSyncer(dataDir, "ns1", st)
	srv := startMockRPZServer(t)
	srv.setState(7, "axfr", []string{"old.test.trustpositifkominfo."}, 0, nil, nil)

	if _, err := syncer.SyncOnce(ctx, KomdigiConfig{
		Enabled: true, Zone: DefaultKomdigiZone, PrimaryServers: []string{srv.tcpAddr}, PollIntervalSeconds: 300, Mode: ModeDirectPull,
	}); err != nil {
		t.Fatalf("legacy sync: %v", err)
	}
	if got := syncer.BundlePath(DefaultKomdigiZone); got == "" || !strings.HasSuffix(got, DefaultKomdigiZone+".list.zst") {
		t.Fatalf("legacy bundle path changed: %q", got)
	}
	if _, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone); err != nil {
		t.Fatalf("legacy state must stay keyed by zone: %v", err)
	}
}

func TestSyncSourceRejectsAnInvalidSource(t *testing.T) {
	dataDir, st := openSourceTestStore(t)
	syncer := NewKomdigiSyncer(dataDir, "ns1", st)
	bad := Source{ID: "../escape", Zone: "x.example", Servers: []string{"127.0.0.1:1"}, PollIntervalSeconds: 300, Mode: ModeDirectPull, Enabled: true}
	if _, err := syncer.SyncSource(context.Background(), bad); err == nil {
		t.Fatal("a source with an unsafe id must be rejected before touching the disk")
	}
}
