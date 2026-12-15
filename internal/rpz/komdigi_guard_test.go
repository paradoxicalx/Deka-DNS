package rpz

import (
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

func guardSyncer(t *testing.T) (*KomdigiSyncer, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewKomdigiSyncer(dir, "ns1", st), st, dir
}

func zoneDomains(prefix string, n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("%s%04d.test.trustpositifkominfo.", prefix, i))
	}
	return out
}

func guardConfig(addr string) KomdigiConfig {
	return KomdigiConfig{Enabled: true, Zone: DefaultKomdigiZone, PrimaryServers: []string{addr}, PollIntervalSeconds: 300, Mode: ModeDirectPull}
}

func TestSyncRejectsEmptyOrCollapsedZoneAndKeepsTheBlocklist(t *testing.T) {
	ctx := context.Background()
	k, st, _ := guardSyncer(t)
	srv := startMockRPZServer(t)
	cfg := guardConfig(srv.tcpAddr)

	srv.setState(100, "axfr", zoneDomains("a", 200), 0, nil, nil)
	if _, err := k.SyncOnce(ctx, cfg); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// An upstream (or an on-path attacker) answering with an empty zone must not wipe the list.
	srv.setState(101, "axfr", nil, 0, nil, nil)
	if _, err := k.SyncOnce(ctx, cfg); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("empty zone must be refused, got %v", err)
	}
	// Neither may a transfer that drops most of the zone.
	srv.setState(102, "axfr", zoneDomains("a", 20), 0, nil, nil)
	if _, err := k.SyncOnce(ctx, cfg); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("a collapse from 200 to 20 domains must be refused, got %v", err)
	}
	domains, serial, err := k.LoadDomains(DefaultKomdigiZone)
	if err != nil || len(domains) != 200 || serial != 100 {
		t.Fatalf("the previous bundle must stay in place: %d domains serial %d err=%v", len(domains), serial, err)
	}
	state, err := st.GetKomdigiSyncState(ctx, DefaultKomdigiZone)
	if err != nil || state.LastError == "" || state.SOASerial != 100 {
		t.Fatalf("the refusal must be recorded as the last error: %+v err=%v", state, err)
	}

	// An operator who really expects the shrink can allow it explicitly.
	cfg.AllowLargeShrink = true
	if res, err := k.SyncOnce(ctx, cfg); err != nil || res.DomainCount != 20 {
		t.Fatalf("explicitly allowed shrink must apply: %+v err=%v", res, err)
	}
}

func TestTransferRecordLimitStopsAnOversizedZone(t *testing.T) {
	ctx := context.Background()
	k, _, _ := guardSyncer(t)
	srv := startMockRPZServer(t)
	old := maxXFRRecords
	maxXFRRecords = 50
	t.Cleanup(func() { maxXFRRecords = old })

	srv.setState(100, "axfr", zoneDomains("big", 500), 0, nil, nil)
	if _, err := k.SyncOnce(ctx, guardConfig(srv.tcpAddr)); err == nil || !strings.Contains(err.Error(), "record limit") {
		t.Fatalf("a zone above the record limit must be rejected, got %v", err)
	}
}

// closeSignalListener reports when the server side of an accepted connection sees the client go.
type closeSignalListener struct {
	net.Listener
	closed chan struct{}
	once   sync.Once
}

type closeSignalConn struct {
	net.Conn
	l *closeSignalListener
}

func (l *closeSignalListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &closeSignalConn{Conn: c, l: l}, nil
}

func (c *closeSignalConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == io.EOF {
		c.l.once.Do(func() { close(c.l.closed) })
	}
	return n, err
}

func TestTransferClosesItsConnectionWhenFinished(t *testing.T) {
	k, _, _ := guardSyncer(t)
	sig := &closeSignalListener{closed: make(chan struct{})}
	srv := startMockRPZServerWith(t, func(ln net.Listener) net.Listener {
		sig.Listener = ln
		return sig
	})
	srv.setState(100, "axfr", zoneDomains("c", 10), 0, nil, nil)
	if _, err := k.SyncOnce(context.Background(), guardConfig(srv.tcpAddr)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sig.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the zone transfer connection must be closed once the transfer is done")
	}
}

func TestLoadDomainsIsNotBlockedByANetworkTransfer(t *testing.T) {
	ctx := context.Background()
	k, _, _ := guardSyncer(t)
	srv := startMockRPZServer(t)
	cfg := guardConfig(srv.tcpAddr)

	srv.setState(100, "axfr", zoneDomains("d", 30), 0, nil, nil)
	if _, err := k.SyncOnce(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	gate := make(chan struct{})
	var openGate sync.Once
	release := func() { openGate.Do(func() { close(gate) }) }
	t.Cleanup(release) // a failed assertion must not leave the mock server blocked
	srv.setXfrGate(gate)
	srv.setState(101, "axfr", zoneDomains("d", 31), 0, nil, nil)
	before := srv.xfrCount.Load()
	syncDone := make(chan error, 1)
	go func() {
		_, err := k.SyncOnce(ctx, cfg)
		syncDone <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for srv.xfrCount.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("transfer never started")
		}
		time.Sleep(10 * time.Millisecond)
	}

	loaded := make(chan error, 1)
	go func() {
		_, _, err := k.LoadDomains(DefaultKomdigiZone)
		loaded <- err
	}()
	select {
	case err := <-loaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("LoadDomains (used by Sync Now) must not wait for a transfer that is still on the network")
	}
	release()
	if err := <-syncDone; err != nil {
		t.Fatalf("sync after the gate opened: %v", err)
	}
}
