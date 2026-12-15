package syncer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
)

// The edge falls back to <active-edge.bin>.lkg at startup when the active snapshot is damaged
// (HI-11), so the control plane must keep that copy equal to the last snapshot the edge accepted.
func TestApplyLocalNowKeepsLastKnownGoodSnapshot(t *testing.T) {
	ctx := context.Background()
	dataDir, st, bundle, mgr := newTestNode(t, "ns1", config.RoleRPZPuller)
	mockIPC := startMockEdgeIPC(t, "")
	edgeClient := edge.NewClient(mockIPC.sockPath, 2*time.Second)
	komdigi := rpz.NewKomdigiSyncer(dataDir, "ns1", st)

	bundleBytes, bundleSHA := buildTestRPZBundle(t, 2026120501, []string{"judi.test"})
	if _, err := komdigi.ApplyMirroredBundle(ctx, rpz.DefaultKomdigiZone, 2026120501, bundleSHA, "ns1", bytes.NewReader(bundleBytes)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{Key: KeyRRL, PayloadJSON: `{"enabled":true,"per_ip_qps":100,"burst":50}`, Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1"}); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(dataDir, st, mgr, bundle, edgeClient, komdigi, nil, 2*time.Second)
	if _, err := coord.ApplyLocalNow(ctx, "admin"); err != nil {
		t.Fatalf("ApplyLocalNow: %v", err)
	}

	active := filepath.Join(dataDir, "snapshots", "active-edge.bin")
	lkg := active + ".lkg"
	want, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(lkg)
	if err != nil {
		t.Fatalf("last-known-good snapshot must exist after an accepted reload: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("last-known-good must equal the snapshot the edge accepted")
	}
	if info, err := os.Stat(lkg); err != nil || info.Mode().Perm()&0o022 != 0 {
		t.Fatalf("lkg must not be group/world writable, got %v err=%v", info.Mode(), err)
	}

	// A rejected reload must leave the previous last-known-good untouched.
	badIPC := startMockEdgeIPC(t, "snapshot verify failed")
	coord2 := NewCoordinator(dataDir, st, mgr, bundle, edge.NewClient(badIPC.sockPath, 2*time.Second), komdigi, nil, 2*time.Second)
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{Key: KeyRRL, PayloadJSON: `{"enabled":true,"per_ip_qps":5,"burst":5}`, Version: 2, UpdatedLamport: 2, UpdatedBy: "ns1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord2.ApplyLocalNow(ctx, "admin"); err == nil {
		t.Fatal("expected failure when the edge rejects the snapshot")
	}
	after, err := os.ReadFile(lkg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, want) {
		t.Fatal("a rejected snapshot must not replace the last-known-good copy")
	}
}
