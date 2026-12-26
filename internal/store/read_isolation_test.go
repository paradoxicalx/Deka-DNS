package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openIsolationStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertPeer(context.Background(), Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: "10.0.0.1:8443", Role: "resolver"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PinPeerCert(context.Background(), "n1", "fp1"); err != nil {
		t.Fatal(err)
	}
	return st
}

// assertControlReadsWork covers what answering a peer's /local/info needs. If these queue behind
// telemetry work, the node looks down to the rest of the cluster.
func assertControlReadsWork(t *testing.T, st *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := st.GetMeta(ctx, "applied_policy_version"); err != nil {
		t.Fatalf("GetMeta blocked: %v", err)
	}
	if _, err := st.MaxTargetPolicyVersion(ctx); err != nil {
		t.Fatalf("MaxTargetPolicyVersion blocked: %v", err)
	}
	if peers, err := st.ListPeers(ctx, false); err != nil || len(peers) != 1 {
		t.Fatalf("ListPeers blocked: %v %v", peers, err)
	}
	if pin, err := st.PinPeerCert(ctx, "n1", "other"); err != nil || pin != "fp1" {
		t.Fatalf("PinPeerCert blocked for an already pinned peer: %q %v", pin, err)
	}
}

func TestControlReadsDoNotWaitForALongWrite(t *testing.T) {
	st := openIsolationStore(t)
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("DELETE FROM query_events"); err != nil {
		t.Fatal(err)
	}
	assertControlReadsWork(t, st)
}

func TestControlReadsDoNotWaitForTelemetryReads(t *testing.T) {
	st := openIsolationStore(t)
	for i := 0; i < telemetryReadConns; i++ {
		conn, err := st.telemetryRead.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	assertControlReadsWork(t, st)
}

func TestReadConnectionsRejectWrites(t *testing.T) {
	st := openIsolationStore(t)
	if _, err := st.read.Exec("DELETE FROM peers"); err == nil {
		t.Fatal("the read pool must be query_only")
	}
	if _, err := st.telemetryRead.Exec("DELETE FROM peers"); err == nil {
		t.Fatal("the telemetry read pool must be query_only")
	}
}

func TestInMemoryStoreStillReadsItsOwnWrites(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetMeta(context.Background(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := st.GetMeta(context.Background(), "k"); err != nil || !ok || v != "v" {
		t.Fatalf("got %q %v %v", v, ok, err)
	}
}
