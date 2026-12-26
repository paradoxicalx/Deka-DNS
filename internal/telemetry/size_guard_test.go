package telemetry

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

func guardStore(t *testing.T, events, rollups int) (*store.Store, int64) {
	t.Helper()
	return guardStoreAt(t, filepath.Join(t.TempDir(), "guard.db"), events, rollups)
}

func guardStoreAt(t *testing.T, path string, events, rollups int) (*store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if events > 0 {
		rows := make([]store.QueryEventRow, events)
		for i := range rows {
			rows[i] = store.QueryEventRow{TS: int64(1700000000 + i), ClientIP: "10.0.0.1", Domain: fmt.Sprintf("host%d.example.co.id", i), QType: "A", Rcode: "NOERROR", Action: "allow"}
		}
		if err := st.InsertQueryEventsBatch(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}
	if rollups > 0 {
		doms := make([]store.DomainHourlyStat, rollups)
		for i := range doms {
			doms[i] = store.DomainHourlyStat{HourTS: 1700000400, Domain: fmt.Sprintf("host%d.example.co.id", i), TotalCount: 1}
		}
		if err := st.UpsertHourlyRollups(ctx, doms, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}
	used, err := st.LogicalUsedBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st, used
}

func runGuard(t *testing.T, st *store.Store, maxBytes int64) (pruned, freeBytes, used int64) {
	t.Helper()
	ctx := context.Background()
	cfg := DefaultConfig()
	cfg.MaxDBBytes = maxBytes
	w := NewQueryWriter(st, NewSampler(cfg), 500, time.Second, time.Minute)
	pruned, err := w.EnforceDBSizeGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}
	size, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	used, err = st.LogicalUsedBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return pruned, size - used, used
}

// Pages freed by a prune are reused by later inserts, so pruning ahead of the cap keeps the file
// under it without a VACUUM, which rewrites the whole database and stalls the node.
func TestSizeGuardPrunesAheadOfTheCapWithoutVacuum(t *testing.T) {
	st, used := guardStore(t, 60000, 0)
	maxBytes := used * 100 / 97 // 97% full, file still below the cap

	pruned, free, after := runGuard(t, st, maxBytes)
	if pruned == 0 || after > maxBytes*9/10 {
		t.Fatalf("expected a prune down to 90%% of the cap, pruned=%d used=%d max=%d", pruned, after, maxBytes)
	}
	if free < maxBytes/20 {
		t.Fatalf("freed pages must stay in the file for reuse; free=%d suggests a VACUUM ran", free)
	}
	if again, _, _ := runGuard(t, st, maxBytes); again != 0 {
		t.Fatalf("the next tick must have nothing to do, pruned=%d", again)
	}
}

// When hourly rollups alone exceed the cap, a VACUUM cannot reach it and would run on every tick.
func TestSizeGuardSkipsVacuumThatCannotReachTheCap(t *testing.T) {
	st, used := guardStore(t, 12000, 40000)
	pruned, free, _ := runGuard(t, st, used/3)
	if pruned != 12000 {
		t.Fatalf("expected every raw event to be pruned, got %d", pruned)
	}
	if free < used/20 {
		t.Fatal("VACUUM ran although it could not bring the database under the cap")
	}
}

// A dashboard query keeps the WAL from being truncated after a VACUUM. The WAL then holds a copy of
// the whole database; counting it as overhead would make the guard delete every raw query log.
func TestSizeGuardKeepsRowsWhileAReaderPinsTheWAL(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "guard.db")
	st, _ := guardStoreAt(t, path, 60000, 0)
	if _, err := st.PruneOldestQueryEvents(ctx, 30000); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}
	used, err := st.LogicalUsedBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}

	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRow("SELECT COUNT(*) FROM query_events").Scan(&n); err != nil || n != 30000 {
		t.Fatalf("reader snapshot: n=%d err=%v", n, err)
	}

	cfg := DefaultConfig()
	cfg.MaxDBBytes = used * 5 / 4 // the live data fits; only the file is over the cap
	w := NewQueryWriter(st, NewSampler(cfg), 500, time.Second, time.Minute)
	pruned, err := w.EnforceDBSizeGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 0 {
		t.Fatalf("guard deleted %d rows although the live data fits the cap", pruned)
	}

	// Once the reader is gone the next tick finishes the job.
	_ = tx.Rollback()
	if pruned, err = w.EnforceDBSizeGuard(ctx); err != nil || pruned != 0 {
		t.Fatalf("tick after reader left: pruned=%d err=%v", pruned, err)
	}
	if size, err := st.DatabaseSizeBytes(ctx); err != nil || size > cfg.MaxDBBytes {
		t.Fatalf("size=%d max=%d err=%v", size, cfg.MaxDBBytes, err)
	}
}

func TestWriterBuildsDailyRollupsInTheBackground(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(filepath.Join(t.TempDir(), "daily.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := time.Now().Add(-48*time.Hour).Unix() / 3600 * 3600
	if err := st.UpsertHourlyRollups(ctx, []store.DomainHourlyStat{{HourTS: old, Domain: "a.example.id", TotalCount: 1}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	w := NewQueryWriter(st, NewSampler(DefaultConfig()), 500, 10*time.Millisecond, 20*time.Millisecond)
	stopped := make(chan struct{})
	go func() { defer close(stopped); w.Start(ctx) }()
	time.Sleep(700 * time.Millisecond)
	cancel()
	<-stopped

	if n, err := st.BuildDailyRollups(context.Background(), time.Now(), 10); err != nil || n != 0 {
		t.Fatalf("the writer left %d closed days unbuilt (err=%v)", n, err)
	}
}
