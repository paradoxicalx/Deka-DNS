package telemetry

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

func guardStore(t *testing.T, events, rollups int) (*store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "guard.db"))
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
