package store

import (
	"context"
	"math"
	"path/filepath"
	"testing"
)

// A peer controls the Lamport value it sends. Near MaxInt64 the "+1" wrapped to a negative clock,
// after which every local write loses last-writer-wins to everything already stored.
func TestAdvanceLamportRejectsAbsurdRemoteValues(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	base, err := st.AdvanceLamport(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, remote := range []int64{math.MaxInt64, math.MaxInt64 - 1, maxLamportValue + 1} {
		if _, err := st.AdvanceLamport(ctx, remote); err == nil {
			t.Fatalf("remote lamport %d must be rejected", remote)
		}
	}
	// The clock must be untouched by the rejected values and keep moving forward.
	next, err := st.AdvanceLamport(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if next != base+1 {
		t.Fatalf("rejected values must not move the clock: base=%d next=%d", base, next)
	}
	// A large but sane value is still honoured.
	got, err := st.AdvanceLamport(ctx, 5_000_000)
	if err != nil || got != 5_000_001 {
		t.Fatalf("a sane remote value must advance the clock: got=%d err=%v", got, err)
	}
}
