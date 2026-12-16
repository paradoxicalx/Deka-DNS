package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUserTokenEpochOnlyEverGrowsAndLeavesTheLWWClockAlone(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertUser(ctx, User{ID: "u1", Username: "ops", PasswordHash: "h", Role: "viewer", UpdatedLamport: 7, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.GetUserByID(ctx, "u1"); u.TokenEpoch != 0 {
		t.Fatalf("a new user starts at epoch 0, got %d", u.TokenEpoch)
	}

	epoch, err := st.BumpUserTokenEpoch(ctx, "u1")
	if err != nil || epoch != 1 {
		t.Fatalf("first bump must return 1, got %d err=%v", epoch, err)
	}
	u, _ := st.GetUserByID(ctx, "u1")
	if u.TokenEpoch != 1 || u.UpdatedLamport != 7 || u.UpdatedBy != "n1" {
		t.Fatalf("a bump must not touch the LWW fields: %+v", u)
	}

	// A write built from a stale read must not lower the epoch (and so cannot un-revoke sessions).
	if err := st.UpsertUser(ctx, User{ID: "u1", Username: "ops", PasswordHash: "h2", Role: "operator", UpdatedLamport: 9, UpdatedBy: "n2", TokenEpoch: 0}); err != nil {
		t.Fatal(err)
	}
	u, _ = st.GetUserByID(ctx, "u1")
	if u.TokenEpoch != 1 || u.PasswordHash != "h2" {
		t.Fatalf("upsert must keep max(epoch) and still apply the rest: %+v", u)
	}
	if err := st.UpsertUser(ctx, User{ID: "u1", Username: "ops", PasswordHash: "h2", Role: "operator", UpdatedLamport: 10, UpdatedBy: "n2", TokenEpoch: 5}); err != nil {
		t.Fatal(err)
	}
	if u, _ = st.GetUserByID(ctx, "u1"); u.TokenEpoch != 5 {
		t.Fatalf("a higher incoming epoch must be taken, got %d", u.TokenEpoch)
	}

	if _, err := st.BumpUserTokenEpoch(ctx, "missing"); err == nil {
		t.Fatal("bumping an unknown user must fail")
	}

	// RaiseUserTokenEpoch only ever moves forward and reports whether it changed anything.
	if changed, err := st.RaiseUserTokenEpoch(ctx, "u1", 3); err != nil || changed {
		t.Fatalf("a lower epoch must be ignored: changed=%v err=%v", changed, err)
	}
	if changed, err := st.RaiseUserTokenEpoch(ctx, "u1", 8); err != nil || !changed {
		t.Fatalf("a higher epoch must be applied: changed=%v err=%v", changed, err)
	}
}
