package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

func appliedVersion(t *testing.T, st *store.Store) int64 {
	t.Helper()
	v, err := (&Manager{store: st}).readAppliedPolicyVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMergedPolicyWithEqualVersionMarksNodePendingSync(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)

	// This node already applied version 5 (its own edit of "rrl").
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{Key: "rrl", PayloadJSON: `{"enabled":true}`, Version: 5, UpdatedLamport: 5, UpdatedBy: "node-1"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "applied_policy_version", "5"); err != nil {
		t.Fatal(err)
	}

	// Another admin, concurrently, edited a different key on another node: also version 5.
	incoming := store.ClusterPolicy{Key: "whitelist", PayloadJSON: `["x.test"]`, Version: 5, UpdatedLamport: 9, UpdatedBy: "node-2"}
	push := func(p store.ClusterPolicy) {
		t.Helper()
		_, err := mgr.MergeGossip(ctx, GossipPayload{SenderLamport: 9, State: store.GossipState{Policies: []store.ClusterPolicy{p}}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	push(incoming)

	target, err := st.MaxTargetPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	applied := appliedVersion(t, st)
	if ComputePolicySyncStatus(applied, target) != PolicyPendingSync {
		t.Fatalf("a policy this node never applied arrived with an equal version, node must show Pending Sync (applied=%d target=%d)", applied, target)
	}

	// Re-delivering the same policy (gossip repeats every heartbeat) changes nothing further.
	before := appliedVersion(t, st)
	push(incoming)
	if after := appliedVersion(t, st); after != before {
		t.Fatalf("an identical re-delivery must not touch applied version: %d -> %d", before, after)
	}
}

func TestMergedPolicyKeepsAppliedVersionWhenNothingChanged(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	same := store.ClusterPolicy{Key: "rrl", PayloadJSON: `{"enabled":true}`, Version: 3, UpdatedLamport: 3, UpdatedBy: "node-2"}
	if err := st.UpsertClusterPolicy(ctx, same); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "applied_policy_version", "3"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.MergeGossip(ctx, GossipPayload{SenderLamport: 4, State: store.GossipState{Policies: []store.ClusterPolicy{same}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := appliedVersion(t, st); got != 3 {
		t.Fatalf("echo of an already stored policy must keep applied=3, got %d", got)
	}
}
