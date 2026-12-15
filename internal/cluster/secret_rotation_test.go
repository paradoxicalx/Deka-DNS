package cluster

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	secretOld = "0123456789abcdef0123456789abcdef"
	secretNew = "fedcba9876543210fedcba9876543210"
)

func TestRotateJWTSecretStoresNewGenerationAndNotifies(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	if err := st.SetMeta(ctx, "jwt_secret", secretOld); err != nil {
		t.Fatal(err)
	}
	var got []byte
	mgr.SetSecretRotationHandler(func(b []byte) { got = b })

	rec, err := mgr.RotateJWTSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Generation != 1 || rec.Secret == secretOld || len(rec.Secret) < 32 {
		t.Fatalf("unexpected rotation record %+v", rec)
	}
	if stored, _, _ := st.GetMeta(ctx, "jwt_secret"); stored != rec.Secret {
		t.Fatal("rotated secret must be persisted")
	}
	if string(got) != rec.Secret {
		t.Fatal("the in-memory token manager must be told about the new secret")
	}
	state, err := st.ExportGossipState(ctx, 0)
	if err != nil || state.JWTSecret == nil || state.JWTSecret.Generation != 1 {
		t.Fatalf("gossip state must carry the secret record: %+v err=%v", state.JWTSecret, err)
	}
}

func TestMergeGossipAdoptsOnlyNewerSecretGenerations(t *testing.T) {
	ctx := context.Background()
	mgr, st := newJoinTestManager(t)
	if err := st.SetMeta(ctx, "jwt_secret", secretOld); err != nil {
		t.Fatal(err)
	}
	calls := 0
	mgr.SetSecretRotationHandler(func([]byte) { calls++ })
	if err := st.UpsertPeer(ctx, store.Peer{NodeID: "node-2", Name: "ns2", AdvertiseAddr: "10.0.0.2:8443", Role: "resolver", Status: "online", UpdatedLamport: 1, UpdatedBy: "node-1"}); err != nil {
		t.Fatal(err)
	}
	push := func(rec store.JWTSecretRecord) {
		t.Helper()
		_, err := mgr.MergeGossip(ctx, GossipPayload{SenderNodeID: "node-2", SenderLamport: 9, State: store.GossipState{JWTSecret: &rec}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}

	push(store.JWTSecretRecord{Secret: secretNew, Generation: 2, UpdatedBy: "node-2"})
	if stored, _, _ := st.GetMeta(ctx, "jwt_secret"); stored != secretNew || calls != 1 {
		t.Fatalf("newer generation must be adopted (calls=%d)", calls)
	}
	// An older generation, or a malformed short secret, never replaces the current one.
	push(store.JWTSecretRecord{Secret: secretOld, Generation: 1, UpdatedBy: "node-2"})
	push(store.JWTSecretRecord{Secret: "short", Generation: 5, UpdatedBy: "node-2"})
	if stored, _, _ := st.GetMeta(ctx, "jwt_secret"); stored != secretNew || calls != 1 {
		t.Fatalf("stale or malformed records must be ignored: stored=%q calls=%d", stored, calls)
	}
	// Re-delivery of the same generation is a no-op.
	push(store.JWTSecretRecord{Secret: secretNew, Generation: 2, UpdatedBy: "node-2"})
	if calls != 1 || strings.TrimSpace(secretNew) == "" {
		t.Fatalf("same generation must not notify again, calls=%d", calls)
	}
}
