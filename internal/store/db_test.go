package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOpenWALAndIdempotentMigrations(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sub", "deka-dns.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	var mode string
	if err := st.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", mode)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open must be idempotent.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer st2.Close()

	var migrations int
	if err := st2.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	if migrations != 1 {
		t.Fatalf("expected 1 applied migration, got %d", migrations)
	}
}

func TestMetaAndLamportClockAndUsers(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, ok, err := st.GetMeta(ctx, "missing"); err != nil || ok {
		t.Fatalf("expected missing meta ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	if err := st.SetMeta(ctx, "node_id", "n1"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "node_id", "n1-updated"); err != nil {
		t.Fatal(err)
	}
	if val, ok, err := st.GetMeta(ctx, "node_id"); err != nil || !ok || val != "n1-updated" {
		t.Fatalf("unexpected GetMeta: val=%q ok=%v err=%v", val, ok, err)
	}

	c1, err := st.NextLamport(ctx)
	if err != nil || c1 != 1 {
		t.Fatalf("expected lamport 1, got %d, err=%v", c1, err)
	}
	c2, err := st.AdvanceLamport(ctx, 10)
	if err != nil || c2 != 11 {
		t.Fatalf("expected lamport 11 after remote 10, got %d, err=%v", c2, err)
	}
	// Remote lower than local must still advance monotonically to 12.
	c3, err := st.AdvanceLamport(ctx, 4)
	if err != nil || c3 != 12 {
		t.Fatalf("expected lamport 12 after stale remote 4, got %d, err=%v", c3, err)
	}

	u1 := User{ID: "u1", Username: "admin", PasswordHash: "$argon2id$stub", Role: "admin", UpdatedLamport: c3, UpdatedBy: "n1"}
	if err := st.UpsertUser(ctx, u1); err != nil {
		t.Fatal(err)
	}
	// Disabled admin counts as active user (deleted=0) but NOT active admin.
	u2 := User{ID: "u2", Username: "disabled-admin", PasswordHash: "$argon2id$stub2", Role: "admin", Disabled: true, UpdatedLamport: c3, UpdatedBy: "n1"}
	if err := st.UpsertUser(ctx, u2); err != nil {
		t.Fatal(err)
	}
	// Deleted admin counts as neither.
	u3 := User{ID: "u3", Username: "deleted-admin", PasswordHash: "$argon2id$stub3", Role: "admin", Deleted: true, UpdatedLamport: c3, UpdatedBy: "n1"}
	if err := st.UpsertUser(ctx, u3); err != nil {
		t.Fatal(err)
	}
	// Active operator counts as active user, not active admin.
	u4 := User{ID: "u4", Username: "ops", PasswordHash: "$argon2id$stub4", Role: "operator", UpdatedLamport: c3, UpdatedBy: "n1"}
	if err := st.UpsertUser(ctx, u4); err != nil {
		t.Fatal(err)
	}

	nUsers, err := st.CountActiveUsers(ctx)
	if err != nil || nUsers != 3 {
		t.Fatalf("expected 3 active users (deleted=0), got %d, err=%v", nUsers, err)
	}
	nAdmins, err := st.CountActiveAdmins(ctx)
	if err != nil || nAdmins != 1 {
		t.Fatalf("expected 1 active admin, got %d, err=%v", nAdmins, err)
	}

	gotByID, err := st.GetUserByID(ctx, "u1")
	if err != nil || gotByID.Username != "admin" || gotByID.PasswordHash != "$argon2id$stub" {
		t.Fatalf("unexpected GetUserByID: %+v err=%v", gotByID, err)
	}
	gotByName, err := st.GetUserByUsername(ctx, "ops")
	if err != nil || gotByName.ID != "u4" {
		t.Fatalf("unexpected GetUserByUsername: %+v err=%v", gotByName, err)
	}
	if _, err := st.GetUserByID(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing user, got %v", err)
	}

	activeList, err := st.ListUsers(ctx, false)
	if err != nil || len(activeList) != 3 {
		t.Fatalf("expected 3 non-deleted users, got %d err=%v", len(activeList), err)
	}
	allList, err := st.ListUsers(ctx, true)
	if err != nil || len(allList) != 4 {
		t.Fatalf("expected 4 total users including deleted, got %d err=%v", len(allList), err)
	}

	// Verify PasswordHash JSON omitempty contract: preserved when non-empty, omitted when cleared.
	rawWithHash, err := json.Marshal(u1)
	if err != nil || !strings.Contains(string(rawWithHash), `"password_hash":"$argon2id$stub"`) {
		t.Fatalf("expected password_hash in JSON when set, got %s err=%v", string(rawWithHash), err)
	}
	redacted := u1
	redacted.PasswordHash = ""
	rawRedacted, err := json.Marshal(redacted)
	if err != nil || strings.Contains(string(rawRedacted), "password_hash") {
		t.Fatalf("expected password_hash omitted in JSON when redacted, got %s err=%v", string(rawRedacted), err)
	}
}

func TestConsumeJoinTokenAtomicSingleUseAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tok := JoinToken{
		ID:         "tok-1",
		SecretHash: "sha256-abc",
		CreatedBy:  "admin",
		CreatedAt:  1000,
		ExpiresAt:  2000,
		MaxUses:    1,
	}
	if err := st.CreateJoinToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	// Wrong secret must fail without consuming.
	if _, err := st.ConsumeJoinToken(ctx, "tok-1", "wrong-secret", 1500); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on wrong secret, got %v", err)
	}
	// Expired (nowUnix >= expires_at) must fail without consuming.
	if _, err := st.ConsumeJoinToken(ctx, "tok-1", "sha256-abc", 2000); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on expired token, got %v", err)
	}

	var succeeded atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if consumed, err := st.ConsumeJoinToken(ctx, "tok-1", "sha256-abc", 1500); err == nil && consumed.UsedCount == 1 {
				succeeded.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent consumer to succeed, got %d", succeeded.Load())
	}

	// Revoked token must fail even if unused.
	tok2 := JoinToken{
		ID:         "tok-2",
		SecretHash: "sha256-def",
		CreatedBy:  "admin",
		CreatedAt:  1000,
		ExpiresAt:  2000,
		MaxUses:    2,
	}
	if err := st.CreateJoinToken(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeJoinToken(ctx, "tok-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeJoinToken(ctx, "tok-2", "sha256-def", 1500); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on revoked token, got %v", err)
	}
	if err := st.RevokeJoinToken(ctx, "missing-tok"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound revoking missing token, got %v", err)
	}

	tokens, err := st.ListJoinTokens(ctx)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("expected 2 listed join tokens, got %d err=%v", len(tokens), err)
	}
}

func TestPeersPoliciesAuditLogsAndExportGossipState(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Empty policies must yield MaxTargetPolicyVersion == 0.
	maxVer, err := st.MaxTargetPolicyVersion(ctx)
	if err != nil || maxVer != 0 {
		t.Fatalf("expected 0 max policy version when empty, got %d err=%v", maxVer, err)
	}

	// Peers + heartbeat + tombstone filtering.
	if err := st.UpsertPeer(ctx, Peer{
		NodeID: "n1", Name: "ns1", AdvertiseAddr: "10.0.0.1:8443", Role: "rpz_puller",
		Status: "offline", UpdatedLamport: 1, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, Peer{
		NodeID: "n2", Name: "ns2", AdvertiseAddr: "10.0.0.2:8443", Role: "resolver",
		Status: "offline", Deleted: true, UpdatedLamport: 2, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePeerHeartbeat(ctx, "n1", "online", "edge-0.1.0", 4, 1700000100); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePeerHeartbeat(ctx, "missing-peer", "online", "", 0, 1700000100); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing peer heartbeat, got %v", err)
	}

	p1, err := st.GetPeer(ctx, "n1")
	if err != nil || p1.Status != "online" || p1.EdgeVersion != "edge-0.1.0" || p1.AppliedPolicyVersion != 4 || p1.LastSeenAt != 1700000100 {
		t.Fatalf("unexpected peer n1 after heartbeat: %+v err=%v", p1, err)
	}
	if _, err := st.GetPeer(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing peer, got %v", err)
	}

	activePeers, err := st.ListPeers(ctx, false)
	if err != nil || len(activePeers) != 1 {
		t.Fatalf("expected 1 active peer, got %d err=%v", len(activePeers), err)
	}
	allPeers, err := st.ListPeers(ctx, true)
	if err != nil || len(allPeers) != 2 {
		t.Fatalf("expected 2 peers including deleted, got %d err=%v", len(allPeers), err)
	}

	// Policies.
	if err := st.UpsertClusterPolicy(ctx, ClusterPolicy{
		Key: "cluster_rpz", PayloadJSON: `{"domains":["a.test"]}`, Version: 2, UpdatedLamport: 3, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, ClusterPolicy{
		Key: "client_acl", PayloadJSON: `{"cidrs":["192.168.88.0/24"]}`, Version: 5, UpdatedLamport: 4, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}
	maxVer, err = st.MaxTargetPolicyVersion(ctx)
	if err != nil || maxVer != 5 {
		t.Fatalf("expected max policy version 5, got %d err=%v", maxVer, err)
	}
	pol, err := st.GetClusterPolicy(ctx, "cluster_rpz")
	if err != nil || pol.Version != 2 {
		t.Fatalf("unexpected GetClusterPolicy: %+v err=%v", pol, err)
	}
	if _, err := st.GetClusterPolicy(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing policy, got %v", err)
	}
	pols, err := st.ListClusterPolicies(ctx)
	if err != nil || len(pols) != 2 {
		t.Fatalf("expected 2 policies, got %d err=%v", len(pols), err)
	}

	// Audit logs (idempotent INSERT OR IGNORE + ordering + limit).
	a1 := AuditLog{ID: "a1", TS: 100, Actor: "admin", ActorRole: "admin", NodeID: "n1", Action: "policy.update", Target: "cluster_rpz", DetailJSON: `{"v":2}`, OriginNodeID: "n1"}
	a2 := AuditLog{ID: "a2", TS: 200, Actor: "admin", ActorRole: "admin", NodeID: "n1", Action: "policy.update", Target: "client_acl", DetailJSON: `{"v":5}`, OriginNodeID: "n1"}
	if err := st.InsertAuditLog(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuditLog(ctx, a1); err != nil {
		t.Fatalf("duplicate InsertAuditLog must be idempotent, got %v", err)
	}
	if err := st.InsertAuditLog(ctx, a2); err != nil {
		t.Fatal(err)
	}
	logs, err := st.ListAuditLogs(ctx, 1)
	if err != nil || len(logs) != 1 || logs[0].ID != "a2" {
		t.Fatalf("expected newest audit log a2 with limit 1, got %+v err=%v", logs, err)
	}

	// Users (include one deleted user to verify ExportGossipState preserves tombstones).
	if err := st.UpsertUser(ctx, User{ID: "u-del", Username: "gone", PasswordHash: "h", Role: "viewer", Deleted: true, UpdatedLamport: 5, UpdatedBy: "n1"}); err != nil {
		t.Fatal(err)
	}

	state, err := st.ExportGossipState(ctx, 1)
	if err != nil {
		t.Fatalf("ExportGossipState failed: %v", err)
	}
	if len(state.Peers) != 2 || len(state.Users) != 1 || !state.Users[0].Deleted || len(state.Policies) != 2 || len(state.AuditLogs) != 1 {
		t.Fatalf("unexpected GossipState snapshot (must include deleted peers/users): %+v", state)
	}
}
