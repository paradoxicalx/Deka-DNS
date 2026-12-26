package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	if migrations != 10 {
		t.Fatalf("expected 10 applied migrations, got %d", migrations)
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

func TestKomdigiSyncStateAndUnboundSnapshotsRetention(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.GetKomdigiSyncState(ctx, "trustpositifkominfo"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing komdigi sync state, got %v", err)
	}

	initial := KomdigiSyncState{
		Zone:         "trustpositifkominfo",
		SOASerial:    2026120501,
		DomainCount:  3120450,
		LastSyncAt:   1765000100,
		LastSyncMode: "axfr",
		SourceNodeID: "ns1",
		LastError:    "",
		BundleSHA256: "deadbeef01",
	}
	if err := st.UpsertKomdigiSyncState(ctx, initial); err != nil {
		t.Fatalf("UpsertKomdigiSyncState insert failed: %v", err)
	}

	got, err := st.GetKomdigiSyncState(ctx, "trustpositifkominfo")
	if err != nil {
		t.Fatalf("GetKomdigiSyncState failed: %v", err)
	}
	if got != initial {
		t.Fatalf("komdigi sync state mismatch: got %+v, want %+v", got, initial)
	}

	updated := initial
	updated.SOASerial = 2026120502
	updated.DomainCount = 3120500
	updated.LastSyncAt = 1765000400
	updated.LastSyncMode = "ixfr"
	updated.LastError = "temporary timeout"
	updated.BundleSHA256 = "cafebabe02"
	if err := st.UpsertKomdigiSyncState(ctx, updated); err != nil {
		t.Fatalf("UpsertKomdigiSyncState update failed: %v", err)
	}

	gotUpdated, err := st.GetKomdigiSyncState(ctx, "trustpositifkominfo")
	if err != nil || gotUpdated != updated {
		t.Fatalf("updated komdigi sync state mismatch: got %+v err=%v, want %+v", gotUpdated, err, updated)
	}

	// Unbound snapshots: missing lookup + 50-version default retention pruning.
	if _, err := st.GetUnboundSnapshot(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing unbound snapshot, got %v", err)
	}

	for i := 1; i <= 55; i++ {
		snap := UnboundSnapshot{
			ID:         fmt.Sprintf("snap-%02d", i),
			CreatedAt:  int64(1765000000 + i),
			CreatedBy:  "admin",
			ConfigText: fmt.Sprintf("server:\n  num-threads: %d\n", i),
			Note:       fmt.Sprintf("rev %d", i),
		}
		if err := st.InsertUnboundSnapshot(ctx, snap, 0); err != nil {
			t.Fatalf("InsertUnboundSnapshot %d failed: %v", i, err)
		}
	}

	list, err := st.ListUnboundSnapshots(ctx, 100)
	if err != nil {
		t.Fatalf("ListUnboundSnapshots failed: %v", err)
	}
	if len(list) != 50 {
		t.Fatalf("expected 50 retained snapshots with default maxKeep, got %d", len(list))
	}
	if list[0].ID != "snap-55" || list[49].ID != "snap-06" {
		t.Fatalf("expected newest snap-55 and oldest retained snap-06, got first=%s last=%s", list[0].ID, list[49].ID)
	}

	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("snap-%02d", i)
		if _, err := st.GetUnboundSnapshot(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected pruned snapshot %s to return ErrNotFound, got %v", id, err)
		}
	}

	got55, err := st.GetUnboundSnapshot(ctx, "snap-55")
	if err != nil || got55.CreatedBy != "admin" || !strings.Contains(got55.ConfigText, "num-threads: 55") {
		t.Fatalf("unexpected GetUnboundSnapshot(snap-55): %+v err=%v", got55, err)
	}

	// Explicit smaller maxKeep (3) and list limit (2).
	if err := st.InsertUnboundSnapshot(ctx, UnboundSnapshot{
		ID:         "snap-56",
		CreatedAt:  1765000056,
		CreatedBy:  "operator",
		ConfigText: "server:\n  num-threads: 56\n",
		Note:       "trimmed",
	}, 3); err != nil {
		t.Fatalf("InsertUnboundSnapshot with maxKeep=3 failed: %v", err)
	}

	top2, err := st.ListUnboundSnapshots(ctx, 2)
	if err != nil {
		t.Fatalf("ListUnboundSnapshots(limit=2) failed: %v", err)
	}
	if len(top2) != 2 || top2[0].ID != "snap-56" || top2[1].ID != "snap-55" {
		t.Fatalf("unexpected top 2 snapshots: %+v", top2)
	}

	retained3, err := st.ListUnboundSnapshots(ctx, 10)
	if err != nil {
		t.Fatalf("ListUnboundSnapshots after maxKeep=3 failed: %v", err)
	}
	if len(retained3) != 3 || retained3[2].ID != "snap-54" {
		t.Fatalf("expected 3 snapshots ending with snap-54, got %+v", retained3)
	}
}

func TestApplyPolicyTransform_ConcurrentAtomicRMWAndUnchanged(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// ErrPolicyUnchanged on missing row must not insert or bump version/lamport.
	unchanged, err := st.ApplyPolicyTransform(ctx, "reverse_zones", "n1", func(existing *ClusterPolicy) (string, error) {
		if existing != nil {
			t.Fatalf("expected nil existing policy, got %+v", existing)
		}
		return "", ErrPolicyUnchanged
	})
	if err != nil || unchanged.Key != "reverse_zones" || unchanged.Version != 0 {
		t.Fatalf("unexpected unchanged missing policy result: %+v err=%v", unchanged, err)
	}
	if maxVer, err := st.MaxTargetPolicyVersion(ctx); err != nil || maxVer != 0 {
		t.Fatalf("expected max version 0 after ErrPolicyUnchanged, got %d err=%v", maxVer, err)
	}

	const reverseWorkers = 12
	const otherWorkers = 8

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		versions = make(map[int64]bool, reverseWorkers+otherWorkers)
		lamports = make(map[int64]bool, reverseWorkers+otherWorkers)
		errs     []error
	)

	for i := range reverseWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			zoneName := fmt.Sprintf("%d.180.103.in-addr.arpa.", idx+1)
			pol, err := st.ApplyPolicyTransform(ctx, "reverse_zones", "n1", func(existing *ClusterPolicy) (string, error) {
				var zones []string
				if existing != nil && existing.PayloadJSON != "" {
					if err := json.Unmarshal([]byte(existing.PayloadJSON), &zones); err != nil {
						return "", err
					}
				}
				zones = append(zones, zoneName)
				raw, err := json.Marshal(zones)
				return string(raw), err
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			versions[pol.Version] = true
			lamports[pol.UpdatedLamport] = true
		}(i)
	}

	for i := range otherWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pol, err := st.ApplyPolicyTransform(ctx, "subnet_policies", "n1", func(_ *ClusterPolicy) (string, error) {
				return fmt.Sprintf(`[{"cidr":"10.0.%d.0/24"}]`, idx), nil
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			versions[pol.Version] = true
			lamports[pol.UpdatedLamport] = true
		}(i)
	}

	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("concurrent ApplyPolicyTransform errors: %v", errs)
	}

	total := reverseWorkers + otherWorkers
	if len(versions) != total {
		t.Fatalf("expected %d distinct monotonic versions, got %d (%v)", total, len(versions), versions)
	}
	for v := int64(1); v <= int64(total); v++ {
		if !versions[v] {
			t.Fatalf("missing version %d in %v", v, versions)
		}
	}
	if len(lamports) != total {
		t.Fatalf("expected %d distinct lamport values, got %d", total, len(lamports))
	}

	pol, err := st.GetClusterPolicy(ctx, "reverse_zones")
	if err != nil {
		t.Fatalf("GetClusterPolicy(reverse_zones): %v", err)
	}
	var finalZones []string
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &finalZones); err != nil {
		t.Fatalf("unmarshal final reverse_zones: %v", err)
	}
	if len(finalZones) != reverseWorkers {
		t.Fatalf("expected all %d concurrent reverse zones preserved, got %d (%v)", reverseWorkers, len(finalZones), finalZones)
	}

	// ErrPolicyUnchanged on existing row must return existing policy without bumping version.
	unchangedExisting, err := st.ApplyPolicyTransform(ctx, "reverse_zones", "n1", func(existing *ClusterPolicy) (string, error) {
		if existing == nil || existing.Version != pol.Version {
			t.Fatalf("expected existing policy version %d, got %+v", pol.Version, existing)
		}
		return "", ErrPolicyUnchanged
	})
	if err != nil || unchangedExisting.Version != pol.Version {
		t.Fatalf("expected unchanged version %d, got %+v err=%v", pol.Version, unchangedExisting, err)
	}
	if maxVer, err := st.MaxTargetPolicyVersion(ctx); err != nil || maxVer != int64(total) {
		t.Fatalf("expected max version to remain %d, got %d err=%v", total, maxVer, err)
	}
}
