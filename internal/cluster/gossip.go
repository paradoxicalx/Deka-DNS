package cluster

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	// PeerOfflineThreshold is the maximum elapsed time since a peer's last heartbeat before it is considered offline.
	PeerOfflineThreshold = 30 * time.Second

	defaultGossipAuditLimit = 500
	maxGossipResponseBytes  = 32 << 20
	defaultPeerTimeout      = 3 * time.Second
	// maxHeartbeatTimeout caps one heartbeat call whatever the configured peer timeout is. A round
	// waits for its slowest peer, so a longer wait on one dead peer would delay the next round until
	// healthy peers pass PeerOfflineThreshold.
	maxHeartbeatTimeout = PeerOfflineThreshold / 3
)

// PolicySyncStatus represents whether a node's applied policy matches the cluster target policy version.
type PolicySyncStatus string

const (
	// PolicyInSync indicates the node has applied the latest cluster target policy version.
	PolicyInSync PolicySyncStatus = "in_sync"
	// PolicyPendingSync indicates the node has pending policy drift awaiting manual Sync Now.
	PolicyPendingSync PolicySyncStatus = "pending_sync"
)

// GossipPayload carries a node's Lamport clock, liveness metadata, and full soft-state snapshot to a peer.
type GossipPayload struct {
	SenderNodeID               string            `json:"sender_node_id"`
	SenderLamport              int64             `json:"sender_lamport"`
	SenderEdgeVersion          string            `json:"sender_edge_version"`
	SenderAppliedPolicyVersion int64             `json:"sender_applied_policy_version"`
	State                      store.GossipState `json:"state"`
}

// GossipResponse returns the receiver's Lamport clock, liveness metadata, and merged soft-state snapshot.
type GossipResponse struct {
	ReceiverNodeID               string            `json:"receiver_node_id"`
	ReceiverLamport              int64             `json:"receiver_lamport"`
	ReceiverEdgeVersion          string            `json:"receiver_edge_version"`
	ReceiverAppliedPolicyVersion int64             `json:"receiver_applied_policy_version"`
	State                        store.GossipState `json:"state"`
}

// ComputePolicySyncStatus returns PolicyPendingSync when applied < target, and PolicyInSync otherwise.
func ComputePolicySyncStatus(applied, target int64) PolicySyncStatus {
	if applied < target {
		return PolicyPendingSync
	}
	return PolicyInSync
}

func lwwWins(inLamport int64, inBy string, curLamport int64, curBy string) bool {
	return inLamport > curLamport || (inLamport == curLamport && inBy > curBy)
}

// MergeGossip advances the local Lamport clock, merges replicated peers/users/policies using deterministic LWW,
// appends audit logs idempotently, updates the sender's local heartbeat telemetry, and returns the merged state.
// It never applies policies or raises this node's own applied_policy_version; it may lower it so a node
// that received policy content its last Sync did not include is shown as Pending Sync.
func (m *Manager) MergeGossip(ctx context.Context, remote GossipPayload, now time.Time) (GossipResponse, error) {
	if m == nil || m.store == nil {
		return GossipResponse{}, errors.New("cluster manager is not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	m.mergeMu.Lock()
	defer m.mergeMu.Unlock()

	lamport, err := m.store.AdvanceLamport(ctx, remote.SenderLamport)
	if err != nil {
		return GossipResponse{}, fmt.Errorf("advance lamport clock: %w", err)
	}

	peerMap, err := m.mergePeers(ctx, remote.State.Peers)
	if err != nil {
		return GossipResponse{}, err
	}
	if remote.SenderNodeID != "" && remote.SenderNodeID != m.selfID {
		if senderPeer, known := peerMap[remote.SenderNodeID]; known && !senderPeer.Deleted {
			err := m.store.UpdatePeerHeartbeat(
				ctx,
				remote.SenderNodeID,
				"online",
				remote.SenderEdgeVersion,
				remote.SenderAppliedPolicyVersion,
				now.Unix(),
			)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return GossipResponse{}, fmt.Errorf("update sender peer heartbeat: %w", err)
			}
		}
	}

	if err := m.mergeUsers(ctx, remote.State.Users); err != nil {
		return GossipResponse{}, err
	}
	if err := m.mergePolicies(ctx, remote.State.Policies); err != nil {
		return GossipResponse{}, err
	}
	if err := m.mergeJWTSecret(ctx, remote.State.JWTSecret); err != nil {
		return GossipResponse{}, err
	}
	for _, entry := range remote.State.AuditLogs {
		if entry.ID == "" {
			continue
		}
		if err := m.store.InsertAuditLog(ctx, entry); err != nil {
			return GossipResponse{}, fmt.Errorf("merge audit log %q: %w", entry.ID, err)
		}
	}

	appliedVer, err := m.readAppliedPolicyVersion(ctx)
	if err != nil {
		return GossipResponse{}, err
	}
	state, err := m.store.ExportGossipState(ctx, defaultGossipAuditLimit)
	if err != nil {
		return GossipResponse{}, fmt.Errorf("export gossip state: %w", err)
	}

	return GossipResponse{
		ReceiverNodeID:               m.selfID,
		ReceiverLamport:              lamport,
		ReceiverEdgeVersion:          m.EdgeVersion(),
		ReceiverAppliedPolicyVersion: appliedVer,
		State:                        state,
	}, nil
}

func (m *Manager) mergePeers(ctx context.Context, incoming []store.Peer) (map[string]store.Peer, error) {
	existing, err := m.store.ListPeers(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list peers for merge: %w", err)
	}
	peerMap := make(map[string]store.Peer, len(existing))
	for _, p := range existing {
		peerMap[p.NodeID] = p
	}

	for _, rp := range incoming {
		if rp.NodeID == "" {
			continue
		}
		cur, exists := peerMap[rp.NodeID]
		if !exists {
			merged := rp
			merged.LastSeenAt = 0
			merged.Status = "offline"
			merged.EdgeVersion = ""
			merged.AppliedPolicyVersion = 0
			if merged.NodeID == m.selfID {
				merged.Status = "online"
				merged.EdgeVersion = m.EdgeVersion()
			}
			if err := m.store.UpsertPeer(ctx, merged); err != nil {
				return nil, fmt.Errorf("insert merged peer %q: %w", rp.NodeID, err)
			}
			peerMap[rp.NodeID] = merged
			continue
		}

		if lwwWins(rp.UpdatedLamport, rp.UpdatedBy, cur.UpdatedLamport, cur.UpdatedBy) {
			merged := rp
			// Preserve local liveness and direct-heartbeat telemetry against third-party wall clocks.
			merged.LastSeenAt = cur.LastSeenAt
			merged.Status = cur.Status
			merged.EdgeVersion = cur.EdgeVersion
			merged.AppliedPolicyVersion = cur.AppliedPolicyVersion
			if err := m.store.UpsertPeer(ctx, merged); err != nil {
				return nil, fmt.Errorf("update merged peer %q: %w", rp.NodeID, err)
			}
			peerMap[rp.NodeID] = merged
		}
	}
	return peerMap, nil
}

func (m *Manager) mergeUsers(ctx context.Context, incoming []store.User) error {
	existing, err := m.store.ListUsers(ctx, true)
	if err != nil {
		return fmt.Errorf("list users for merge: %w", err)
	}
	userMap := make(map[string]store.User, len(existing))
	byUsername := make(map[string]store.User, len(existing))
	for _, u := range existing {
		userMap[u.ID] = u
		if u.Username != "" {
			byUsername[u.Username] = u
		}
	}

	for _, ru := range incoming {
		if ru.ID == "" {
			continue
		}
		cur, exists := userMap[ru.ID]
		if exists && !lwwWins(ru.UpdatedLamport, ru.UpdatedBy, cur.UpdatedLamport, cur.UpdatedBy) {
			// The row loses, but a logout recorded on the sender must still reach this node.
			if ru.TokenEpoch > cur.TokenEpoch {
				if _, err := m.store.RaiseUserTokenEpoch(ctx, ru.ID, ru.TokenEpoch); err != nil {
					return fmt.Errorf("raise merged token epoch %q: %w", ru.ID, err)
				}
				cur.TokenEpoch = ru.TokenEpoch
				userMap[ru.ID] = cur
			}
			continue
		}

		if ru.Username != "" {
			if cu, taken := byUsername[ru.Username]; taken && cu.ID != ru.ID {
				if !lwwWins(ru.UpdatedLamport, ru.UpdatedBy, cu.UpdatedLamport, cu.UpdatedBy) {
					continue
				}
				disambiguated := cu
				disambiguated.Deleted = true
				disambiguated.Username = cu.Username + "__superseded_" + cu.ID
				if err := m.store.UpsertUser(ctx, disambiguated); err != nil {
					return fmt.Errorf("disambiguate colliding user %q: %w", cu.ID, err)
				}
				delete(byUsername, cu.Username)
				userMap[disambiguated.ID] = disambiguated
				byUsername[disambiguated.Username] = disambiguated
			}
		}

		if exists && cur.Username != "" && cur.Username != ru.Username {
			delete(byUsername, cur.Username)
		}
		if err := m.store.UpsertUser(ctx, ru); err != nil {
			return fmt.Errorf("upsert merged user %q: %w", ru.ID, err)
		}
		userMap[ru.ID] = ru
		if ru.Username != "" {
			byUsername[ru.Username] = ru
		}
	}
	return nil
}

func (m *Manager) mergePolicies(ctx context.Context, incoming []store.ClusterPolicy) error {
	existing, err := m.store.ListClusterPolicies(ctx)
	if err != nil {
		return fmt.Errorf("list policies for merge: %w", err)
	}
	policyMap := make(map[string]store.ClusterPolicy, len(existing))
	for _, p := range existing {
		policyMap[p.Key] = p
	}

	changed := false
	for _, rp := range incoming {
		if rp.Key == "" {
			continue
		}
		cur, exists := policyMap[rp.Key]
		if !exists || lwwWins(rp.UpdatedLamport, rp.UpdatedBy, cur.UpdatedLamport, cur.UpdatedBy) {
			if err := m.store.UpsertClusterPolicy(ctx, rp); err != nil {
				return fmt.Errorf("upsert merged policy %q: %w", rp.Key, err)
			}
			if !exists || cur.PayloadJSON != rp.PayloadJSON {
				changed = true
			}
			policyMap[rp.Key] = rp
		}
	}
	if changed {
		return m.markPendingIfUnapplied(ctx, policyMap)
	}
	return nil
}

// markPendingIfUnapplied keeps Pending Sync honest. Versions are assigned as local max+1, so two
// admins editing different keys on different nodes can both produce version N+1. A node that
// already applied N would then see applied == target although the other node's change was never
// compiled into its snapshot. When merged policy content changes, drop the applied version below
// the highest policy version so the node shows Pending Sync until an admin runs Sync Now.
// This never applies anything and never raises the applied version.
func (m *Manager) markPendingIfUnapplied(ctx context.Context, policies map[string]store.ClusterPolicy) error {
	var maxVersion int64
	for _, p := range policies {
		if p.Version > maxVersion {
			maxVersion = p.Version
		}
	}
	applied, err := m.readAppliedPolicyVersion(ctx)
	if err != nil {
		return err
	}
	if maxVersion > 0 && applied >= maxVersion {
		if err := m.store.SetMeta(ctx, "applied_policy_version", strconv.FormatInt(maxVersion-1, 10)); err != nil {
			return fmt.Errorf("mark policy sync pending: %w", err)
		}
	}
	return nil
}

const minSessionSecretLen = 32

func validSessionSecret(s string) bool { return len(s) >= minSessionSecretLen }

// RotateJWTSecret replaces the shared session secret with a fresh random one, bumps its generation
// so gossip carries it to every remaining member, and applies it locally. Call it when a node is
// removed: the removed node still holds the old secret and could otherwise keep forging sessions.
// Every existing session is invalidated, so users sign in again once.
func (m *Manager) RotateJWTSecret(ctx context.Context) (store.JWTSecretRecord, error) {
	m.mergeMu.Lock()
	defer m.mergeMu.Unlock()

	cur, err := m.store.GetJWTSecretRecord(ctx)
	if err != nil {
		return store.JWTSecretRecord{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return store.JWTSecretRecord{}, fmt.Errorf("generate session secret: %w", err)
	}
	rec := store.JWTSecretRecord{
		Secret:     hex.EncodeToString(raw[:]),
		Generation: cur.Generation + 1,
		UpdatedBy:  m.selfID,
	}
	if err := m.store.SetJWTSecretRecord(ctx, rec); err != nil {
		return store.JWTSecretRecord{}, err
	}
	if m.secretHandler != nil {
		m.secretHandler([]byte(rec.Secret))
	}
	return rec, nil
}

// mergeJWTSecret adopts a replicated session secret when it is a newer generation than the local
// one (ties are ordered by UpdatedBy). Malformed or short secrets are ignored. Callers hold mergeMu.
func (m *Manager) mergeJWTSecret(ctx context.Context, in *store.JWTSecretRecord) error {
	if in == nil || !validSessionSecret(in.Secret) {
		return nil
	}
	cur, err := m.store.GetJWTSecretRecord(ctx)
	if err != nil {
		return err
	}
	if !(in.Generation > cur.Generation || (in.Generation == cur.Generation && in.Generation > 0 && in.UpdatedBy > cur.UpdatedBy)) {
		return nil
	}
	if in.Secret == cur.Secret && in.Generation == cur.Generation {
		return nil
	}
	if err := m.store.SetJWTSecretRecord(ctx, *in); err != nil {
		return err
	}
	if m.secretHandler != nil {
		m.secretHandler([]byte(in.Secret))
	}
	return nil
}

func (m *Manager) readAppliedPolicyVersion(ctx context.Context) (int64, error) {
	raw, ok, err := m.store.GetMeta(ctx, "applied_policy_version")
	if err != nil {
		return 0, fmt.Errorf("read applied_policy_version: %w", err)
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	ver, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse applied_policy_version %q: %w", raw, err)
	}
	return ver, nil
}

// ComputePeerStatus computes a peer's liveness status: "online" for self or when now - last_seen_at <= 30s, else "offline".
func (m *Manager) ComputePeerStatus(p store.Peer, now time.Time) string {
	if m != nil && m.selfID != "" && p.NodeID == m.selfID {
		return "online"
	}
	if p.LastSeenAt <= 0 {
		return "offline"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Unix()-p.LastSeenAt <= int64(PeerOfflineThreshold/time.Second) {
		return "online"
	}
	return "offline"
}

// RunHeartbeatOnce fans out gossip state over mTLS to all active non-self peers in parallel,
// merging responses and marking unreachable peers offline without failing local operations.
func (m *Manager) RunHeartbeatOnce(ctx context.Context, now time.Time) {
	if m == nil || m.store == nil || m.bundle == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	peers, err := m.store.ListPeers(ctx, false)
	if err != nil {
		return
	}
	targets := make([]store.Peer, 0, len(peers))
	for _, peer := range peers {
		if peer.Deleted || peer.NodeID == "" || peer.NodeID == m.selfID || strings.TrimSpace(peer.AdvertiseAddr) == "" {
			continue
		}
		targets = append(targets, peer)
	}
	if len(targets) == 0 {
		return
	}

	lamport, err := m.store.NextLamport(ctx)
	if err != nil {
		return
	}
	appliedVer, err := m.readAppliedPolicyVersion(ctx)
	if err != nil {
		return
	}
	state, err := m.store.ExportGossipState(ctx, defaultGossipAuditLimit)
	if err != nil {
		return
	}

	payloadBytes, err := json.Marshal(GossipPayload{
		SenderNodeID:               m.selfID,
		SenderLamport:              lamport,
		SenderEdgeVersion:          m.EdgeVersion(),
		SenderAppliedPolicyVersion: appliedVer,
		State:                      state,
	})
	if err != nil {
		return
	}

	var wg sync.WaitGroup
	for _, peer := range targets {
		wg.Add(1)
		go func(target store.Peer) {
			defer wg.Done()
			m.heartbeatPeer(ctx, target, payloadBytes, now)
		}(peer)
	}
	wg.Wait()
}

func (m *Manager) heartbeatTimeout() time.Duration {
	timeout := m.PeerTimeout()
	if timeout <= 0 {
		timeout = defaultPeerTimeout
	}
	return min(timeout, maxHeartbeatTimeout)
}

func (m *Manager) heartbeatPeer(ctx context.Context, peer store.Peer, payloadBytes []byte, now time.Time) {
	timeout := m.heartbeatTimeout()

	tr, err := pki.NewPeerTransport(m.bundle, peer.NodeID, timeout)
	if err != nil {
		m.markPeerOffline(ctx, peer)
		return
	}
	defer tr.CloseIdleConnections()

	addr := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(peer.AdvertiseAddr), "https://"), "http://")
	addr = strings.TrimSuffix(addr, "/")
	endpoint := "https://" + addr + "/api/v1/internal/gossip"

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		m.markPeerOffline(ctx, peer)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	resp, err := client.Do(req)
	if err != nil {
		m.markPeerOffline(ctx, peer)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		m.markPeerOffline(ctx, peer)
		return
	}

	var gossipResp GossipResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGossipResponseBytes)).Decode(&gossipResp); err != nil {
		m.markPeerOffline(ctx, peer)
		return
	}
	if gossipResp.ReceiverNodeID != peer.NodeID {
		m.markPeerOffline(ctx, peer)
		return
	}

	_, _ = m.MergeGossip(ctx, GossipPayload{
		SenderNodeID:               peer.NodeID,
		SenderLamport:              gossipResp.ReceiverLamport,
		SenderEdgeVersion:          gossipResp.ReceiverEdgeVersion,
		SenderAppliedPolicyVersion: gossipResp.ReceiverAppliedPolicyVersion,
		State:                      gossipResp.State,
	}, now)
}

func (m *Manager) markPeerOffline(ctx context.Context, peer store.Peer) {
	m.mergeMu.Lock()
	defer m.mergeMu.Unlock()

	cur, err := m.store.GetPeer(ctx, peer.NodeID)
	if err != nil {
		return
	}
	if cur.Deleted || cur.LastSeenAt > peer.LastSeenAt {
		return
	}
	_ = m.store.UpdatePeerHeartbeat(ctx, peer.NodeID, "offline", cur.EdgeVersion, cur.AppliedPolicyVersion, cur.LastSeenAt)
}

// StartHeartbeat runs an initial gossip heartbeat and then repeats on interval until ctx is canceled.
func (m *Manager) StartHeartbeat(ctx context.Context, interval time.Duration) {
	if m == nil || interval <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	m.RunHeartbeatOnce(ctx, time.Now().UTC())

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			m.RunHeartbeatOnce(ctx, t.UTC())
		}
	}
}
