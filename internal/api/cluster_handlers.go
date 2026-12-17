package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/gorilla/websocket"
)

// LocalInfo describes the runtime status and policy sync state of a single cluster node.
type LocalInfo struct {
	NodeID               string                   `json:"node_id"`
	ClusterID            string                   `json:"cluster_id"`
	Name                 string                   `json:"name"`
	Role                 string                   `json:"role"`
	AdvertiseAddr        string                   `json:"advertise_addr"`
	Version              string                   `json:"version,omitempty"`
	EdgeVersion          string                   `json:"edge_version"`
	Status               string                   `json:"status"`
	AppliedPolicyVersion int64                    `json:"applied_policy_version"`
	TargetPolicyVersion  int64                    `json:"target_policy_version"`
	PolicySyncStatus     cluster.PolicySyncStatus `json:"policy_sync_status"`
}

func (s *Server) localInfo(ctx context.Context) (LocalInfo, error) {
	var appliedVer int64
	if raw, ok, err := s.store.GetMeta(ctx, "applied_policy_version"); err != nil {
		return LocalInfo{}, err
	} else if ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return LocalInfo{}, fmt.Errorf("parse applied_policy_version: %w", err)
		}
		appliedVer = parsed
	}

	targetVer, err := s.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		return LocalInfo{}, err
	}

	return LocalInfo{
		NodeID:               s.mgr.SelfID(),
		ClusterID:            s.mgr.ClusterID(),
		Name:                 s.mgr.NodeName(),
		Role:                 string(s.mgr.Role()),
		AdvertiseAddr:        s.mgr.AdvertiseAddr(),
		Version:              s.getAppVersion(),
		EdgeVersion:          s.mgr.EdgeVersion(),
		Status:               "online",
		AppliedPolicyVersion: appliedVer,
		TargetPolicyVersion:  targetVer,
		PolicySyncStatus:     cluster.ComputePolicySyncStatus(appliedVer, targetVer),
	}, nil
}

func (s *Server) handleLocalInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.localInfo(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

type updateNodeConfigRequest struct {
	Name          string `json:"name"`
	Role          string `json:"role"`
	AdvertiseAddr string `json:"advertise_addr"`
}

func (s *Server) handleLocalUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var req updateNodeConfigRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" && strings.TrimSpace(req.Role) == "" && strings.TrimSpace(req.AdvertiseAddr) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "at least one of name, role, or advertise_addr must be provided")
		return
	}

	ctx := r.Context()
	oldName := s.mgr.NodeName()
	oldRole := string(s.mgr.Role())
	oldAdv := s.mgr.AdvertiseAddr()

	if _, err := s.mgr.UpdateNodeConfig(ctx, req.Name, config.NodeRole(req.Role), req.AdvertiseAddr); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.config_update", s.mgr.SelfID(), map[string]any{
		"old_name":           oldName,
		"new_name":           s.mgr.NodeName(),
		"old_role":           oldRole,
		"new_role":           string(s.mgr.Role()),
		"old_advertise_addr": oldAdv,
		"new_advertise_addr": s.mgr.AdvertiseAddr(),
	})

	// Push the updated peer metadata asynchronously so other nodes see the rename promptly.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.mgr.RunHeartbeatOnce(gCtx, time.Now().UTC())
	}()

	info, err := s.localInfo(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleLocalHealth(w http.ResponseWriter, r *http.Request) {
	if _, err := s.store.CountActiveUsers(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"node_id": s.mgr.SelfID(),
	})
}

func checkWebSocketOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

const (
	wsPingMaxMessageBytes = 4096
	wsPingIdleTimeout     = 2 * time.Minute

	maxJoinTokenTTLSeconds = 7 * 24 * 3600
	maxJoinTokenUses       = 100
)

var wsPingUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		if isPeerMTLS(r) {
			return true
		}
		return checkWebSocketOrigin(r)
	},
}

func (s *Server) handleLocalWSPing(w http.ResponseWriter, r *http.Request) {
	conn, err := wsPingUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// A ping is a few bytes. Bound the message size and the time a silent connection may live so a
	// client cannot pin memory or an idle connection indefinitely.
	conn.SetReadLimit(wsPingMaxMessageBytes)
	prefix := s.mgr.SelfID() + ":"
	for {
		_ = conn.SetReadDeadline(time.Now().Add(wsPingIdleTimeout))
		msgType, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}
		reply := append([]byte(prefix), msg...)
		if err := conn.WriteMessage(msgType, reply); err != nil {
			return
		}
	}
}

func (s *Server) handleClusterJoin(w http.ResponseWriter, r *http.Request) {
	if !isBootstrapSNI(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "cluster join requires bootstrap SNI")
		return
	}

	var req cluster.JoinRequest
	if err := decodeJSONBody(w, r, maxJoinBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	resp, err := s.mgr.HandleJoin(r.Context(), req)
	if err != nil {
		if errors.Is(err, store.ErrInvalidJoinToken) {
			writeError(w, http.StatusUnauthorized, "INVALID_JOIN_TOKEN", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "JOIN_REJECTED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleInternalGossip(w http.ResponseWriter, r *http.Request) {
	peerID, ok := pki.ExtractPeerNodeID(r.TLS)
	if !ok {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "peer mTLS client certificate required")
		return
	}

	var payload cluster.GossipPayload
	if err := decodeJSONBody(w, r, maxGossipBodyBytes, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if payload.SenderNodeID != peerID {
		writeError(w, http.StatusForbidden, "NODE_MISMATCH", "sender_node_id does not match mTLS client certificate")
		return
	}

	// A valid certificate only proves the CA once signed it. Merge state only from nodes this
	// cluster currently lists as active members: unknown nodes cannot introduce themselves
	// through the payload, and removed nodes cannot keep injecting users or policies.
	member, err := s.store.GetPeer(r.Context(), peerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if err != nil || member.Deleted {
		writeError(w, http.StatusForbidden, "UNKNOWN_PEER", "sender is not an active member of this cluster")
		return
	}
	if !s.peerCertMatchesPin(r, peerID) {
		writeError(w, http.StatusForbidden, "CERT_MISMATCH", "client certificate does not match the certificate pinned for this node")
		return
	}

	resp, err := s.mgr.MergeGossip(r.Context(), payload, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "GOSSIP_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	now := time.Now().UTC()
	var appliedSelf int64
	if raw, ok, err := s.store.GetMeta(ctx, "applied_policy_version"); err == nil && ok && strings.TrimSpace(raw) != "" {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
			appliedSelf = parsed
		}
	}

	for i := range peers {
		peers[i].Status = s.mgr.ComputePeerStatus(peers[i], now)
		if peers[i].NodeID == s.mgr.SelfID() {
			peers[i].AppliedPolicyVersion = appliedSelf
			peers[i].EdgeVersion = s.mgr.EdgeVersion()
		}
	}
	writeJSON(w, http.StatusOK, peers)
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "nodeId is required")
		return
	}
	if nodeID == s.mgr.SelfID() {
		writeError(w, http.StatusConflict, "CANNOT_DELETE_SELF", "cannot delete local node from cluster")
		return
	}

	ctx := r.Context()
	peer, err := s.store.GetPeer(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "peer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if peer.Deleted {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "peer not found")
		return
	}

	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	peer.Deleted = true
	peer.UpdatedLamport = lamport
	peer.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertPeer(ctx, peer); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	s.evictPeerTransport(nodeID)

	// The removed node still knows the shared session secret. Rotate it so that node cannot keep
	// forging sessions or actor headers; gossip carries the new secret to the remaining members.
	// The tombstone is already stored, so a failure here is reported but does not undo the removal.
	rotated := true
	if _, rotErr := s.mgr.RotateJWTSecret(ctx); rotErr != nil {
		rotated = false
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	// The rotation signed the acting admin out like everyone else; give them a session under the
	// new secret so removing a node does not interrupt their own work.
	if rotated && !isPeerMTLS(r) && claims.UserID != "" {
		if u, uErr := s.store.GetUserByID(ctx, claims.UserID); uErr == nil && !u.Deleted && !u.Disabled {
			if tok, tErr := s.tm.IssueWithFingerprint(u.ID, u.Username, auth.Role(u.Role), auth.SessionFingerprint(u.PasswordHash, u.TokenEpoch)); tErr == nil {
				s.tm.SetSessionCookie(w, tok)
			}
		}
	}
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.peer_delete", nodeID, map[string]string{
		"secret_rotated": strconv.FormatBool(rotated),
		"node_id":        nodeID,
		"name":           peer.Name,
	})
	writeJSON(w, http.StatusOK, peer)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "limit must be a positive integer")
			return
		}
		if parsed > 1000 {
			parsed = 1000
		}
		limit = parsed
	}

	logs, err := s.store.ListAuditLogs(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.store.ListClusterPolicies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

var policyKeyPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.PathValue("key"))
	if key == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "policy key is required")
		return
	}
	if !policyKeyPattern.MatchString(key) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "policy key must be 1-64 characters of a-z, 0-9 and _")
		return
	}
	if !syncer.IsKnownPolicyKey(key) {
		// Free-form keys replicate to every node, so their number is bounded.
		existing, err := s.store.ListClusterPolicies(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
		custom, found := 0, false
		for _, p := range existing {
			if p.Key == key {
				found = true
			}
			if !syncer.IsKnownPolicyKey(p.Key) {
				custom++
			}
		}
		if !found && custom >= maxCustomPolicies {
			writeError(w, http.StatusConflict, "POLICY_LIMIT", fmt.Sprintf("at most %d custom policies are allowed", maxCustomPolicies))
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "policy payload must be valid JSON")
		return
	}

	// Reject payloads Sync could not compile: a stored malformed policy fails Sync Now on
	// every node and replicates to all of them through gossip.
	if err := syncer.ValidatePolicyPayload(key, string(trimmed)); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}

	expect, err := parseIfMatch(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	ctx := r.Context()
	pol, err := s.commitPolicyUpdateIfMatch(ctx, key, string(trimmed), expect)
	if err != nil {
		if errors.Is(err, errPolicyConflict) {
			writeError(w, http.StatusPreconditionFailed, "POLICY_CONFLICT", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.policy_update", key, map[string]any{
		"key":     key,
		"version": pol.Version,
	})
	writeJSON(w, http.StatusOK, pol)
}

// errPolicyConflict means an If-Match precondition no longer holds.
var errPolicyConflict = errors.New("policy was changed by someone else since it was read")

// commitPolicyUpdateIfMatch stores payloadJSON like commitPolicyUpdate, but when expectVersion is
// set it only does so if the stored policy still has that version (0 meaning "does not exist").
// The comparison happens inside the store transaction, so two editors cannot both pass it.
func (s *Server) commitPolicyUpdateIfMatch(ctx context.Context, key, payloadJSON string, expectVersion *int64) (store.ClusterPolicy, error) {
	return s.store.ApplyPolicyTransform(ctx, key, s.mgr.SelfID(), func(existing *store.ClusterPolicy) (string, error) {
		if expectVersion != nil {
			var current int64
			if existing != nil {
				current = existing.Version
			}
			if current != *expectVersion {
				return "", fmt.Errorf("%w (current version %d)", errPolicyConflict, current)
			}
		}
		return payloadJSON, nil
	})
}

// parseIfMatch reads an optional If-Match header holding a policy version, as a bare or quoted
// integer. It returns nil when the header is absent.
func parseIfMatch(r *http.Request) (*int64, error) {
	raw := strings.TrimSpace(r.Header.Get("If-Match"))
	if raw == "" {
		return nil, nil
	}
	raw = strings.Trim(raw, `"`)
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return nil, fmt.Errorf("If-Match must be a policy version number, got %q", r.Header.Get("If-Match"))
	}
	return &v, nil
}

type createJoinTokenRequest struct {
	TTLSeconds int64 `json:"ttl_seconds"`
	MaxUses    int   `json:"max_uses"`
}

func (s *Server) handleCreateJoinToken(w http.ResponseWriter, r *http.Request) {
	var req createJoinTokenRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if req.TTLSeconds < 0 || req.MaxUses < 0 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "ttl_seconds and max_uses must be non-negative")
		return
	}
	if req.TTLSeconds > maxJoinTokenTTLSeconds || req.MaxUses > maxJoinTokenUses {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", fmt.Sprintf(
			"ttl_seconds must be at most %d and max_uses at most %d", maxJoinTokenTTLSeconds, maxJoinTokenUses))
		return
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 3600
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	tokStr, meta, err := s.mgr.CreateJoinToken(ctx, claims.Username, time.Duration(req.TTLSeconds)*time.Second, req.MaxUses)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.join_token_create", meta.ID, map[string]any{
		"token_id":    meta.ID,
		"ttl_seconds": req.TTLSeconds,
		"max_uses":    req.MaxUses,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": tokStr,
		"meta":  meta,
	})
}

func (s *Server) handleListJoinTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListJoinTokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleRevokeJoinToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "token id is required")
		return
	}
	ctx := r.Context()
	if err := s.store.RevokeJoinToken(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "join token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.join_token_revoke", id, map[string]string{"token_id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	for i := range users {
		users[i].PasswordHash = ""
		users[i].TOTPSecret = ""
	}
	writeJSON(w, http.StatusOK, users)
}

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	username := strings.TrimSpace(req.Username)
	role := auth.Role(strings.TrimSpace(req.Role))
	if username == "" || req.Password == "" || !role.IsValid() {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "valid username, password, and role (admin|operator|viewer) are required")
		return
	}
	if err := auth.ValidatePassword(req.Password, username); err != nil {
		writeWeakPassword(w, err)
		return
	}

	userID, err := newUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	existing, err := s.store.GetUserByUsername(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if err == nil {
		if !existing.Deleted {
			writeError(w, http.StatusConflict, "USERNAME_EXISTS", "username already exists")
			return
		}
		// Disambiguate soft-deleted tombstone with a bumped Lamport clock so UNIQUE(username) permits recreation.
		tombLamport, err := s.store.NextLamport(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
		existing.Username = existing.Username + "__deleted_" + existing.ID
		existing.UpdatedLamport = tombLamport
		existing.UpdatedBy = s.mgr.SelfID()
		if err := s.store.UpsertUser(ctx, existing); err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
	}

	userLamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	user := store.User{
		ID:             userID,
		Username:       username,
		PasswordHash:   hash,
		Role:           string(role),
		UpdatedLamport: userLamport,
		UpdatedBy:      s.mgr.SelfID(),
	}
	if err := s.store.UpsertUser(ctx, user); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.user_create", userID, map[string]string{
		"username": username,
		"role":     string(role),
	})

	user.PasswordHash = ""
	user.TOTPSecret = ""
	writeJSON(w, http.StatusCreated, user)
}

type patchUserRequest struct {
	Role        *string `json:"role"`
	Disabled    *bool   `json:"disabled"`
	Password    *string `json:"password"`
	DisableTOTP *bool   `json:"disable_totp"`
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "user id is required")
		return
	}

	var req patchUserRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	var trimmedRole *string
	if req.Role != nil {
		rVal := strings.TrimSpace(*req.Role)
		if !auth.Role(rVal).IsValid() {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid role")
			return
		}
		trimmedRole = &rVal
	}
	if req.Password != nil && *req.Password == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "password must not be empty")
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if u.Deleted {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
		return
	}

	newRole := u.Role
	if trimmedRole != nil {
		newRole = *trimmedRole
	}
	newDisabled := u.Disabled
	if req.Disabled != nil {
		newDisabled = *req.Disabled
	}

	isActiveAdmin := u.Role == string(auth.RoleAdmin) && !u.Deleted && !u.Disabled
	losesActiveAdmin := newRole != string(auth.RoleAdmin) || newDisabled
	if isActiveAdmin && losesActiveAdmin {
		admins, err := s.store.CountActiveAdmins(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
		if admins <= 1 {
			writeError(w, http.StatusConflict, "LAST_ADMIN", "cannot disable or demote the last active admin")
			return
		}
	}

	if req.Password != nil {
		if err := auth.ValidatePassword(*req.Password, u.Username); err != nil {
			writeWeakPassword(w, err)
			return
		}
		hash, err := auth.HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		u.PasswordHash = hash
	}
	if req.DisableTOTP != nil && *req.DisableTOTP {
		u.TOTPSecret = ""
		u.TOTPEnabled = false
	}
	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	u.Role = newRole
	u.Disabled = newDisabled
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.user_update", id, map[string]any{
		"role":     u.Role,
		"disabled": u.Disabled,
	})

	u.PasswordHash = ""
	u.TOTPSecret = ""
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "user id is required")
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if u.Deleted {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "user not found")
		return
	}

	if u.Role == string(auth.RoleAdmin) && !u.Deleted && !u.Disabled {
		admins, err := s.store.CountActiveAdmins(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
		if admins <= 1 {
			writeError(w, http.StatusConflict, "LAST_ADMIN", "cannot delete the last active admin")
			return
		}
	}

	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	u.Deleted = true
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.user_delete", id, map[string]string{
		"username": u.Username,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
