package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	maxJoinResponseBytes = 32 << 20
	maxJoinErrorBytes    = 4096
)

// JoinRequest carries a joining node's bootstrap token credentials, identity, and CSR.
type JoinRequest struct {
	TokenID         string `json:"token_id"`
	BootstrapSecret string `json:"bootstrap_secret"`
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	AdvertiseAddr   string `json:"advertise_addr"`
	Role            string `json:"role"`
	CSRPEM          string `json:"csr_pem"`
}

// JoinResponse returns the Cluster CA material, signed leaf cert, shared JWT secret, and initial cluster state.
type JoinResponse struct {
	ClusterID    string            `json:"cluster_id"`
	CACertPEM    string            `json:"ca_cert_pem"`
	CAKeyPEM     string            `json:"ca_key_pem"`
	LeafCertPEM  string            `json:"leaf_cert_pem"`
	JWTSecret    string            `json:"jwt_secret"`
	InitialState store.GossipState `json:"initial_state"`
}

// Manager holds the local node identity and coordinates cluster membership operations.
type Manager struct {
	store         *store.Store
	bundle        *pki.Bundle
	selfID        string
	clusterID     string
	nodeName      string
	advertiseAddr string
	role          config.NodeRole
	peerTimeout   time.Duration
	edgeVersion   string
	cfgMu         sync.RWMutex
	mergeMu       sync.Mutex
	secretHandler func([]byte)
	joinMu        sync.Mutex
}

// NewManager constructs a cluster Manager for the local node.
func NewManager(
	st *store.Store,
	bundle *pki.Bundle,
	selfID, clusterID, nodeName, advertiseAddr string,
	role config.NodeRole,
	peerTimeout time.Duration,
) *Manager {
	return &Manager{
		store:         st,
		bundle:        bundle,
		selfID:        selfID,
		clusterID:     clusterID,
		nodeName:      nodeName,
		advertiseAddr: advertiseAddr,
		role:          role,
		peerTimeout:   peerTimeout,
	}
}

// SetSecretRotationHandler registers the callback that applies a newly adopted session secret to
// the in-memory token manager. It must be set before the node serves traffic.
func (m *Manager) SetSecretRotationHandler(fn func([]byte)) {
	m.mergeMu.Lock()
	m.secretHandler = fn
	m.mergeMu.Unlock()
}

// SelfID returns the local node's unique cluster ID.
func (m *Manager) SelfID() string { return m.selfID }

// ClusterID returns the cluster's unique ID.
func (m *Manager) ClusterID() string { return m.clusterID }

// NodeName returns the local node's display hostname.
func (m *Manager) NodeName() string {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.nodeName
}

// PeerTimeout returns the live timeout for calls to other cluster nodes.
func (m *Manager) PeerTimeout() time.Duration {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.peerTimeout
}

// SetPeerTimeout changes the timeout used by subsequent calls to other cluster nodes.
func (m *Manager) SetPeerTimeout(d time.Duration) {
	m.cfgMu.Lock()
	m.peerTimeout = d
	m.cfgMu.Unlock()
}

// AdvertiseAddr returns the local node's reachable host:port address.
func (m *Manager) AdvertiseAddr() string {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.advertiseAddr
}

// Role returns the local node's replication role.
func (m *Manager) Role() config.NodeRole {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.role
}

// EdgeVersion returns the reported deka-edge data-plane version for this node.
func (m *Manager) EdgeVersion() string {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.edgeVersion
}

// UpdateNodeConfig validates, persists, and propagates updates to the local node's display name,
// replication role, and/or cluster advertise address.
func (m *Manager) UpdateNodeConfig(ctx context.Context, name string, role config.NodeRole, advertiseAddr string) (store.Peer, error) {
	if m == nil || m.store == nil {
		return store.Peer{}, errors.New("cluster manager is not initialized")
	}

	m.cfgMu.RLock()
	nextName := m.nodeName
	nextRole := m.role
	nextAdv := m.advertiseAddr
	edgeVer := m.edgeVersion
	m.cfgMu.RUnlock()

	trimmedName := strings.TrimSpace(name)
	if name != "" {
		if trimmedName == "" || len(trimmedName) > 64 {
			return store.Peer{}, errors.New("node name must be 1..64 characters")
		}
		for i := 0; i < len(trimmedName); i++ {
			b := trimmedName[i]
			if b < 0x20 || b == 0x7f {
				return store.Peer{}, errors.New("node name contains control characters")
			}
		}
		nextName = trimmedName
	}

	if strings.TrimSpace(string(role)) != "" {
		r := config.NodeRole(strings.TrimSpace(string(role)))
		if !isValidRole(r) {
			return store.Peer{}, fmt.Errorf("invalid role %q", role)
		}
		nextRole = r
	}

	if strings.TrimSpace(advertiseAddr) != "" {
		trimmedAdv := strings.TrimSpace(advertiseAddr)
		if err := validateAdvertiseAddr(trimmedAdv); err != nil {
			return store.Peer{}, fmt.Errorf("invalid advertise_addr: %w", err)
		}
		nextAdv = trimmedAdv
	}

	metaUpdates := map[string]string{
		"node_name":           nextName,
		"node_role":           string(nextRole),
		"advertise_addr":      nextAdv,
		"node_config_managed": "1",
	}
	for k, v := range metaUpdates {
		if err := m.store.SetMeta(ctx, k, v); err != nil {
			return store.Peer{}, fmt.Errorf("persist %s: %w", k, err)
		}
	}

	existing, err := m.store.GetPeer(ctx, m.selfID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.Peer{}, fmt.Errorf("load self peer: %w", err)
	}
	if errors.Is(err, store.ErrNotFound) {
		existing = store.Peer{
			NodeID: m.selfID,
			Status: "online",
		}
	}
	lamport, err := m.store.AdvanceLamport(ctx, existing.UpdatedLamport)
	if err != nil {
		return store.Peer{}, fmt.Errorf("allocate lamport: %w", err)
	}
	existing.Name = nextName
	existing.Role = string(nextRole)
	existing.AdvertiseAddr = nextAdv
	if existing.Status == "" {
		existing.Status = "online"
	}
	if edgeVer != "" {
		existing.EdgeVersion = edgeVer
	}
	existing.LastSeenAt = time.Now().UTC().Unix()
	existing.UpdatedLamport = lamport
	existing.UpdatedBy = m.selfID
	if err := m.store.UpsertPeer(ctx, existing); err != nil {
		return store.Peer{}, fmt.Errorf("upsert self peer: %w", err)
	}

	m.cfgMu.Lock()
	m.nodeName = nextName
	m.role = nextRole
	m.advertiseAddr = nextAdv
	m.cfgMu.Unlock()

	return existing, nil
}

// HandleJoin validates and consumes a join token, signs the joining node's CSR, registers the peer,
// records an audit event, and returns the cluster CA bundle and initial state snapshot.
func (m *Manager) HandleJoin(ctx context.Context, req JoinRequest) (JoinResponse, error) {
	if m == nil || m.store == nil || m.bundle == nil {
		return JoinResponse{}, errors.New("cluster manager is not initialized")
	}
	if err := validateJoinRequest(req); err != nil {
		return JoinResponse{}, err
	}
	if len(m.bundle.CACertPEM) == 0 || len(m.bundle.CAKeyPEM) == 0 {
		return JoinResponse{}, errors.New("cluster CA signing material is unavailable")
	}

	jwtSecret, ok, err := m.store.GetMeta(ctx, "jwt_secret")
	if err != nil {
		return JoinResponse{}, fmt.Errorf("read jwt_secret: %w", err)
	}
	if !ok || jwtSecret == "" {
		return JoinResponse{}, errors.New("cluster jwt_secret is not initialized")
	}

	// Serialize joins so the node_id uniqueness check and the peer insert are atomic.
	m.joinMu.Lock()
	defer m.joinMu.Unlock()

	// node_id is chosen by the joiner. Never let a join replace (or resurrect) an existing peer,
	// including tombstones: removed nodes must re-join with a fresh identity.
	if _, err := m.store.GetPeer(ctx, req.NodeID); err == nil {
		return JoinResponse{}, fmt.Errorf("node_id %q is already registered in this cluster", req.NodeID)
	} else if !errors.Is(err, store.ErrNotFound) {
		return JoinResponse{}, fmt.Errorf("check existing node_id: %w", err)
	}

	// Do every step that can fail for reasons unrelated to the token before consuming it, so a
	// malformed CSR or a transient error does not burn a single-use token.
	leafCertPEM, err := pki.SignNodeCSR(m.bundle.CACertPEM, m.bundle.CAKeyPEM, []byte(req.CSRPEM), req.NodeID)
	if err != nil {
		return JoinResponse{}, fmt.Errorf("sign joining node CSR: %w", err)
	}
	targetVer, err := m.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		return JoinResponse{}, err
	}

	now := time.Now().UTC().Unix()
	tok, err := m.store.ConsumeJoinToken(ctx, req.TokenID, hashSecretSHA256(req.BootstrapSecret), now)
	if err != nil {
		return JoinResponse{}, err
	}

	lamport, err := m.store.NextLamport(ctx)
	if err != nil {
		return JoinResponse{}, err
	}

	if err := m.store.UpsertPeer(ctx, store.Peer{
		NodeID:              req.NodeID,
		Name:                req.NodeName,
		AdvertiseAddr:       req.AdvertiseAddr,
		Role:                req.Role,
		Status:              "online",
		LastSeenAt:          now,
		TargetPolicyVersion: targetVer,
		UpdatedLamport:      lamport,
		UpdatedBy:           m.selfID,
		Deleted:             false,
	}); err != nil {
		return JoinResponse{}, err
	}
	// Pin the certificate just issued so a later certificate forged for this node ID is refused.
	if fingerprint, fpErr := pki.FingerprintSHA256(leafCertPEM); fpErr == nil {
		if _, pinErr := m.store.PinPeerCert(ctx, req.NodeID, fingerprint); pinErr != nil {
			return JoinResponse{}, pinErr
		}
	}

	auditID, err := newUUIDv4()
	if err != nil {
		return JoinResponse{}, err
	}
	detailJSON, err := json.Marshal(map[string]string{
		"node_id":        req.NodeID,
		"node_name":      req.NodeName,
		"advertise_addr": req.AdvertiseAddr,
		"role":           req.Role,
		"token_id":       tok.ID,
	})
	if err != nil {
		return JoinResponse{}, fmt.Errorf("marshal join audit detail: %w", err)
	}
	if err := m.store.InsertAuditLog(ctx, store.AuditLog{
		ID:           auditID,
		TS:           now,
		Actor:        tok.CreatedBy,
		ActorRole:    "admin",
		NodeID:       req.NodeID,
		Action:       "cluster.node_join",
		Target:       req.NodeID,
		DetailJSON:   string(detailJSON),
		OriginNodeID: m.selfID,
	}); err != nil {
		return JoinResponse{}, err
	}

	state, err := m.store.ExportGossipState(ctx, 500)
	if err != nil {
		return JoinResponse{}, err
	}

	return JoinResponse{
		ClusterID:    m.clusterID,
		CACertPEM:    string(m.bundle.CACertPEM),
		CAKeyPEM:     string(m.bundle.CAKeyPEM),
		LeafCertPEM:  string(leafCertPEM),
		JWTSecret:    jwtSecret,
		InitialState: state,
	}, nil
}

// ErrDataDirInitialized is returned when JoinCluster is pointed at a data directory that already
// holds a node identity.
var ErrDataDirInitialized = errors.New("cluster: data directory already contains a node identity")

// JoinCluster decodes a bootstrap join token, generates node credentials, performs a CA-pinned
// TLS bootstrap join against the seed node, and persists the PKI bundle and initial SQLite state.
func JoinCluster(ctx context.Context, rawToken, dataDir, nodeName, advertiseAddr string, role config.NodeRole) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("dataDir must not be empty")
	}
	if strings.TrimSpace(nodeName) == "" {
		return "", errors.New("nodeName must not be empty")
	}
	if strings.TrimSpace(advertiseAddr) == "" {
		return "", errors.New("advertiseAddr must not be empty")
	}
	if !isValidRole(role) {
		return "", fmt.Errorf("invalid node role %q", role)
	}
	// Refuse before touching the network: the seed consumes the one-time token on a successful
	// join, and persisting the result would overwrite this node's PKI and identity.
	for _, marker := range []string{filepath.Join(dataDir, "pki", "ca.crt"), filepath.Join(dataDir, "deka-dns.db")} {
		if _, statErr := os.Stat(marker); statErr == nil {
			return "", fmt.Errorf("%w (%s exists)", ErrDataDirInitialized, marker)
		}
	}

	payload, err := DecodeJoinToken(rawToken)
	if err != nil {
		return "", err
	}
	if payload.ExpiresAt <= time.Now().UTC().Unix() {
		return "", errors.New("join token has expired")
	}

	nodeID, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	csrPEM, keyPEM, err := pki.GenerateNodeCSR(nodeID, advertiseAddr)
	if err != nil {
		return "", err
	}

	reqBody, err := json.Marshal(JoinRequest{
		TokenID:         payload.TokenID,
		BootstrapSecret: payload.BootstrapSecret,
		NodeID:          nodeID,
		NodeName:        nodeName,
		AdvertiseAddr:   advertiseAddr,
		Role:            string(role),
		CSRPEM:          string(csrPEM),
	})
	if err != nil {
		return "", fmt.Errorf("marshal join request: %w", err)
	}

	joinResp, err := sendBootstrapJoinRequest(ctx, payload, reqBody)
	if err != nil {
		return "", err
	}

	caSHA256, err := pki.FingerprintSHA256([]byte(joinResp.CACertPEM))
	if err != nil {
		return "", fmt.Errorf("fingerprint returned CA cert: %w", err)
	}
	if !strings.EqualFold(caSHA256, strings.TrimSpace(payload.CASHA256)) {
		return "", errors.New("returned CA certificate fingerprint does not match join token")
	}

	bundle := &pki.Bundle{
		CACertPEM:   []byte(joinResp.CACertPEM),
		CAKeyPEM:    []byte(joinResp.CAKeyPEM),
		NodeCertPEM: []byte(joinResp.LeafCertPEM),
		NodeKeyPEM:  keyPEM,
		CASHA256:    caSHA256,
	}
	if err := pki.SaveBundle(filepath.Join(dataDir, "pki"), bundle); err != nil {
		return "", err
	}

	if err := persistJoinedNodeState(ctx, dataDir, nodeID, nodeName, advertiseAddr, role, joinResp); err != nil {
		return "", err
	}
	return nodeID, nil
}

func sendBootstrapJoinRequest(ctx context.Context, payload JoinTokenPayload, reqBody []byte) (JoinResponse, error) {
	seedHost := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(payload.SeedAddr), "https://"), "http://")
	seedHost = strings.TrimSuffix(seedHost, "/")
	endpoint := "https://" + seedHost + "/api/v1/cluster/join"

	transport := pki.NewBootstrapTransport(payload.CASHA256, 10*time.Second)
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return JoinResponse{}, fmt.Errorf("build join request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return JoinResponse{}, fmt.Errorf("post cluster join: %w", err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(httpResp.Body, maxJoinErrorBytes))
		return JoinResponse{}, fmt.Errorf("cluster join rejected (%d): %s", httpResp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var joinResp JoinResponse
	if err := json.NewDecoder(io.LimitReader(httpResp.Body, maxJoinResponseBytes)).Decode(&joinResp); err != nil {
		return JoinResponse{}, fmt.Errorf("decode join response: %w", err)
	}
	if strings.TrimSpace(joinResp.ClusterID) == "" ||
		strings.TrimSpace(joinResp.CACertPEM) == "" ||
		strings.TrimSpace(joinResp.LeafCertPEM) == "" ||
		strings.TrimSpace(joinResp.JWTSecret) == "" {
		return JoinResponse{}, errors.New("incomplete join response from seed node")
	}
	return joinResp, nil
}

func persistJoinedNodeState(
	ctx context.Context,
	dataDir, nodeID, nodeName, advertiseAddr string,
	role config.NodeRole,
	resp JoinResponse,
) error {
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		return err
	}

	meta := map[string]string{
		"node_id":                nodeID,
		"cluster_id":             resp.ClusterID,
		"jwt_secret":             resp.JWTSecret,
		"node_name":              nodeName,
		"advertise_addr":         advertiseAddr,
		"node_role":              string(role),
		"applied_policy_version": "0",
	}
	for k, v := range meta {
		if err := st.SetMeta(ctx, k, v); err != nil {
			_ = st.Close()
			return err
		}
	}

	if err := importInitialState(ctx, st, resp.InitialState); err != nil {
		_ = st.Close()
		return err
	}
	if err := st.Close(); err != nil {
		return fmt.Errorf("close joined node store: %w", err)
	}
	return nil
}

func importInitialState(ctx context.Context, st *store.Store, state store.GossipState) error {
	if rec := state.JWTSecret; rec != nil && validSessionSecret(rec.Secret) {
		if err := st.SetJWTSecretRecord(ctx, *rec); err != nil {
			return err
		}
	}
	var maxLamport int64
	for _, p := range state.Peers {
		if err := st.UpsertPeer(ctx, p); err != nil {
			return err
		}
		if p.UpdatedLamport > maxLamport {
			maxLamport = p.UpdatedLamport
		}
	}
	for _, u := range state.Users {
		if err := st.UpsertUser(ctx, u); err != nil {
			return err
		}
		if u.UpdatedLamport > maxLamport {
			maxLamport = u.UpdatedLamport
		}
	}
	for _, pol := range state.Policies {
		if err := st.UpsertClusterPolicy(ctx, pol); err != nil {
			return err
		}
		if pol.UpdatedLamport > maxLamport {
			maxLamport = pol.UpdatedLamport
		}
	}
	for _, entry := range state.AuditLogs {
		if err := st.InsertAuditLog(ctx, entry); err != nil {
			return err
		}
	}
	if maxLamport > 0 {
		if _, err := st.AdvanceLamport(ctx, maxLamport); err != nil {
			return err
		}
	}
	return nil
}

func validateJoinRequest(req JoinRequest) error {
	if strings.TrimSpace(req.TokenID) == "" {
		return errors.New("token_id must not be empty")
	}
	if strings.TrimSpace(req.BootstrapSecret) == "" {
		return errors.New("bootstrap_secret must not be empty")
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return errors.New("node_id must not be empty")
	}
	if strings.EqualFold(nodeID, "bootstrap") {
		return errors.New("node_id \"bootstrap\" is reserved")
	}
	if strings.ContainsAny(nodeID, " \t\r\n/.") {
		return errors.New("node_id contains invalid characters")
	}
	if strings.TrimSpace(req.NodeName) == "" {
		return errors.New("node_name must not be empty")
	}
	if err := validateAdvertiseAddr(req.AdvertiseAddr); err != nil {
		return fmt.Errorf("invalid advertise_addr: %w", err)
	}
	if !isValidRole(config.NodeRole(req.Role)) {
		return fmt.Errorf("invalid node role %q", req.Role)
	}
	if strings.TrimSpace(req.CSRPEM) == "" {
		return errors.New("csr_pem must not be empty")
	}
	return nil
}

func isValidRole(role config.NodeRole) bool {
	switch role {
	case config.RoleRPZPuller, config.RoleRPZMirror, config.RoleResolver:
		return true
	default:
		return false
	}
}

// validateAdvertiseAddr checks the host:port a joining node asks every other node to dial.
// It must be a concrete, routable-looking endpoint: never unspecified, multicast, scoped or
// carrying URL syntax.
func validateAdvertiseAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("must not be empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("must be host:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	if host == "" {
		return errors.New("host must not be empty")
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		if ip.Zone() != "" {
			return errors.New("IPv6 zone identifiers are not allowed")
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("host %s is not a valid peer address", host)
		}
		return nil
	}
	if len(host) > 253 {
		return errors.New("hostname too long")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlnum && c != '-' && c != '_' {
				return fmt.Errorf("invalid hostname %q", host)
			}
		}
	}
	return nil
}
