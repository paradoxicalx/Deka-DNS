package store

// Peer represents a node in the Deka-DNS cluster roster.
type Peer struct {
	NodeID               string `json:"node_id"`
	Name                 string `json:"name"`
	AdvertiseAddr        string `json:"advertise_addr"`
	Role                 string `json:"role"`
	EdgeVersion          string `json:"edge_version"`
	Status               string `json:"status"`
	LastSeenAt           int64  `json:"last_seen_at"`
	AppliedPolicyVersion int64  `json:"applied_policy_version"`
	TargetPolicyVersion  int64  `json:"target_policy_version"`
	UpdatedLamport       int64  `json:"updated_lamport"`
	UpdatedBy            string `json:"updated_by"`
	Deleted              bool   `json:"deleted"`
}

// User represents a cluster RBAC user replicated via LWW gossip.
// PasswordHash uses omitempty so GossipState carries hashes while API list handlers can redact it.
type User struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	PasswordHash   string `json:"password_hash,omitempty"`
	Role           string `json:"role"`
	Disabled       bool   `json:"disabled"`
	UpdatedLamport int64  `json:"updated_lamport"`
	UpdatedBy      string `json:"updated_by"`
	Deleted        bool   `json:"deleted"`
}

// JoinToken represents a bootstrap token record stored on the issuing node.
type JoinToken struct {
	ID         string `json:"id"`
	SecretHash string `json:"-"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at"`
	MaxUses    int    `json:"max_uses"`
	UsedCount  int    `json:"used_count"`
	Revoked    bool   `json:"revoked"`
}

// ClusterPolicy represents a versioned cluster-wide configuration payload.
type ClusterPolicy struct {
	Key            string `json:"key"`
	PayloadJSON    string `json:"payload_json"`
	Version        int64  `json:"version"`
	UpdatedLamport int64  `json:"updated_lamport"`
	UpdatedBy      string `json:"updated_by"`
}

// AuditLog represents an immutable cluster audit event.
type AuditLog struct {
	ID           string `json:"id"`
	TS           int64  `json:"ts"`
	Actor        string `json:"actor"`
	ActorRole    string `json:"actor_role"`
	NodeID       string `json:"node_id"`
	Action       string `json:"action"`
	Target       string `json:"target"`
	DetailJSON   string `json:"detail_json"`
	OriginNodeID string `json:"origin_node_id"`
}

// GossipState holds the replicated cluster snapshot exchanged during join and gossip.
type GossipState struct {
	Peers     []Peer          `json:"peers"`
	Users     []User          `json:"users"`
	Policies  []ClusterPolicy `json:"policies"`
	AuditLogs []AuditLog      `json:"audit_logs"`
}

// KomdigiSyncState tracks the latest Komdigi RPZ zone transfer status and bundle checksum.
type KomdigiSyncState struct {
	Zone         string `json:"zone"`
	SOASerial    uint32 `json:"soa_serial"`
	DomainCount  int    `json:"domain_count"`
	LastSyncAt   int64  `json:"last_sync_at"`
	LastSyncMode string `json:"last_sync_mode"`
	SourceNodeID string `json:"source_node_id"`
	LastError    string `json:"last_error"`
	BundleSHA256 string `json:"bundle_sha256"`
}

// UnboundSnapshot stores a point-in-time rendered Unbound config for versioned rollback.
type UnboundSnapshot struct {
	ID         string `json:"id"`
	CreatedAt  int64  `json:"created_at"`
	CreatedBy  string `json:"created_by"`
	ConfigText string `json:"config_text"`
	Note       string `json:"note"`
}
