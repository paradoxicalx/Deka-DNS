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
	// TokenEpoch counts logouts. Sessions are bound to it (see auth.SessionFingerprint); it only
	// ever grows and merges with max() across the cluster, outside the LWW clock.
	TokenEpoch  int64  `json:"token_epoch,omitempty"`
	TOTPSecret  string `json:"totp_secret,omitempty"`
	TOTPEnabled bool   `json:"totp_enabled"`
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

// APIToken represents a static Bearer token stored per node for automation/Prometheus access.
type APIToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TokenHash  string `json:"-"`
	Prefix     string `json:"prefix"`
	Role       string `json:"role"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at"`
	LastUsedAt int64  `json:"last_used_at"`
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
	// JWTSecret carries the current shared session secret so a rotation (after a node is removed)
	// reaches every remaining member. It only travels over authenticated peer mTLS.
	JWTSecret *JWTSecretRecord `json:"jwt_secret,omitempty"`
}

// JWTSecretRecord is the replicated session secret. A higher Generation wins; equal generations
// are ordered by UpdatedBy so concurrent rotations converge on one value.
type JWTSecretRecord struct {
	Secret     string `json:"secret"`
	Generation int64  `json:"generation"`
	UpdatedBy  string `json:"updated_by"`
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

// NodeMetricsRaw stores a 5-second point-in-time snapshot of Edge, Unbound, and host metrics.
type NodeMetricsRaw struct {
	TS              int64   `json:"ts"`
	QPS             float64 `json:"qps"`
	L1HitRatio      float64 `json:"l1_hit_ratio"`
	UnboundHitRatio float64 `json:"unbound_hit_ratio"`
	AvgLatencyMs    float64 `json:"avg_latency_ms"`
	P50LatencyMs    float64 `json:"p50_latency_ms"`
	P95LatencyMs    float64 `json:"p95_latency_ms"`
	P99LatencyMs    float64 `json:"p99_latency_ms"`
	BlockedCount    int64   `json:"blocked_count"`
	RRLDrops        int64   `json:"rrl_drops"`
	RRLSlips        int64   `json:"rrl_slips"`
	RefusedCount    int64   `json:"refused_count"`
	ServfailCount   int64   `json:"servfail_count"`
	DroppedEvents   int64   `json:"dropped_events"`
	CPUPct          float64 `json:"cpu_pct"`
	MemUsedMB       float64 `json:"mem_used_mb"`
	MemTotalMB      float64 `json:"mem_total_mb"`
	DiskUsedPct     float64 `json:"disk_used_pct"`
}

// NodeMetrics5m stores a 5-minute rollup bucket for long-term node performance graphs.
type NodeMetrics5m struct {
	BucketTS        int64   `json:"bucket_ts"`
	QPSAvg          float64 `json:"qps_avg"`
	QPSMax          float64 `json:"qps_max"`
	L1HitRatio      float64 `json:"l1_hit_ratio"`
	UnboundHitRatio float64 `json:"unbound_hit_ratio"`
	AvgLatencyMs    float64 `json:"avg_latency_ms"`
	P50LatencyMs    float64 `json:"p50_latency_ms"`
	P95LatencyMs    float64 `json:"p95_latency_ms"`
	P99LatencyMs    float64 `json:"p99_latency_ms"`
	BlockedCount    int64   `json:"blocked_count"`
	RRLDrops        int64   `json:"rrl_drops"`
	RRLSlips        int64   `json:"rrl_slips"`
	RefusedCount    int64   `json:"refused_count"`
	ServfailCount   int64   `json:"servfail_count"`
	CPUPct          float64 `json:"cpu_pct"`
	MemUsedMB       float64 `json:"mem_used_mb"`
	DiskUsedPct     float64 `json:"disk_used_pct"`
}

// NodeMetricsSeries wraps raw or 5-minute rolled-up metrics returned by ListNodeMetrics.
type NodeMetricsSeries struct {
	Resolution string           `json:"resolution"`
	Raw        []NodeMetricsRaw `json:"raw"`
	Rollup5m   []NodeMetrics5m  `json:"rollup_5m"`
}

// DomainHourlyStat represents exact hourly query counts per domain (or __other__).
type DomainHourlyStat struct {
	HourTS        int64  `json:"hour_ts"`
	Domain        string `json:"domain"`
	TotalCount    int64  `json:"total_count"`
	BlockedCount  int64  `json:"blocked_count"`
	CacheHitCount int64  `json:"cache_hit_count"`
	ErrorCount    int64  `json:"error_count"`
	LatencySumUs  int64  `json:"latency_sum_us"`
}

// ClientHourlyStat represents exact hourly query counts per client IP (or __other__).
type ClientHourlyStat struct {
	HourTS       int64  `json:"hour_ts"`
	ClientIP     string `json:"client_ip"`
	SubnetGroup  string `json:"subnet_group"`
	TotalCount   int64  `json:"total_count"`
	BlockedCount int64  `json:"blocked_count"`
	ErrorCount   int64  `json:"error_count"`
	RefusedCount int64  `json:"refused_count"`
	LastSeenTS   int64  `json:"last_seen_ts,omitempty"`
}

// RefusedClientStat summarizes unauthorized/unlisted client IPs that received REFUSED responses.
type RefusedClientStat struct {
	ClientIP     string `json:"client_ip"`
	SubnetGroup  string `json:"subnet_group"`
	RefusedCount int64  `json:"refused_count"`
	TotalCount   int64  `json:"total_count"`
	LastSeenTS   int64  `json:"last_seen_ts"`
	SampleDomain string `json:"sample_domain"`
}

// SubnetHourlyStat represents exact hourly query counts per PPPoE/CIDR subnet group.
type SubnetHourlyStat struct {
	HourTS       int64  `json:"hour_ts"`
	SubnetGroup  string `json:"subnet_group"`
	TotalCount   int64  `json:"total_count"`
	BlockedCount int64  `json:"blocked_count"`
	ErrorCount   int64  `json:"error_count"`
}

// QTypeHourlyStat represents exact hourly counts grouped by query type and response code.
type QTypeHourlyStat struct {
	HourTS     int64  `json:"hour_ts"`
	QType      string `json:"qtype"`
	Rcode      string `json:"rcode"`
	TotalCount int64  `json:"total_count"`
}

// QueryEventRow represents a sampled raw DNS query event persisted in SQLite.
type QueryEventRow struct {
	ID          int64  `json:"id"`
	TS          int64  `json:"ts"`
	ClientIP    string `json:"client_ip"`
	SubnetGroup string `json:"subnet_group"`
	Domain      string `json:"domain"`
	QType       string `json:"qtype"`
	Rcode       string `json:"rcode"`
	Action      string `json:"action"`
	RuleSource  string `json:"rule_source"`
	LatencyUs   int64  `json:"latency_us"`
	CacheHit    bool   `json:"cache_hit"`
}

// AlertEvent represents a persisted firing or resolved alert lifecycle record.
type AlertEvent struct {
	ID          string `json:"id"`
	RuleID      string `json:"rule_id"`
	RuleType    string `json:"rule_type"`
	NodeID      string `json:"node_id"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Message     string `json:"message"`
	DetailJSON  string `json:"detail_json"`
	TriggeredAt int64  `json:"triggered_at"`
	ResolvedAt  int64  `json:"resolved_at"`
	AckedBy     string `json:"acked_by"`
	AckedAt     int64  `json:"acked_at"`
}

// TelemetryQueryFilter specifies filter and pagination parameters for raw query_events lookups.
type TelemetryQueryFilter struct {
	FromTS      int64  `json:"from_ts"`
	ToTS        int64  `json:"to_ts"`
	Domain      string `json:"domain"`
	ClientIP    string `json:"client_ip"`
	SubnetGroup string `json:"subnet_group"`
	QType       string `json:"qtype"`
	Rcode       string `json:"rcode"`
	Action      string `json:"action"`
	RuleSource  string `json:"rule_source"`
	OnlyBlocked bool   `json:"only_blocked"`
	BeforeTS    int64  `json:"before_ts,omitempty"`
	BeforeID    int64  `json:"before_id,omitempty"`
	Limit       int    `json:"limit"`
	Offset      int    `json:"offset"`
}

// TelemetryHourlyPoint represents an aggregated hourly time-series bucket across all domains.
type TelemetryHourlyPoint struct {
	HourTS        int64 `json:"hour_ts"`
	TotalCount    int64 `json:"total_count"`
	BlockedCount  int64 `json:"blocked_count"`
	CacheHitCount int64 `json:"cache_hit_count"`
	ErrorCount    int64 `json:"error_count"`
	LatencySumUs  int64 `json:"latency_sum_us"`
}

// TelemetrySummary holds aggregated Explorer KPIs, breakdowns, and hourly time-series.
type TelemetrySummary struct {
	FromTS            int64                  `json:"from_ts"`
	ToTS              int64                  `json:"to_ts"`
	TotalQueries      int64                  `json:"total_queries"`
	BlockedQueries    int64                  `json:"blocked_queries"`
	CacheHitQueries   int64                  `json:"cache_hit_queries"`
	ErrorQueries      int64                  `json:"error_queries"`
	UniqueDomains     int64                  `json:"unique_domains"`
	UniqueClients     int64                  `json:"unique_clients"`
	AvgLatencyMs      float64                `json:"avg_latency_ms"`
	TopDomains        []DomainHourlyStat     `json:"top_domains"`
	TopBlockedDomains []DomainHourlyStat     `json:"top_blocked_domains"`
	TopClients        []ClientHourlyStat     `json:"top_clients"`
	TopSubnets        []SubnetHourlyStat     `json:"top_subnets"`
	QTypeBreakdown    []QTypeHourlyStat      `json:"qtype_breakdown"`
	HourlySeries      []TelemetryHourlyPoint `json:"hourly_series"`
}

// DomainDrilldown holds detailed historical rollups and recent raw hits for a single domain.
type DomainDrilldown struct {
	Domain        string             `json:"domain"`
	TotalCount    int64              `json:"total_count"`
	BlockedCount  int64              `json:"blocked_count"`
	CacheHitCount int64              `json:"cache_hit_count"`
	ErrorCount    int64              `json:"error_count"`
	AvgLatencyMs  float64            `json:"avg_latency_ms"`
	Hourly        []DomainHourlyStat `json:"hourly"`
	TopClients    []ClientHourlyStat `json:"top_clients"`
	QTypes        []QTypeHourlyStat  `json:"qtypes"`
	RecentEvents  []QueryEventRow    `json:"recent_events"`
}
