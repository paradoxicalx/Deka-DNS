// All TypeScript interfaces strictly match the Go backend JSON snake_case schemas.

export type Role = 'admin' | 'operator' | 'viewer';
export type NodeRole = 'rpz_puller' | 'rpz_mirror' | 'resolver';
export type PolicySyncStatus = 'in_sync' | 'pending_sync';
export type PeerStatus = 'online' | 'offline';

export interface ApiErrorEnvelope {
  code: string;
  error: string;
}

export interface AuthStatusResponse {
  needs_setup: boolean;
}

export interface CredentialsRequest {
  username: string;
  password: string;
  totp_code?: string;
}

export interface User {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  updated_lamport: number;
  updated_by: string;
  deleted: boolean;
  totp_enabled?: boolean;
}

export interface LoginResponse {
  user: User;
}

export interface AuthMeResponse {
  user_id: string;
  username: string;
  role: Role;
  totp_enabled?: boolean;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  role: Role;
}

export interface PatchUserRequest {
  role?: Role;
  disabled?: boolean;
  password?: string;
  disable_totp?: boolean;
}

export interface LocalInfo {
  node_id: string;
  cluster_id: string;
  name: string;
  role: NodeRole | string;
  advertise_addr: string;
  version?: string;
  edge_version: string;
  status: PeerStatus | string;
  applied_policy_version: number;
  target_policy_version: number;
  policy_sync_status: PolicySyncStatus;
}

export interface LocalHealthResponse {
  status: string;
  node_id: string;
}

export interface Peer {
  node_id: string;
  name: string;
  advertise_addr: string;
  role: NodeRole | string;
  edge_version: string;
  status: PeerStatus | string;
  last_seen_at: number;
  applied_policy_version: number;
  target_policy_version: number;
  updated_lamport: number;
  updated_by: string;
  deleted: boolean;
}

export interface UnreachablePeer {
  node_id: string;
  name: string;
  advertise_addr: string;
  error: string;
}

export interface ClusterOverview {
  cluster_id: string;
  total_nodes: number;
  online_nodes: number;
  nodes: LocalInfo[];
  unreachable: UnreachablePeer[];
}

export interface AuditLog {
  id: string;
  ts: number;
  actor: string;
  actor_role: string;
  node_id: string;
  action: string;
  target: string;
  detail_json: string;
  origin_node_id: string;
}

export interface ClusterPolicy {
  key: string;
  payload_json: string;
  version: number;
  updated_lamport: number;
  updated_by: string;
}

export interface JoinTokenMeta {
  id: string;
  created_by: string;
  created_at: number;
  expires_at: number;
  max_uses: number;
  used_count: number;
  revoked: boolean;
}

export interface CreateJoinTokenRequest {
  ttl_seconds?: number;
  max_uses?: number;
}

export interface CreateJoinTokenResponse {
  token: string;
  meta: JoinTokenMeta;
}

export interface EdgeCounters {
  total_queries: number;
  cache_hits: number;
  cache_misses: number;
  blocked_komdigi: number;
  blocked_custom: number;
  refused_count: number;
  servfail_count: number;
  rrl_drops: number;
  rrl_slips: number;
  reverse_auth_hits: number;
  dropped_events: number;
}

export interface EdgeStatsResponse {
  snapshot_version: number;
  komdigi_serial: number;
  rpz_domain_count: number;
  cache_entries: number;
  counters: EdgeCounters;
}

export type BlockAction =
  | 'block_page_redirect'
  | 'nx_domain'
  | 'no_data'
  | { cname: string };

export interface RrlConfig {
  enabled: boolean;
  per_ip_qps: number;
  per_prefix_qps: number;
  burst: number;
  slip_ratio: number;
  ipv4_prefix_len: number;
  ipv6_prefix_len: number;
}

export interface SoaSpec {
  mname: string;
  rname: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minimum: number;
}

export interface GlueSpec {
  name: string;
  ipv4: string[];
  ipv6: string[];
}

export interface ReverseZoneSpec {
  zone: string;
  ttl: number;
  soa: SoaSpec;
  ns_records: string[];
  glue: GlueSpec[];
  auto_ptr_template: string | null;
  overrides: Record<string, string>;
}

export interface SubnetPolicySpec {
  cidr: string;
  group_name: string;
  policy_profile: number;
  allow_recursion: boolean;
  filtering_enabled: boolean;
  block_action: BlockAction;
  block_ipv4: string | null;
  block_ipv6: string | null;
  whitelist_domains: string[];
}

export interface LocalOverrideSpec {
  name: string;
  ttl: number;
  a: string[];
  aaaa: string[];
  cname: string | null;
  txt: string[];
}

export interface CustomBlockRuleSpec {
  domain: string;
  action: BlockAction | null;
}

/** One RPZ source: a zone fetched from upstream servers, or mirrored from an rpz_puller peer. */
export interface RpzSource {
  id: string;
  name: string;
  zone: string;
  servers: string[];
  poll_interval_seconds: number;
  mode: 'direct_pull' | 'cluster_mirror';
  enabled: boolean;
  allow_large_shrink?: boolean;
}

/** The single-source configuration older versions stored as the komdigi_config policy. */
export interface RpzLegacyConfig {
  enabled: boolean;
  zone: string;
  primary_servers: string[];
  poll_interval_seconds: number;
  mode: 'direct_pull' | 'cluster_mirror';
  allow_large_shrink?: boolean;
}

export interface RpzSyncState {
  zone: string;
  soa_serial: number;
  domain_count: number;
  last_sync_at: number;
  last_sync_mode: string;
  source_node_id: string;
  last_error: string;
  bundle_sha256: string;
}

/** A source as one node sees it: whether the node runs it as configured, and its last sync. */
export interface RpzSourceStatus {
  source: RpzSource;
  applied: boolean;
  state: RpzSyncState | null;
}

export interface RpzSourcesResponse {
  sources: RpzSourceStatus[];
  pending_apply: boolean;
}

export interface RpzSyncItem {
  source_id: string;
  serial: number;
  domain_count: number;
  changed: boolean;
  transfer_mode?: string;
  error?: string;
}

export interface RpzSyncResponse {
  results: RpzSyncItem[];
}

export interface ImportPreview {
  format: string;
  valid_domains: string[];
  invalid_count: number;
  duplicate_count: number;
}

export interface OverrideImportPreview {
  overrides: LocalOverrideSpec[];
  whitelist_domains: string[];
  invalid_count: number;
  duplicate_count: number;
  skipped_meta_count: number;
}

export interface BindImportResult {
  zone: ReverseZoneSpec;
  imported_ptr_count: number;
  detected_template: string;
  override_count: number;
}

export type BlockPageHTTPSMode = 'disabled' | 'fast_close' | 'local_tls';

export interface BlockPageConfig {
  enabled: boolean;
  brand_name: string;
  logo_url: string;
  title: string;
  regulation_text: string;
  message: string;
  helpdesk_whatsapp: string;
  helpdesk_email: string;
  helpdesk_website: string;
  custom_css: string;
  custom_html: string;
  https_mode: BlockPageHTTPSMode;
  default_block_ipv4?: string | null;
  default_block_ipv6?: string | null;
  block_ttl?: number;
}

export type BlockPagePolicyConfig = BlockPageConfig;

export type TelemetrySamplingMode = 'adaptive' | 'full' | 'rollups_only';

export interface TelemetryConfig {
  mode: TelemetrySamplingMode;
  raw_max_per_sec: number;
  raw_retention_hours: number;
  metrics_raw_hours: number;
  rollup_retention_days: number;
  max_db_bytes: number;
}

export interface UnboundConfig {
  listen_addr: string;
  control_addr: string;
  num_threads: number;
  msg_cache_size_mb: number;
  rrset_cache_size_mb: number;
  outgoing_range: number;
  so_reuseport: boolean;
  prefetch: boolean;
  prefetch_key: boolean;
  qname_minimisation: boolean;
  serve_expired: boolean;
  serve_expired_ttl: number;
  edns_buffer_size?: number;
  disable_dnssec?: boolean;
  forwarders?: string[];
  forward_first?: boolean;
  root_hints_path: string;
  auto_trust_anchor_path: string;
}

export interface UnboundSnapshot {
  id: string;
  created_at: number;
  created_by: string;
  config_text: string;
  note: string;
}

export interface SyncNodeResult {
  node_id: string;
  applied_version: number;
  komdigi_serial: number;
  rpz_domain_count: number;
  reload_ms: number;
  status: string;
  error?: string;
}

export interface PolicyDiff {
  node_id: string;
  applied_version: number;
  target_version: number;
  sync_status: PolicySyncStatus;
  policies: ClusterPolicy[];
}

export interface ClusterSyncAllResponse {
  target_version: number;
  synced: SyncNodeResult[];
  skipped: string[];
  unreachable: UnreachablePeer[];
}

export interface DigRequest {
  domain: string;
  qtype?: string;
  use_tcp?: boolean;
}

export interface DigRecord {
  name: string;
  type: string;
  ttl: number;
  value: string;
}

export interface DigResult {
  node_id: string;
  server: string;
  domain: string;
  qtype: string;
  rcode: string;
  authoritative: boolean;
  latency_ms: number;
  answers: DigRecord[];
  authorities: DigRecord[];
  error?: string;
}

export interface ClusterDigResponse {
  domain: string;
  qtype: string;
  use_tcp: boolean;
  results: DigResult[];
  unreachable: UnreachablePeer[];
}

export interface NodeMetricsRaw {
  ts: number;
  qps: number;
  l1_hit_ratio: number;
  unbound_hit_ratio: number;
  avg_latency_ms: number;
  p50_latency_ms?: number;
  p95_latency_ms?: number;
  p99_latency_ms?: number;
  blocked_count: number;
  rrl_drops: number;
  rrl_slips?: number;
  refused_count?: number;
  servfail_count: number;
  dropped_events: number;
  cpu_pct: number;
  mem_used_mb: number;
  mem_total_mb: number;
  disk_used_pct: number;
}

export interface NodeMetrics5m {
  bucket_ts: number;
  qps_avg: number;
  qps_max: number;
  l1_hit_ratio: number;
  unbound_hit_ratio: number;
  avg_latency_ms: number;
  p50_latency_ms?: number;
  p95_latency_ms?: number;
  p99_latency_ms?: number;
  blocked_count: number;
  rrl_drops: number;
  rrl_slips?: number;
  refused_count?: number;
  servfail_count: number;
  cpu_pct: number;
  mem_used_mb: number;
  disk_used_pct: number;
}

export interface CollectorSnapshot {
  metrics: NodeMetricsRaw;
  edge_configured: boolean;
  unbound_configured: boolean;
  edge_up: boolean;
  unbound_up: boolean;
  last_edge_error: string;
  last_unbound_error: string;
  last_host_error: string;
  last_store_error: string;
  last_collected_at: number;
}

export interface LocalMetricsResponse {
  node_id: string;
  resolution: 'raw' | '5m' | string;
  raw: NodeMetricsRaw[];
  rollup_5m: NodeMetrics5m[];
  latest?: CollectorSnapshot;
  edge_dropped_events: number;
}

export interface DomainHourlyStat {
  hour_ts: number;
  domain: string;
  total_count: number;
  blocked_count: number;
  cache_hit_count: number;
  error_count: number;
  latency_sum_us: number;
}

export interface ClientHourlyStat {
  hour_ts: number;
  client_ip: string;
  subnet_group: string;
  total_count: number;
  blocked_count: number;
  error_count: number;
}

export interface SubnetHourlyStat {
  hour_ts: number;
  subnet_group: string;
  total_count: number;
  blocked_count: number;
  error_count: number;
}

export interface QTypeHourlyStat {
  hour_ts: number;
  qtype: string;
  rcode: string;
  total_count: number;
}

export interface TelemetryHourlyPoint {
  hour_ts: number;
  total_count: number;
  blocked_count: number;
  cache_hit_count: number;
  error_count: number;
  latency_sum_us: number;
}

export interface TelemetrySummary {
  from_ts: number;
  to_ts: number;
  total_queries: number;
  blocked_queries: number;
  cache_hit_queries: number;
  error_queries: number;
  unique_domains: number;
  unique_clients: number;
  avg_latency_ms: number;
  top_domains: DomainHourlyStat[];
  top_blocked_domains: DomainHourlyStat[];
  top_clients: ClientHourlyStat[];
  top_subnets: SubnetHourlyStat[];
  qtype_breakdown: QTypeHourlyStat[];
  hourly_series: TelemetryHourlyPoint[];
}

export interface ClusterTelemetrySummaryResponse extends TelemetrySummary {
  unreachable: UnreachablePeer[];
}

export interface DomainRollupsResponse {
  from_ts: number;
  to_ts: number;
  domains: DomainHourlyStat[];
  limit: number;
  offset: number;
}

export interface ClusterDomainRollupsResponse {
  from_ts: number;
  to_ts: number;
  domains: DomainHourlyStat[];
  limit: number;
  offset: number;
  total: number;
  unreachable: UnreachablePeer[];
}

export interface QueryEventRow {
  id: number;
  ts: number;
  client_ip: string;
  subnet_group: string;
  domain: string;
  qtype: string;
  rcode: string;
  action: string;
  rule_source: string;
  latency_us: number;
  cache_hit: boolean;
}

export interface NodeQueryEventRow extends QueryEventRow {
  node_id: string;
}

export interface LocalQueriesResponse {
  node_id: string;
  total: number;
  limit: number;
  offset: number;
  queries: NodeQueryEventRow[];
}

export interface ClusterQueriesResponse {
  total: number;
  limit: number;
  offset: number;
  queries: NodeQueryEventRow[];
  unreachable: UnreachablePeer[];
}

export interface DomainDrilldown {
  domain: string;
  total_count: number;
  blocked_count: number;
  cache_hit_count: number;
  error_count: number;
  avg_latency_ms: number;
  hourly: DomainHourlyStat[];
  top_clients: ClientHourlyStat[];
  qtypes: QTypeHourlyStat[];
  recent_events: QueryEventRow[];
}

export interface EdgeQueryEvent {
  ts: number;
  client_ip: string;
  subnet_group: string;
  domain: string;
  qtype: string;
  rcode: string;
  action: string;
  rule_source: string;
  latency_us: number;
  cache_hit: boolean;
}

export interface StreamFilter {
  domain?: string;
  client_ip?: string;
  subnet_group?: string;
  qtype?: string;
  rcode?: string;
  action?: string;
  only_blocked?: boolean;
  max_per_sec?: number;
  paused?: boolean;
}

export interface StreamMessage {
  event: EdgeQueryEvent;
  dropped?: number;
}

export interface QuickActionResponse {
  ok: boolean;
  domain: string;
  action: 'block' | 'whitelist' | string;
  policy_key: string;
  added: boolean;
  target_policy_version: number;
  sync_status: string;
  policy: ClusterPolicy;
}

export interface AlertEvent {
  id: string;
  rule_id: string;
  rule_type: string;
  node_id: string;
  severity: 'info' | 'warning' | 'critical' | string;
  status: 'firing' | 'resolved' | 'acked' | string;
  message: string;
  detail_json: string;
  triggered_at: number;
  resolved_at: number;
  acked_by: string;
  acked_at: number;
}

export interface LocalAlertsResponse {
  node_id: string;
  alerts: AlertEvent[];
}

export interface ClusterAlertEvent extends AlertEvent {
  source_node_id: string;
}

export interface ClusterAlertsResponse {
  alerts: ClusterAlertEvent[];
  unreachable: UnreachablePeer[];
}

export interface ClusterAlertAckResponse {
  ok: boolean;
  id: string;
  acked_nodes: string[];
  not_found_nodes: string[];
  unreachable: UnreachablePeer[];
}

export interface AlertRulesConfig {
  enabled: boolean;
  peer_offline_seconds: number;
  komdigi_stale_seconds: number;
  servfail_spike_threshold: number;
  rrl_drop_spike_threshold: number;
  disk_high_pct: number;
  cooldown_seconds: number;
  notify_on_resolved: boolean;
}

export type WebhookType = 'generic_json' | 'discord' | 'telegram' | 'slack';

export interface WebhookTarget {
  id: string;
  name: string;
  type: WebhookType;
  url: string;
  telegram_chat_id?: string;
  enabled: boolean;
  min_severity: 'info' | 'warning' | 'critical' | string;
}

export interface WebhookTestResult {
  target_id: string;
  name: string;
  type: WebhookType;
  ok: boolean;
  error?: string;
}

export interface WebhookTestResponse {
  ok: boolean;
  results: WebhookTestResult[];
}

export interface WebhookTestErrorEnvelope {
  code?: string;
  error?: string;
  ok?: boolean;
  results?: WebhookTestResult[];
}

export interface ProvisionRequest {
  host: string;
  port?: number;
  username?: string;
  password?: string;
  private_key_pem?: string;
  passphrase?: string;
  host_key_fingerprint?: string;
  trust_host_key?: boolean;
  node_name?: string;
  advertise_addr?: string;
  node_role?: NodeRole;
  join_token?: string;
  binary_arch?: string;
  enable_firewall?: boolean;
  rollback_on_failure?: boolean;
}

export interface PreflightReport {
  host: string;
  distro: string;
  package_manager: string;
  arch: string;
  bind9_detected: boolean;
  bind9_service_name?: string;
  reverse_zone_files: string[];
  port_53_busy: boolean;
  port_80_busy: boolean;
  port_443_busy: boolean;
  unbound_installed: boolean;
  warnings: string[];
}

export interface ProvisionResult {
  node_name: string;
  arch: string;
  bind9_backup_path?: string;
  imported_reverse_zones: BindImportResult[];
  rollback_performed: boolean;
  status: string;
}

export interface ProvisionJob {
  id: string;
  kind: 'preflight' | 'provision' | string;
  host: string;
  node_name?: string;
  node_role?: NodeRole | string;
  arch?: string;
  status: 'running' | 'succeeded' | 'failed' | string;
  created_at: number;
  updated_at: number;
  created_by: string;
  logs: string[];
  preflight?: PreflightReport;
  result?: ProvisionResult;
  error?: string;
}

export interface ProvisionWSMessage {
  type: 'log' | 'status' | string;
  line?: string;
  status?: string;
  job?: ProvisionJob;
}

export interface RefusedClientStat {
  client_ip: string;
  subnet_group: string;
  refused_count: number;
  total_count: number;
  last_seen_ts: number;
  sample_domain: string;
}

export interface LocalRefusedClientsResponse {
  from_ts: number;
  to_ts: number;
  clients: RefusedClientStat[];
  limit: number;
  offset: number;
}

export interface ClusterRefusedClientsResponse {
  from_ts: number;
  to_ts: number;
  clients: RefusedClientStat[];
  limit: number;
  offset: number;
  total: number;
  unreachable: UnreachablePeer[];
}

export interface UpdateNodeConfigRequest {
  name?: string;
  role?: NodeRole | string;
  advertise_addr?: string;
}

export interface ReleaseInfo {
  tag_name: string;
  name: string;
  body: string;
  html_url: string;
  published_at: string;
}

export type UpdateJobState =
  | 'idle'
  | 'downloading'
  | 'verifying'
  | 'installing'
  | 'restarting'
  | 'completed'
  | 'failed';

export interface UpdateJob {
  id: string;
  target_version: string;
  component: string;
  state: UpdateJobState | string;
  message: string;
  changed?: string[];
  logs?: string[];
  error?: string;
  started_at: number;
  finished_at?: number;
  started_by?: string;
}

export interface LocalUpdateStatus {
  node_id: string;
  node_name: string;
  current_version: string;
  arch: string;
  repo: string;
  enabled: boolean;
  can_self_update: boolean;
  self_update_reason?: string;
  latest_version?: string;
  update_available: boolean;
  release?: ReleaseInfo;
  checked_at?: number;
  check_error?: string;
  job?: UpdateJob;
}

export interface ClusterUpdateNodeStatus {
  node_id: string;
  name: string;
  role: string;
  advertise_addr: string;
  is_self: boolean;
  status: 'online' | 'offline' | string;
  current_version?: string;
  arch?: string;
  can_self_update: boolean;
  self_update_reason?: string;
  update_available: boolean;
  job?: UpdateJob;
  error?: string;
}

export interface ClusterUpdateNodeStep {
  node_id: string;
  name: string;
  advertise_addr: string;
  is_self: boolean;
  from_version: string;
  to_version: string;
  state:
    | 'queued'
    | 'updating'
    | 'restarting'
    | 'waiting_reconnect'
    | 'completed'
    | 'skipped'
    | 'failed'
    | string;
  message?: string;
  error?: string;
  started_at?: number;
  finished_at?: number;
}

export interface ClusterUpdateJob {
  id: string;
  target_version: string;
  component: string;
  state: 'idle' | 'running' | 'completed' | 'completed_with_errors' | 'failed' | string;
  started_by?: string;
  started_at: number;
  finished_at?: number;
  nodes: ClusterUpdateNodeStep[];
}

export interface ClusterUpdateStatusResponse {
  cluster_id: string;
  repo: string;
  latest_version?: string;
  release?: ReleaseInfo;
  checked_at?: number;
  check_error?: string;
  total_nodes: number;
  online_nodes: number;
  outdated_nodes: number;
  nodes: ClusterUpdateNodeStatus[];
  cluster_job?: ClusterUpdateJob;
}

export interface TriggerUpdateRequest {
  target_version?: string;
  component?: 'all' | 'deka-dns' | 'deka-edge';
  node_ids?: string[];
}

export type RestartServiceTarget = 'deka-dns' | 'deka-edge' | 'unbound' | 'all';

export interface ServiceRestartResponse {
  ok: boolean;
  node_id: string;
  service: RestartServiceTarget | string;
  restarted: string[];
  async: boolean;
  message: string;
}

export interface HostRebootResponse {
  ok: boolean;
  node_id: string;
  async: boolean;
  message: string;
}

export interface ClusterBackupBundle {
  format: string;
  exported_at: number;
  cluster_id: string;
  node_id: string;
  node_name: string;
  app_version?: string;
  target_policy_version: number;
  policies: Record<string, unknown>;
}

export interface ClusterBackupRestoreRequest {
  dry_run: boolean;
  keys?: string[];
  policies: Record<string, unknown>;
}

export interface ClusterBackupRestoreItem {
  key: string;
  status: 'create' | 'update' | 'unchanged' | string;
  old_version?: number;
  new_version?: number;
}

export interface ClusterBackupRestoreResponse {
  dry_run: boolean;
  restored_count: number;
  unchanged_count: number;
  target_policy_version: number;
  items: ClusterBackupRestoreItem[];
}

export interface PolicySimulateRequest {
  domain: string;
  client_ip: string;
  qtype?: string;
}

export interface PolicySimulateStep {
  step: string;
  matched: boolean;
  detail: string;
}

export interface PolicySimulateResponse {
  domain: string;
  client_ip: string;
  qtype: string;
  decision: 'allow' | 'block' | 'override' | 'refuse' | 'reverse_auth' | string;
  action?: string;
  matched_source: string;
  matched_rule?: string;
  matched_subnet?: string;
  subnet_group?: string;
  block_ipv4?: string;
  block_ipv6?: string;
  trace: PolicySimulateStep[];
}

export interface HealthzResponse {
  ok: boolean;
  node_id: string;
  node_name: string;
  version?: string;
  edge_up: boolean;
  unbound_up: boolean;
  snapshot_version: number;
  rpz_domain_count: number;
  policy_in_sync: boolean;
  checked_at: number;
  error?: string;
}

export interface TOTPSetupResponse {
  secret: string;
  otpauth_uri: string;
}

export interface APIToken {
  id: string;
  name: string;
  prefix: string;
  role: Role;
  created_by: string;
  created_at: number;
  expires_at: number;
  last_used_at: number;
  revoked: boolean;
}

export interface CreateAPITokenRequest {
  name: string;
  role: Role;
  ttl_days?: number;
}

export interface CreateAPITokenResponse {
  token: string;
  meta: APIToken;
}

export interface ServiceLogsResponse {
  node_id: string;
  node_name: string;
  unit: string;
  lines: string[];
  fetched_at: number;
}

export type TLSMode = 'self_signed' | 'letsencrypt' | 'custom' | string;

export interface NodeTLSStatus {
  mode: TLSMode;
  domain: string;
  acme_email: string;
  acme_staging: boolean;
  auto_renew: boolean;
  dot_enabled: boolean;
  last_renew_at: number;
  last_error?: string;
  using_custom_or_acme: boolean;
  subject: string;
  issuer: string;
  dns_names: string[];
  not_before: number;
  not_after: number;
  days_remaining: number;
  cert_path: string;
  key_path: string;
  node_cert_not_after: number;
  node_cert_days_remaining: number;
  dot_listening: boolean;
  dot_tls_loaded: boolean;
}

export interface PeerTimeoutSettings {
  node_id: string;
  timeout_ms: number;
  default_ms: number;
  min_ms: number;
  max_ms: number;
}

export interface UpdateTLSConfigRequest {
  domain: string;
  acme_email: string;
  acme_staging: boolean;
  auto_renew: boolean;
  dot_enabled: boolean;
}

export interface IssueLetsEncryptRequest {
  domain: string;
  email: string;
  staging: boolean;
}

export interface UploadCustomTLSRequest {
  domain: string;
  cert_pem: string;
  key_pem: string;
}

export interface TerminalDiagnosticsResponse {
  node_id: string;
  capabilities_restricted: boolean;
  has_cap_net_raw: boolean;
  cap_bnd?: string;
  cap_eff?: string;
  unit_path: string;
  unit_exists: boolean;
  unit_restricts_cap_net_raw: boolean;
  needs_restart_only: boolean;
  can_auto_repair: boolean;
  reason?: string;
  manual_command?: string;
}

export interface TerminalRepairCapabilitiesResponse {
  ok: boolean;
  node_id: string;
  changed: boolean;
  async: boolean;
  message: string;
}

export function formatVersion(v?: string | null): string {
  const s = (v || '').trim();
  if (!s) return '-';
  if (/^[0-9]/.test(s)) return `v${s}`;
  return s;
}
