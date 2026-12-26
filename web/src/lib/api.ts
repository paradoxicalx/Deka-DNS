import type {
  APIToken,
  ApiErrorEnvelope,
  AuditLog,
  AuthMeResponse,
  AuthStatusResponse,
  BindImportResult,
  BlockPageConfig,
  ClusterAlertAckResponse,
  ClusterAlertsResponse,
  ClusterBackupBundle,
  ClusterBackupRestoreRequest,
  ClusterBackupRestoreResponse,
  ClusterDigResponse,
  ClusterDomainRollupsResponse,
  ClusterOverview,
  ClusterPolicy,
  ClusterQueriesResponse,
  ClusterRefusedClientsResponse,
  ClusterSyncAllResponse,
  ClusterTelemetrySummaryResponse,
  ClusterUpdateJob,
  ClusterUpdateStatusResponse,
  CreateAPITokenRequest,
  CreateAPITokenResponse,
  CreateJoinTokenRequest,
  CreateJoinTokenResponse,
  CreateUserRequest,
  CredentialsRequest,
  DigRequest,
  DigResult,
  DomainDrilldown,
  DomainRollupsResponse,
  EdgeStatsResponse,
  HealthzResponse,
  HostRebootResponse,
  ImportPreview,
  IssueLetsEncryptRequest,
  OverrideImportPreview,
  PolicySimulateRequest,
  PolicySimulateResponse,
  RpzSourcesResponse,
  RpzSyncResponse,
  JoinTokenMeta,
  LocalAlertsResponse,
  LocalHealthResponse,
  LocalInfo,
  LocalMetricsResponse,
  LocalQueriesResponse,
  LocalRefusedClientsResponse,
  LocalUpdateStatus,
  LoginResponse,
  NodeTLSStatus,
  PatchUserRequest,
  Peer,
  PolicyDiff,
  ProvisionJob,
  ProvisionRequest,
  QuickActionResponse,
  RestartServiceTarget,
  ServiceRestartResponse,
  ServiceLogsResponse,
  UploadCustomTLSRequest,
  UpdateTLSConfigRequest,
  PeerTimeoutSettings,
  StreamFilter,
  SyncNodeResult,
  TOTPSetupResponse,
  TelemetrySummary,
  TriggerUpdateRequest,
  UnboundConfig,
  UnboundSnapshot,
  UpdateJob,
  UpdateNodeConfigRequest,
  User,
  WebhookTarget,
  WebhookTestResponse,
  WebhookType,
} from './types';

export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

type UnauthorizedHandler = () => void;

let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null): void {
  unauthorizedHandler = fn;
}

export interface TimeRangeParams {
  from?: number;
  to?: number;
}

export interface TelemetrySummaryParams extends TimeRangeParams {
  top?: number;
}

export interface DomainListParams extends TimeRangeParams {
  search?: string;
  only_blocked?: boolean;
  limit?: number;
  offset?: number;
}

export interface QueryListParams extends TimeRangeParams {
  domain?: string;
  client_ip?: string;
  subnet_group?: string;
  qtype?: string;
  rcode?: string;
  action?: string;
  rule_source?: string;
  only_blocked?: boolean;
  before_ts?: number;
  before_id?: number;
  limit?: number;
  offset?: number;
}

export interface ExportParams extends QueryListParams {
  format?: 'json' | 'csv';
  scope?: 'queries' | 'domains';
}

export interface MetricsParams extends TimeRangeParams {
  resolution?: 'raw' | '5m';
  limit?: number;
}

export interface AlertsParams {
  status?: '' | 'firing' | 'resolved' | 'acked';
  limit?: number;
}

export interface TestWebhookRequest {
  target_id?: string;
  target?: WebhookTarget;
  name?: string;
  type?: WebhookType;
  url?: string;
  telegram_chat_id?: string;
}

function buildQuery(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return '';
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    sp.set(k, String(v));
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

function nodeBase(nodeId: string): string {
  return `/api/v1/nodes/${encodeURIComponent(nodeId)}`;
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  options: { suppressAuthRedirect?: boolean } = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body !== undefined && typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    const env = (typeof parsed === 'object' && parsed !== null ? parsed : null) as Partial<ApiErrorEnvelope> | null;
    const code = env?.code || `HTTP_${res.status}`;
    const msg = env?.error || res.statusText || `Request failed (${res.status})`;
    if (res.status === 401 && !options.suppressAuthRedirect && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiError(res.status, code, msg, parsed);
  }

  return parsed as T;
}

export function wsUrl(path: string, params?: Record<string, string | number | boolean | undefined | null>): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const qs = buildQuery(params);
  return `${proto}//${window.location.host}${path}${qs}`;
}

export const api = {
  // Auth
  authStatus: () =>
    request<AuthStatusResponse>('/api/v1/auth/status', { method: 'GET' }, { suppressAuthRedirect: true }),

  authSetup: (body: CredentialsRequest) =>
    request<User>(
      '/api/v1/auth/setup',
      { method: 'POST', body: JSON.stringify(body) },
      { suppressAuthRedirect: true },
    ),

  authLogin: (body: CredentialsRequest) =>
    request<LoginResponse>(
      '/api/v1/auth/login',
      { method: 'POST', body: JSON.stringify(body) },
      { suppressAuthRedirect: true },
    ),

  authLogout: () =>
    request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }, { suppressAuthRedirect: true }),

  authMe: () =>
    request<AuthMeResponse>('/api/v1/auth/me', { method: 'GET' }, { suppressAuthRedirect: true }),

  authChangePassword: (currentPassword: string, newPassword: string) =>
    request<{ ok: boolean }>('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),

  authTOTPSetup: () =>
    request<TOTPSetupResponse>('/api/v1/auth/totp/setup', { method: 'POST', body: '{}' }),

  authTOTPEnable: (code: string) =>
    request<{ totp_enabled: boolean }>('/api/v1/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  authTOTPDisable: (password: string, code: string) =>
    request<{ totp_enabled: boolean }>('/api/v1/auth/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code }),
    }),

  listAPITokens: () =>
    request<APIToken[]>('/api/v1/cluster/api-tokens', { method: 'GET' }),

  createAPIToken: (req: CreateAPITokenRequest) =>
    request<CreateAPITokenResponse>('/api/v1/cluster/api-tokens', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  revokeAPIToken: (id: string) =>
    request<{ ok: boolean; id: string }>(`/api/v1/cluster/api-tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Cluster Overview & Peers
  clusterOverview: () =>
    request<ClusterOverview>('/api/v1/cluster/overview', { method: 'GET' }),

  listPeers: () =>
    request<Peer[]>('/api/v1/cluster/peers', { method: 'GET' }),

  deletePeer: (nodeId: string) =>
    request<Peer>(`/api/v1/cluster/peers/${encodeURIComponent(nodeId)}`, { method: 'DELETE' }),

  listAuditLogs: (limit = 100) =>
    request<AuditLog[]>(`/api/v1/cluster/audit-logs${buildQuery({ limit })}`, { method: 'GET' }),

  // Cluster Policies & Imperative Sync
  listPolicies: () =>
    request<ClusterPolicy[]>('/api/v1/cluster/policies', { method: 'GET' }),

  putPolicy: (key: string, payload: unknown) =>
    request<ClusterPolicy>(`/api/v1/cluster/policies/${encodeURIComponent(key)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  clusterSyncAllPending: () =>
    request<ClusterSyncAllResponse>('/api/v1/cluster/sync-all-pending', { method: 'POST' }),

  clusterDig: (body: DigRequest) =>
    request<ClusterDigResponse>('/api/v1/cluster/dig', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  rpzImportPreview: (content: string, zoneHint?: string) =>
    request<ImportPreview>('/api/v1/cluster/rpz/import-preview', {
      method: 'POST',
      body: JSON.stringify({ content, zone_hint: zoneHint ?? '' }),
    }),

  previewOverrideImport: (content: string, zoneHint?: string, defaultTtl = 300) =>
    request<OverrideImportPreview>('/api/v1/cluster/rpz/override-import-preview', {
      method: 'POST',
      body: JSON.stringify({
        content,
        zone_hint: zoneHint ?? '',
        default_ttl: defaultTtl,
      }),
    }),

  reverseImportBind: (content: string, originHint?: string) =>
    request<BindImportResult>('/api/v1/cluster/reverse/import-bind', {
      method: 'POST',
      body: JSON.stringify({ content, origin_hint: originHint ?? '' }),
    }),

  blockPagePreview: (config: BlockPageConfig, sampleDomain = 'blocked-example.test', sampleClientIP = '10.10.10.25') =>
    request<{ html: string }>('/api/v1/cluster/blockpage/preview', {
      method: 'POST',
      body: JSON.stringify({
        config,
        sample_domain: sampleDomain,
        sample_client_ip: sampleClientIP,
      }),
    }),

  // Join Tokens
  listJoinTokens: () =>
    request<JoinTokenMeta[]>('/api/v1/cluster/join-tokens', { method: 'GET' }),

  createJoinToken: (req: CreateJoinTokenRequest = {}) =>
    request<CreateJoinTokenResponse>('/api/v1/cluster/join-tokens', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  revokeJoinToken: (id: string) =>
    request<{ ok: boolean; id: string }>(`/api/v1/cluster/join-tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Users
  listUsers: () =>
    request<User[]>('/api/v1/cluster/users', { method: 'GET' }),

  createUser: (req: CreateUserRequest) =>
    request<User>('/api/v1/cluster/users', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  patchUser: (id: string, req: PatchUserRequest) =>
    request<User>(`/api/v1/cluster/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(req),
    }),

  deleteUser: (id: string) =>
    request<{ ok: boolean; id: string }>(`/api/v1/cluster/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Zero-Touch SSH Provisioner
  provisionPreflight: (req: ProvisionRequest) =>
    request<ProvisionJob>('/api/v1/cluster/provision/preflight', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  provisionStart: (req: ProvisionRequest) =>
    request<ProvisionJob>('/api/v1/cluster/provision/start', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  listProvisionJobs: () =>
    request<{ jobs: ProvisionJob[] }>('/api/v1/cluster/provision/jobs', { method: 'GET' }),

  getProvisionJob: (id: string) =>
    request<ProvisionJob>(`/api/v1/cluster/provision/jobs/${encodeURIComponent(id)}`, { method: 'GET' }),

  provisionJobWsUrl: (id: string) =>
    wsUrl(`/api/v1/cluster/provision/jobs/${encodeURIComponent(id)}/ws`),

  // Cluster Telemetry & Alerts
  clusterTelemetrySummary: (params?: TelemetrySummaryParams) =>
    request<ClusterTelemetrySummaryResponse>(
      `/api/v1/cluster/telemetry/summary${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  clusterTelemetryDomains: (params?: DomainListParams) =>
    request<ClusterDomainRollupsResponse>(
      `/api/v1/cluster/telemetry/domains${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  clusterTelemetryQueries: (params?: QueryListParams) =>
    request<ClusterQueriesResponse>(
      `/api/v1/cluster/telemetry/queries${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  clusterTelemetryRefusedClients: (params?: TimeRangeParams & { search?: string; limit?: number; offset?: number }) =>
    request<ClusterRefusedClientsResponse>(
      `/api/v1/cluster/telemetry/refused-clients${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  clusterTelemetryExportUrl: (params?: ExportParams) =>
    `/api/v1/cluster/telemetry/export${buildQuery(params ? { ...params } : undefined)}`,

  clusterQuickAction: (domain: string, action: 'block' | 'whitelist') =>
    request<QuickActionResponse>('/api/v1/cluster/telemetry/quick-action', {
      method: 'POST',
      body: JSON.stringify({ domain, action }),
    }),

  clusterAlerts: (params?: AlertsParams) =>
    request<ClusterAlertsResponse>(
      `/api/v1/cluster/alerts${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  clusterAlertAck: (id: string) =>
    request<ClusterAlertAckResponse>(`/api/v1/cluster/alerts/ack/${encodeURIComponent(id)}`, {
      method: 'POST',
    }),

  clusterTestWebhook: (req?: TestWebhookRequest) =>
    request<WebhookTestResponse>('/api/v1/cluster/alerts/test-webhook', {
      method: 'POST',
      body: req ? JSON.stringify(req) : undefined,
    }),

  // Local & Node-scoped Proxied Endpoints

  nodeInfo: (nodeId: string) =>
    request<LocalInfo>(`${nodeBase(nodeId)}/info`, { method: 'GET' }),

  updateNodeConfig: (nodeId: string, req: UpdateNodeConfigRequest) =>
    request<LocalInfo>(`${nodeBase(nodeId)}/config`, {
      method: 'PATCH',
      body: JSON.stringify(req),
    }),

  nodeHealth: (nodeId: string) =>
    request<LocalHealthResponse>(`${nodeBase(nodeId)}/health`, { method: 'GET' }),

  nodeEdgeStats: (nodeId: string) =>
    request<EdgeStatsResponse>(`${nodeBase(nodeId)}/edge/stats`, { method: 'GET' }),

  nodeEdgeFlushCache: (nodeId: string) =>
    request<{ ok: boolean; node_id: string }>(`${nodeBase(nodeId)}/edge/flush-cache`, { method: 'POST' }),

  nodeRpzSources: (nodeId: string) =>
    request<RpzSourcesResponse>(`${nodeBase(nodeId)}/rpz/sources`, { method: 'GET' }),

  nodeRpzSync: (nodeId: string, sourceId?: string) =>
    request<RpzSyncResponse>(`${nodeBase(nodeId)}/rpz/sync`, {
      method: 'POST',
      body: JSON.stringify(sourceId ? { id: sourceId } : {}),
    }),

  nodePolicyDiff: (nodeId: string) =>
    request<PolicyDiff>(`${nodeBase(nodeId)}/policy-diff`, { method: 'GET' }),

  nodeSyncNow: (nodeId: string) =>
    request<SyncNodeResult>(`${nodeBase(nodeId)}/sync-now`, { method: 'POST' }),

  nodeUnboundSnapshots: (nodeId: string, limit = 50) =>
    request<UnboundSnapshot[]>(`${nodeBase(nodeId)}/unbound/snapshots${buildQuery({ limit })}`, { method: 'GET' }),

  nodeUnboundApply: (nodeId: string, req?: { config?: UnboundConfig; note?: string }) =>
    request<UnboundSnapshot>(`${nodeBase(nodeId)}/unbound/apply`, {
      method: 'POST',
      body: req ? JSON.stringify(req) : undefined,
    }),

  nodeUnboundRollback: (nodeId: string, id: string) =>
    request<UnboundSnapshot>(`${nodeBase(nodeId)}/unbound/rollback/${encodeURIComponent(id)}`, {
      method: 'POST',
    }),

  nodeUnboundFlush: (nodeId: string, zone?: string) =>
    request<{ ok: boolean; zone: string }>(`${nodeBase(nodeId)}/unbound/flush`, {
      method: 'POST',
      body: zone ? JSON.stringify({ zone }) : undefined,
    }),

  nodeDig: (nodeId: string, req: DigRequest) =>
    request<DigResult>(`${nodeBase(nodeId)}/dig`, {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  nodeMetrics: (nodeId: string, params?: MetricsParams) =>
    request<LocalMetricsResponse>(
      `${nodeBase(nodeId)}/metrics${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetrySummary: (nodeId: string, params?: TelemetrySummaryParams) =>
    request<TelemetrySummary>(
      `${nodeBase(nodeId)}/telemetry/summary${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetryDomains: (nodeId: string, params?: DomainListParams) =>
    request<DomainRollupsResponse>(
      `${nodeBase(nodeId)}/telemetry/domains${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetryDomainDetail: (nodeId: string, domain: string, params?: TimeRangeParams & { limit?: number }) =>
    request<DomainDrilldown>(
      `${nodeBase(nodeId)}/telemetry/domains/${encodeURIComponent(domain)}${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetryQueries: (nodeId: string, params?: QueryListParams) =>
    request<LocalQueriesResponse>(
      `${nodeBase(nodeId)}/telemetry/queries${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetryRefusedClients: (nodeId: string, params?: TimeRangeParams & { search?: string; limit?: number; offset?: number }) =>
    request<LocalRefusedClientsResponse>(
      `${nodeBase(nodeId)}/telemetry/refused-clients${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeTelemetryExportUrl: (nodeId: string, params?: ExportParams) =>
    `${nodeBase(nodeId)}/telemetry/export${buildQuery(params ? { ...params } : undefined)}`,

  nodeAlerts: (nodeId: string, params?: AlertsParams) =>
    request<LocalAlertsResponse>(
      `${nodeBase(nodeId)}/alerts${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  nodeAlertAck: (nodeId: string, id: string) =>
    request<{ ok: boolean; node_id: string; id: string; acked_by: string; acked_at: number }>(
      `${nodeBase(nodeId)}/alerts/ack/${encodeURIComponent(id)}`,
      { method: 'POST' },
    ),

  localWsQueriesUrl: (filter?: StreamFilter) =>
    wsUrl('/api/v1/local/ws/queries', filter ? { ...filter } : undefined),

  nodeWsQueriesUrl: (nodeId: string, filter?: StreamFilter) =>
    wsUrl(`${nodeBase(nodeId)}/ws/queries`, filter ? { ...filter } : undefined),

  nodeWsTerminalUrl: (nodeId: string, cols = 120, rows = 36) =>
    wsUrl(`${nodeBase(nodeId)}/ws/terminal`, { cols, rows }),

  nodeTerminalDiagnostics: (nodeId: string) =>
    request<import('./types').TerminalDiagnosticsResponse>(`${nodeBase(nodeId)}/terminal/diagnostics`, {
      method: 'GET',
    }),

  nodeTerminalRepairCapabilities: (nodeId: string) =>
    request<import('./types').TerminalRepairCapabilitiesResponse>(
      `${nodeBase(nodeId)}/terminal/repair-capabilities`,
      { method: 'POST' },
    ),

  localHealth: () =>
    request<LocalHealthResponse>('/api/v1/local/health', { method: 'GET' }, { suppressAuthRedirect: true }),

  clusterUpdateStatus: (force = false) =>
    request<ClusterUpdateStatusResponse>(
      `/api/v1/cluster/updates/status${force ? '?force=1' : ''}`,
      { method: 'GET' },
    ),

  clusterUpdateApply: (req?: TriggerUpdateRequest) =>
    request<ClusterUpdateJob>('/api/v1/cluster/updates/apply', {
      method: 'POST',
      body: JSON.stringify(req ?? {}),
    }),

  nodeUpdateStatus: (nodeId: string, force = false) =>
    request<LocalUpdateStatus>(
      `${nodeBase(nodeId)}/update/status${force ? '?force=1' : ''}`,
      { method: 'GET' },
    ),

  nodeUpdateApply: (nodeId: string, req?: TriggerUpdateRequest) =>
    request<UpdateJob>(`${nodeBase(nodeId)}/update/apply`, {
      method: 'POST',
      body: JSON.stringify(req ?? {}),
    }),

  nodeRestartService: (nodeId: string, service: RestartServiceTarget) =>
    request<ServiceRestartResponse>(`${nodeBase(nodeId)}/service/restart`, {
      method: 'POST',
      body: JSON.stringify({ service }),
    }),

  nodeRebootHost: (nodeId: string) =>
    request<HostRebootResponse>(`${nodeBase(nodeId)}/host/reboot`, {
      method: 'POST',
      body: JSON.stringify({ confirm: true }),
    }),

  clusterBackupExport: () =>
    request<ClusterBackupBundle>('/api/v1/cluster/backup/export', { method: 'GET' }),

  clusterBackupRestore: (req: ClusterBackupRestoreRequest) =>
    request<ClusterBackupRestoreResponse>('/api/v1/cluster/backup/restore', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  nodePolicySimulate: (nodeId: string, req: PolicySimulateRequest) =>
    request<PolicySimulateResponse>(`${nodeBase(nodeId)}/policy/simulate`, {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  nodeMetricsPrometheus: (nodeId: string) =>
    request<string>(`${nodeBase(nodeId)}/metrics/prometheus`, {
      method: 'GET',
      headers: { Accept: 'text/plain' },
    }),

  healthz: () =>
    request<HealthzResponse>('/healthz', { method: 'GET' }, { suppressAuthRedirect: true }),

  nodeLogs: (nodeId: string, params?: { unit?: string; lines?: number; grep?: string }) =>
    request<ServiceLogsResponse>(
      `${nodeBase(nodeId)}/logs${buildQuery(params ? { ...params } : undefined)}`,
      { method: 'GET' },
    ),

  localPeerTimeout: () =>
    request<PeerTimeoutSettings>('/api/v1/local/settings/peer-timeout', { method: 'GET' }),

  nodePeerTimeout: (nodeId: string) =>
    request<PeerTimeoutSettings>(`${nodeBase(nodeId)}/settings/peer-timeout`, { method: 'GET' }),

  nodeUpdatePeerTimeout: (nodeId: string, timeoutMs: number) =>
    request<PeerTimeoutSettings>(`${nodeBase(nodeId)}/settings/peer-timeout`, {
      method: 'PUT',
      body: JSON.stringify({ timeout_ms: timeoutMs }),
    }),

  nodeTLSStatus: (nodeId: string) =>
    request<NodeTLSStatus>(`${nodeBase(nodeId)}/tls/status`, { method: 'GET' }),

  nodeUpdateTLSConfig: (nodeId: string, req: UpdateTLSConfigRequest) =>
    request<NodeTLSStatus>(`${nodeBase(nodeId)}/tls/config`, {
      method: 'PUT',
      body: JSON.stringify(req),
    }),

  nodeIssueLetsEncrypt: (nodeId: string, req: IssueLetsEncryptRequest) =>
    request<NodeTLSStatus>(`${nodeBase(nodeId)}/tls/letsencrypt/issue`, {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  nodeUploadCustomTLS: (nodeId: string, req: UploadCustomTLSRequest) =>
    request<NodeTLSStatus>(`${nodeBase(nodeId)}/tls/custom`, {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  nodeResetSelfSignedTLS: (nodeId: string) =>
    request<NodeTLSStatus>(`${nodeBase(nodeId)}/tls/custom`, { method: 'DELETE' }),
};
