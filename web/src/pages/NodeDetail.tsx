import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Cpu,
  Database,
  FileText,
  Flame,
  History,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type {
  AlertEvent,
  AuditLog,
  AuthMeResponse,
  ClusterOverview,
  ClusterPolicy,
  EdgeStatsResponse,
  KomdigiSyncResult,
  KomdigiSyncState,
  LocalInfo,
  LocalMetricsResponse,
  Peer,
  PolicyDiff,
  RrlConfig,
  SyncNodeResult,
  UnboundConfig,
  UnboundSnapshot,
} from '../lib/types';
import { DigPanel } from '../components/DigPanel';
import { HelpTip } from '../components/HelpTip';
import { MetricsChart } from '../components/MetricsChart';
import type { Theme } from '../components/Shell';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';

type NodeTab = 'overview' | 'edge' | 'unbound' | 'komdigi' | 'dig' | 'logs';

interface NodeDetailProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  nodeId: string;
  overview: ClusterOverview | null;
  peers: Peer[];
  onBackToCluster: () => void;
  onRefreshCluster: () => Promise<void>;
}

const DEFAULT_UNBOUND_CONFIG: UnboundConfig = {
  listen_addr: '127.0.0.1@5353',
  control_addr: '127.0.0.1@8953',
  num_threads: 2,
  msg_cache_size_mb: 128,
  rrset_cache_size_mb: 256,
  outgoing_range: 4096,
  so_reuseport: true,
  prefetch: true,
  prefetch_key: true,
  qname_minimisation: true,
  serve_expired: true,
  serve_expired_ttl: 86400,
  root_hints_path: '/usr/share/dns/root.hints',
  auto_trust_anchor_path: '/var/lib/unbound/root.key',
};

function formatDateTime(tsSec: number): string {
  if (!tsSec) return '-';
  return new Date(tsSec * 1000).toLocaleString(undefined, { hour12: false });
}

function formatJsonPretty(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function NodeDetail({
  lang,
  theme,
  user,
  nodeId,
  overview,
  peers,
  onBackToCluster,
  onRefreshCluster,
}: NodeDetailProps) {
  const canMutate = user.role !== 'viewer';
  const [tab, setTab] = useState<NodeTab>('overview');
  const [resolution, setResolution] = useState<'raw' | '5m'>('raw');

  const [info, setInfo] = useState<LocalInfo | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [metrics, setMetrics] = useState<LocalMetricsResponse | null>(null);
  const [nodeAlerts, setNodeAlerts] = useState<AlertEvent[]>([]);
  const [edgeStats, setEdgeStats] = useState<EdgeStatsResponse | null>(null);
  const [komdigiState, setKomdigiState] = useState<KomdigiSyncState | null>(null);
  const [snapshots, setSnapshots] = useState<UnboundSnapshot[]>([]);
  const [policyDiff, setPolicyDiff] = useState<PolicyDiff | null>(null);
  const [clusterPolicies, setClusterPolicies] = useState<ClusterPolicy[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  const [loadingTab, setLoadingTab] = useState(false);
  const [tabError, setTabError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [actionBusy, setActionBusy] = useState<string | null>(null);

  // Unbound form state
  const [ubConfig, setUbConfig] = useState<UnboundConfig>(DEFAULT_UNBOUND_CONFIG);
  const [ubNote, setUbNote] = useState('');
  const [ubFlushZone, setUbFlushZone] = useState('');
  const [expandedSnapId, setExpandedSnapId] = useState<string | null>(null);

  // Logs tab state
  const [expandedPolicyKey, setExpandedPolicyKey] = useState<string | null>(null);
  const [auditNodeOnly, setAuditNodeOnly] = useState(true);

  const coreSeqRef = useRef(0);
  const tabSeqRef = useRef(0);

  const peerMeta = useMemo(() => {
    const ovNode = overview?.nodes.find((n) => n.node_id === nodeId);
    const p = peers.find((x) => x.node_id === nodeId);
    const unreach = overview?.unreachable.find((u) => u.node_id === nodeId);
    return { ovNode, peer: p, unreachable: unreach };
  }, [nodeId, overview, peers]);

  const loadCore = useCallback(async () => {
    const reqSeq = ++coreSeqRef.current;
    setInfoError(null);
    try {
      const nInfo = await api.nodeInfo(nodeId);
      if (coreSeqRef.current !== reqSeq) return;
      setInfo(nInfo);
    } catch (err) {
      if (coreSeqRef.current !== reqSeq) return;
      setInfo(null);
      setInfoError(err instanceof Error ? err.message : 'Node unreachable');
    }
  }, [nodeId]);

  const loadTabData = useCallback(async () => {
    const reqSeq = ++tabSeqRef.current;
    setLoadingTab(true);
    setTabError(null);
    try {
      if (tab === 'overview') {
        const [mRes, aRes] = await Promise.allSettled([
          api.nodeMetrics(nodeId, { resolution, limit: 120 }),
          api.nodeAlerts(nodeId, { status: 'firing', limit: 50 }),
        ]);
        if (tabSeqRef.current !== reqSeq) return;
        if (mRes.status === 'fulfilled') setMetrics(mRes.value);
        else setTabError(mRes.reason instanceof Error ? mRes.reason.message : 'Failed to load metrics');
        if (aRes.status === 'fulfilled') setNodeAlerts(aRes.value.alerts);
      } else if (tab === 'edge') {
        const [sRes, pRes] = await Promise.allSettled([
          api.nodeEdgeStats(nodeId),
          api.listPolicies(),
        ]);
        if (tabSeqRef.current !== reqSeq) return;
        if (sRes.status === 'fulfilled') setEdgeStats(sRes.value);
        else setTabError(sRes.reason instanceof Error ? sRes.reason.message : 'Failed to load edge stats');
        if (pRes.status === 'fulfilled') setClusterPolicies(pRes.value);
      } else if (tab === 'unbound') {
        const [snapsRes, pRes] = await Promise.allSettled([
          api.nodeUnboundSnapshots(nodeId, 50),
          api.listPolicies(),
        ]);
        if (tabSeqRef.current !== reqSeq) return;
        if (snapsRes.status === 'fulfilled') setSnapshots(snapsRes.value);
        else setTabError(snapsRes.reason instanceof Error ? snapsRes.reason.message : 'Failed to load Unbound snapshots');
        if (pRes.status === 'fulfilled') {
          setClusterPolicies(pRes.value);
          const ubPol = pRes.value.find((p) => p.key === 'unbound_config');
          if (ubPol) {
            try {
              const parsed = JSON.parse(ubPol.payload_json) as Partial<UnboundConfig>;
              setUbConfig((prev) => ({ ...prev, ...parsed }));
            } catch {
              // ignore malformed policy json
            }
          }
        }
      } else if (tab === 'komdigi') {
        const kRes = await api.nodeKomdigiStatus(nodeId);
        if (tabSeqRef.current !== reqSeq) return;
        setKomdigiState(kRes);
      } else if (tab === 'logs') {
        const [diffRes, logsRes] = await Promise.allSettled([
          api.nodePolicyDiff(nodeId),
          api.listAuditLogs(100),
        ]);
        if (tabSeqRef.current !== reqSeq) return;
        if (diffRes.status === 'fulfilled') setPolicyDiff(diffRes.value);
        else setTabError(diffRes.reason instanceof Error ? diffRes.reason.message : 'Failed to load policy diff');
        if (logsRes.status === 'fulfilled') setAuditLogs(logsRes.value);
      }
    } catch (err) {
      if (tabSeqRef.current !== reqSeq) return;
      setTabError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      if (tabSeqRef.current === reqSeq) {
        setLoadingTab(false);
      }
    }
  }, [nodeId, resolution, tab]);

  useEffect(() => {
    coreSeqRef.current += 1;
    tabSeqRef.current += 1;
    setInfo(null);
    setInfoError(null);
    setMetrics(null);
    setNodeAlerts([]);
    setEdgeStats(null);
    setKomdigiState(null);
    setSnapshots([]);
    setPolicyDiff(null);
    setClusterPolicies([]);
    setTabError(null);
    setFeedback(null);
    setExpandedSnapId(null);
    setExpandedPolicyKey(null);
    setUbConfig(DEFAULT_UNBOUND_CONFIG);
    void loadCore();
  }, [loadCore, nodeId]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  const handleSyncNow = async () => {
    if (!canMutate || actionBusy) return;
    setActionBusy('sync-now');
    setFeedback(null);
    try {
      const res: SyncNodeResult = await api.nodeSyncNow(nodeId);
      setFeedback({
        kind: 'ok',
        text: `Sync Now: ${res.status} → v${res.applied_version} (${res.rpz_domain_count.toLocaleString()} RPZ, ${res.reload_ms} ms)`,
      });
      await Promise.all([loadCore(), loadTabData(), onRefreshCluster()]);
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Sync Now failed',
      });
    } finally {
      setActionBusy(null);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    if (!canMutate || actionBusy) return;
    setActionBusy(`ack-${alertId}`);
    try {
      await api.nodeAlertAck(nodeId, alertId);
      await loadTabData();
      await onRefreshCluster();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Ack failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleFlushEdge = async () => {
    if (!canMutate || actionBusy) return;
    setActionBusy('edge-flush');
    setFeedback(null);
    try {
      await api.nodeEdgeFlushCache(nodeId);
      setFeedback({ kind: 'ok', text: translate(lang, 'node.edgeFlushed') });
      await loadTabData();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Flush failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnboundApply = async (e: FormEvent) => {
    e.preventDefault();
    if (!canMutate || actionBusy) return;
    setActionBusy('ub-apply');
    setFeedback(null);
    try {
      const snap = await api.nodeUnboundApply(nodeId, {
        config: ubConfig,
        note: ubNote.trim() || undefined,
      });
      setUbNote('');
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'node.unboundAppliedMsg')} (${snap.id})`,
      });
      await loadTabData();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Unbound apply failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnboundRollback = async (snapId: string) => {
    if (!canMutate || actionBusy) return;
    setActionBusy(`ub-rb-${snapId}`);
    setFeedback(null);
    try {
      const snap = await api.nodeUnboundRollback(nodeId, snapId);
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'node.unboundRolledBackMsg')} ${snapId} → ${snap.id}`,
      });
      await loadTabData();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Rollback failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnboundFlush = async () => {
    if (!canMutate || actionBusy) return;
    setActionBusy('ub-flush');
    setFeedback(null);
    try {
      await api.nodeUnboundFlush(nodeId, ubFlushZone.trim() || undefined);
      setFeedback({ kind: 'ok', text: translate(lang, 'node.unboundFlushedMsg') });
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Unbound flush failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleKomdigiSync = async () => {
    if (!canMutate || actionBusy) return;
    setActionBusy('komdigi-sync');
    setFeedback(null);
    try {
      const res: KomdigiSyncResult = await api.nodeKomdigiSync(nodeId);
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'node.komdigiSyncedMsg')}: serial ${res.serial}, ${res.domain_count.toLocaleString()} domains (${res.transfer_mode})`,
      });
      await loadTabData();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Komdigi sync failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const { trafficSeries, cacheSeries, resourceSeries } = useMemo(() => {
    if (!metrics) return { trafficSeries: [], cacheSeries: [], resourceSeries: [] };
    if (metrics.resolution === '5m') {
      const pts = metrics.rollup_5m;
      if (pts.length === 0) return { trafficSeries: [], cacheSeries: [], resourceSeries: [] };
      return {
        trafficSeries: [
          { name: 'QPS Avg', color: '#0066cc', area: true, yAxisIndex: 0, data: pts.map((p) => [p.bucket_ts, p.qps_avg] as [number, number]) },
          { name: 'QPS Max', color: '#2997ff', dashed: true, yAxisIndex: 0, data: pts.map((p) => [p.bucket_ts, p.qps_max] as [number, number]) },
          { name: 'Latency (ms)', color: '#a66200', yAxisIndex: 1, data: pts.map((p) => [p.bucket_ts, p.avg_latency_ms] as [number, number]) },
        ],
        cacheSeries: [
          { name: 'L1 Hit %', color: '#1b7f4b', area: true, data: pts.map((p) => [p.bucket_ts, p.l1_hit_ratio * 100] as [number, number]) },
          { name: 'Unbound Hit %', color: '#2997ff', dashed: true, data: pts.map((p) => [p.bucket_ts, p.unbound_hit_ratio * 100] as [number, number]) },
        ],
        resourceSeries: [
          { name: 'CPU %', color: '#0066cc', area: true, data: pts.map((p) => [p.bucket_ts, p.cpu_pct] as [number, number]) },
          { name: 'Disk %', color: '#a66200', data: pts.map((p) => [p.bucket_ts, p.disk_used_pct] as [number, number]) },
        ],
      };
    }

    const pts = metrics.raw;
    if (pts.length === 0) return { trafficSeries: [], cacheSeries: [], resourceSeries: [] };
    return {
      trafficSeries: [
        { name: 'QPS', color: '#0066cc', area: true, yAxisIndex: 0, data: pts.map((p) => [p.ts, p.qps] as [number, number]) },
        { name: 'Latency (ms)', color: '#a66200', yAxisIndex: 1, data: pts.map((p) => [p.ts, p.avg_latency_ms] as [number, number]) },
      ],
      cacheSeries: [
        { name: 'L1 Hit %', color: '#1b7f4b', area: true, data: pts.map((p) => [p.ts, p.l1_hit_ratio * 100] as [number, number]) },
        { name: 'Unbound Hit %', color: '#2997ff', dashed: true, data: pts.map((p) => [p.ts, p.unbound_hit_ratio * 100] as [number, number]) },
      ],
      resourceSeries: [
        { name: 'CPU %', color: '#0066cc', area: true, data: pts.map((p) => [p.ts, p.cpu_pct] as [number, number]) },
        { name: 'Disk %', color: '#a66200', data: pts.map((p) => [p.ts, p.disk_used_pct] as [number, number]) },
      ],
    };
  }, [metrics]);

  const rrlPolicy = useMemo<RrlConfig | null>(() => {
    const pol = clusterPolicies.find((p) => p.key === 'rrl');
    if (!pol) return null;
    try {
      return JSON.parse(pol.payload_json) as RrlConfig;
    } catch {
      return null;
    }
  }, [clusterPolicies]);

  const filteredAuditLogs = useMemo(() => {
    if (!auditNodeOnly) return auditLogs;
    return auditLogs.filter((l) => l.node_id === nodeId || l.target === nodeId);
  }, [auditLogs, auditNodeOnly, nodeId]);

  const displayName = info?.name || peerMeta.ovNode?.name || peerMeta.peer?.name || nodeId;
  const displayRole = info?.role || peerMeta.ovNode?.role || peerMeta.peer?.role || '-';
  const displayAddr = info?.advertise_addr || peerMeta.ovNode?.advertise_addr || peerMeta.peer?.advertise_addr || '-';
  const displaySyncStatus = info?.policy_sync_status || peerMeta.ovNode?.policy_sync_status;
  const isOnline = Boolean(info) && !infoError;

  const latestMetric = metrics?.latest?.metrics ?? (metrics?.raw.length ? metrics.raw[metrics.raw.length - 1] : undefined);

  const tabs: Array<{ id: NodeTab; labelKey: Parameters<typeof translate>[1]; icon: typeof Activity }> = [
    { id: 'overview', labelKey: 'node.tabOverview', icon: Activity },
    { id: 'edge', labelKey: 'node.tabEdge', icon: Flame },
    { id: 'unbound', labelKey: 'node.tabUnbound', icon: Database },
    { id: 'komdigi', labelKey: 'node.tabKomdigi', icon: ShieldAlert },
    { id: 'dig', labelKey: 'node.tabDig', icon: Search },
    { id: 'logs', labelKey: 'node.tabLogs', icon: FileText },
  ];

  return (
    <div className="space-y-6">
      {/* Hero KPI Surface — Apple Near-Black Tile */}
      <section
        className="rounded-[18px] p-6 sm:p-8"
        style={{ backgroundColor: 'var(--tile-dark)', color: 'var(--on-dark)' }}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2.5 min-w-0">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onBackToCluster}
                className="apple-pressable inline-flex items-center gap-1.5 text-[14px] font-normal hover:underline cursor-pointer"
                style={{ color: 'var(--link-on-dark)' }}
              >
                <ArrowLeft className="h-4 w-4" />
                <span>{translate(lang, 'node.backToCluster')}</span>
              </button>

              <span style={{ color: 'rgba(255, 255, 255, 0.25)' }}>·</span>

              <span
                className="text-[12px] font-normal font-mono-tabular"
                style={{ color: 'var(--on-dark-muted)' }}
              >
                {nodeId} · {displayRole} · {displayAddr}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <h1 className="m-0 font-display text-[34px] sm:text-[40px] font-semibold tracking-[-0.025em] leading-[1.1] text-white">
                {displayName}
              </h1>

              <span
                className="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px] font-semibold leading-none font-mono-tabular"
                style={{
                  backgroundColor: isOnline ? 'rgba(48, 209, 88, 0.16)' : 'rgba(255, 69, 58, 0.16)',
                  borderColor: isOnline ? 'rgba(48, 209, 88, 0.35)' : 'rgba(255, 69, 58, 0.35)',
                  color: isOnline ? '#30d158' : '#ff453a',
                }}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full shrink-0"
                  style={{ backgroundColor: isOnline ? '#30d158' : '#ff453a' }}
                />
                {translate(lang, isOnline ? 'status.online' : 'status.offline')}
              </span>

              {displaySyncStatus && (
                <span
                  className="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px] font-semibold leading-none font-mono-tabular"
                  style={{
                    backgroundColor:
                      displaySyncStatus === 'pending_sync'
                        ? 'rgba(255, 159, 10, 0.16)'
                        : 'rgba(48, 209, 88, 0.16)',
                    borderColor:
                      displaySyncStatus === 'pending_sync'
                        ? 'rgba(255, 159, 10, 0.35)'
                        : 'rgba(48, 209, 88, 0.35)',
                    color: displaySyncStatus === 'pending_sync' ? '#ff9f0a' : '#30d158',
                  }}
                >
                  <span
                    className="h-1.5 w-1.5 rounded-full shrink-0"
                    style={{ backgroundColor: displaySyncStatus === 'pending_sync' ? '#ff9f0a' : '#30d158' }}
                  />
                  {displaySyncStatus === 'pending_sync'
                    ? translate(lang, 'status.pending_sync')
                    : translate(lang, 'status.in_sync')}
                </span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => {
                void loadCore();
                void loadTabData();
              }}
              className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-[14px] font-normal cursor-pointer"
              style={{
                backgroundColor: 'rgba(255, 255, 255, 0.08)',
                borderColor: 'rgba(255, 255, 255, 0.22)',
                color: 'var(--on-dark)',
              }}
            >
              <RefreshCw className={`h-4 w-4 ${loadingTab ? 'animate-spin' : ''}`} />
              <span>{translate(lang, 'shell.refresh')}</span>
            </button>

            {canMutate ? (
              <button
                type="button"
                disabled={actionBusy !== null || !isOnline}
                onClick={() => void handleSyncNow()}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-45 cursor-pointer"
                style={{
                  backgroundColor: 'var(--accent)',
                  color: 'var(--on-accent)',
                }}
              >
                <Play className="h-4 w-4" />
                <span>{translate(lang, 'shell.syncNow')}</span>
              </button>
            ) : (
              <span
                className="inline-flex items-center rounded-full border px-3 py-1 text-[12px] font-semibold font-mono-tabular"
                style={{
                  borderColor: 'rgba(255, 255, 255, 0.2)',
                  backgroundColor: 'rgba(255, 255, 255, 0.08)',
                  color: 'var(--on-dark-muted)',
                }}
              >
                {translate(lang, 'common.viewerReadOnly')}
              </span>
            )}
          </div>
        </div>

        {/* 4 Tabular Node KPI Metrics */}
        <div
          className="mt-7 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-6 border-t pt-6"
          style={{ borderColor: 'rgba(255, 255, 255, 0.12)' }}
        >
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'overview.kpiQps')}
              </span>
              <Activity className="h-4 w-4 shrink-0" style={{ color: 'var(--link-on-dark)' }} />
            </div>
            <div className="text-[28px] sm:text-[34px] font-semibold leading-[1.15] tracking-[-0.02em] font-mono-tabular text-white">
              {latestMetric ? latestMetric.qps.toFixed(1) : '-'}
            </div>
            <div className="text-[12px] font-normal font-mono-tabular" style={{ color: 'var(--on-dark-muted)' }}>
              {latestMetric ? `${latestMetric.avg_latency_ms.toFixed(2)} ms avg latency` : translate(lang, 'overview.kpiQpsSub')}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'overview.kpiCacheHit')}
              </span>
              <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: '#30d158' }} />
            </div>
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="text-[28px] sm:text-[34px] font-semibold leading-[1.15] tracking-[-0.02em] font-mono-tabular text-white">
                {latestMetric ? `${(latestMetric.l1_hit_ratio * 100).toFixed(1)}%` : '-'}
              </span>
              <span className="text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--on-dark-muted)' }}>
                L1 / {latestMetric ? `${(latestMetric.unbound_hit_ratio * 100).toFixed(1)}%` : '-'} Unbound
              </span>
            </div>
            <div className="text-[12px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
              {translate(lang, 'overview.kpiCacheHitSub')}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'node.cpuPct')}
              </span>
              <Cpu className="h-4 w-4 shrink-0" style={{ color: 'var(--link-on-dark)' }} />
            </div>
            <div className="text-[28px] sm:text-[34px] font-semibold leading-[1.15] tracking-[-0.02em] font-mono-tabular text-white">
              {latestMetric ? `${latestMetric.cpu_pct.toFixed(1)}%` : '-'}
            </div>
            <div className="text-[12px] font-normal font-mono-tabular" style={{ color: 'var(--on-dark-muted)' }}>
              {latestMetric
                ? `${latestMetric.mem_used_mb.toFixed(0)} / ${latestMetric.mem_total_mb.toFixed(0)} MB`
                : translate(lang, 'node.memUsage')}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'overview.colPolicyVer')}
              </span>
              <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: nodeAlerts.length > 0 ? '#ff453a' : 'var(--on-dark-muted)' }} />
            </div>
            <div className="text-[28px] sm:text-[34px] font-semibold leading-[1.15] tracking-[-0.02em] font-mono-tabular text-white">
              {info ? `v${info.applied_policy_version} / v${info.target_policy_version}` : '-'}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[12px] font-normal font-mono-tabular">
              <span style={{ color: 'var(--on-dark-muted)' }}>
                {info?.edge_version ? `edge ${info.edge_version}` : '-'}
              </span>
              <span style={{ color: 'var(--on-dark-muted)' }}>·</span>
              <button
                type="button"
                onClick={() => setTab('dig')}
                className="hover:underline cursor-pointer"
                style={{ color: 'var(--link-on-dark)' }}
              >
                {translate(lang, 'node.tabDig')} ›
              </button>
              <span style={{ color: 'var(--on-dark-muted)' }}>·</span>
              <button
                type="button"
                onClick={() => setTab('logs')}
                className="hover:underline cursor-pointer"
                style={{ color: 'var(--link-on-dark)' }}
              >
                {translate(lang, 'node.tabLogs')} ›
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Node Unreachable Warning */}
      {(infoError || peerMeta.unreachable) && (
        <div
          className="flex items-center gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-normal font-mono-tabular"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {translate(lang, 'shell.unreachable')}: {infoError || peerMeta.unreachable?.error}
          </span>
        </div>
      )}

      {/* Feedback Banner */}
      {feedback && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-normal font-mono-tabular"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor:
              feedback.kind === 'ok'
                ? 'color-mix(in srgb, var(--ok) 35%, transparent)'
                : 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: feedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <span>{feedback.text}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            aria-label={translate(lang, 'common.close')}
            className="apple-pressable rounded-full p-1 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Tabs Bar */}
      <div
        className="flex flex-wrap items-center gap-2 rounded-[18px] border px-4 pt-2"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        {tabs.map((t) => {
          const Icon = t.icon;
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className="apple-pressable inline-flex items-center gap-2 border-b-2 px-3.5 py-3 text-[13px] transition-colors cursor-pointer"
              style={{
                borderColor: active ? 'var(--accent)' : 'transparent',
                color: active ? 'var(--accent)' : 'var(--text-secondary)',
                fontWeight: active ? 600 : 400,
              }}
            >
              <Icon className="h-4 w-4" />
              <span>{translate(lang, t.labelKey)}</span>
            </button>
          );
        })}
      </div>

      {tabError && (
        <div
          className="flex items-center gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-normal font-mono-tabular"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--warn) 38%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{tabError}</span>
        </div>
      )}

      {/* Tab 1: Overview */}
      {tab === 'overview' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              className="inline-flex items-center gap-1 rounded-full border p-1 text-[12px] font-mono-tabular"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              {(['raw', '5m'] as const).map((resMode) => (
                <button
                  key={resMode}
                  type="button"
                  onClick={() => setResolution(resMode)}
                  className="apple-pressable rounded-full px-3.5 py-1 cursor-pointer"
                  style={{
                    backgroundColor: resolution === resMode ? 'var(--accent-soft)' : 'transparent',
                    color: resolution === resMode ? 'var(--accent)' : 'var(--text-secondary)',
                    fontWeight: resolution === resMode ? 600 : 400,
                  }}
                >
                  {translate(lang, resMode === 'raw' ? 'node.resolutionRaw' : 'node.resolution5m')}
                </button>
              ))}
            </div>
            {metrics && (
              <span className="text-[12px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'node.droppedEvents')}: {metrics.edge_dropped_events.toLocaleString()}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'node.chartTraffic')}
              series={trafficSeries}
              yAxes={[{ min: 0 }, { min: 0, unit: 'ms' }]}
              loading={loadingTab}
            />
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'node.chartCache')}
              series={cacheSeries}
              yAxes={[{ min: 0, max: 100, unit: '%' }]}
              loading={loadingTab}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2">
              <MetricsChart
                lang={lang}
                theme={theme}
                title={translate(lang, 'node.chartResources')}
                series={resourceSeries}
                yAxes={[{ min: 0, max: 100, unit: '%' }]}
                height={185}
                loading={loadingTab}
              />
            </div>

            {/* Service Health & Host Snapshot */}
            <section
              className="overflow-hidden rounded-[18px] border flex flex-col"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div
                className="border-b px-6 py-4 text-[15px] font-semibold tracking-[-0.015em]"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
              >
                {translate(lang, 'node.serviceHealth')}
              </div>
              <div className="p-6 space-y-3.5 text-[13px] font-mono-tabular">
                <div className="flex items-center justify-between">
                  <span className="font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.edgeUp')}
                  </span>
                  <StatusBadge variant={metrics?.latest?.edge_up ? 'ok' : 'danger'} dot>
                    {translate(lang, metrics?.latest?.edge_up ? 'node.up' : 'node.down')}
                  </StatusBadge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundUp')}
                  </span>
                  <StatusBadge variant={metrics?.latest?.unbound_up ? 'ok' : 'danger'} dot>
                    {translate(lang, metrics?.latest?.unbound_up ? 'node.up' : 'node.down')}
                  </StatusBadge>
                </div>
                <div className="border-t pt-3.5 space-y-2" style={{ borderColor: 'var(--divider-soft)' }}>
                  <div className="flex justify-between">
                    <span className="font-normal" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'node.cpuPct')}
                    </span>
                    <span className="font-semibold">
                      {metrics?.latest ? `${metrics.latest.metrics.cpu_pct.toFixed(1)}%` : '-'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="font-normal" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'node.memUsage')}
                    </span>
                    <span className="font-semibold">
                      {metrics?.latest
                        ? `${metrics.latest.metrics.mem_used_mb.toFixed(0)} / ${metrics.latest.metrics.mem_total_mb.toFixed(0)} MB`
                        : '-'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="font-normal" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'node.diskUsage')}
                    </span>
                    <span className="font-semibold">
                      {metrics?.latest ? `${metrics.latest.metrics.disk_used_pct.toFixed(1)}%` : '-'}
                    </span>
                  </div>
                </div>
                {metrics?.latest?.last_edge_error && (
                  <div className="text-[12px] font-normal" style={{ color: 'var(--danger)' }}>
                    edge: {metrics.latest.last_edge_error}
                  </div>
                )}
                {metrics?.latest?.last_unbound_error && (
                  <div className="text-[12px] font-normal" style={{ color: 'var(--danger)' }}>
                    unbound: {metrics.latest.last_unbound_error}
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* Active Node Alerts */}
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="border-b px-6 py-4 text-[15px] font-semibold tracking-[-0.015em]"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              {translate(lang, 'node.nodeAlerts')} ({nodeAlerts.length})
            </div>
            <div className="divide-y" style={{ borderColor: 'var(--divider-soft)' }}>
              {nodeAlerts.length === 0 ? (
                <div className="px-6 py-8 text-center text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.noData')}
                </div>
              ) : (
                nodeAlerts.map((al) => (
                  <div key={al.id} className="flex flex-wrap items-center justify-between gap-3 px-6 py-4 text-[13px]">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <StatusBadge variant={variantForStatus(al.severity)} dot>
                        {al.severity}
                      </StatusBadge>
                      <span className="font-semibold font-mono-tabular">{al.rule_type}</span>
                      <span className="font-normal" style={{ color: 'var(--text-secondary)' }}>
                        {al.message}
                      </span>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="text-[12px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                        {formatDateTime(al.triggered_at)}
                      </span>
                      {canMutate && (
                        <button
                          type="button"
                          disabled={actionBusy !== null}
                          onClick={() => void handleAckAlert(al.id)}
                          className="apple-pressable rounded-full px-3.5 py-1.5 text-[12px] font-normal disabled:opacity-50 cursor-pointer"
                          style={{
                            backgroundColor: 'var(--bg-surface)',
                            border: '1px solid var(--accent)',
                            color: 'var(--accent)',
                          }}
                        >
                          {translate(lang, 'node.ackAlert')}
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}

      {/* Tab 2: Edge Cache & RRL */}
      {tab === 'edge' && (
        <div className="space-y-6">
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'node.edgeStatsTitle')}
              </span>
              <div className="flex items-center gap-3">
                <HelpTip lang={lang} text={translate(lang, 'help.edgeFlush')} align="right" />
                {canMutate && (
                  <button
                    type="button"
                    disabled={actionBusy !== null}
                    onClick={() => void handleFlushEdge()}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3.5 py-1.5 text-[13px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--border)',
                      color: 'var(--warn)',
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>{translate(lang, 'node.flushEdgeCache')}</span>
                  </button>
                )}
              </div>
            </div>

            {edgeStats ? (
              <div className="p-6 space-y-6">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono-tabular">
                  {[
                    [translate(lang, 'node.snapshotVersion'), `v${edgeStats.snapshot_version}`],
                    [translate(lang, 'node.komdigiSerial'), String(edgeStats.komdigi_serial)],
                    [translate(lang, 'node.rpzDomains'), edgeStats.rpz_domain_count.toLocaleString()],
                    [translate(lang, 'node.cacheEntries'), edgeStats.cache_entries.toLocaleString()],
                  ].map(([lbl, val]) => (
                    <div
                      key={lbl}
                      className="rounded-[11px] border p-4"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {lbl}
                      </div>
                      <div className="mt-1 text-[20px] font-semibold tracking-[-0.02em]">{val}</div>
                    </div>
                  ))}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono-tabular text-[13px]">
                  {(
                    [
                      ['total_queries', edgeStats.counters.total_queries],
                      ['cache_hits', edgeStats.counters.cache_hits],
                      ['cache_misses', edgeStats.counters.cache_misses],
                      ['blocked_komdigi', edgeStats.counters.blocked_komdigi],
                      ['blocked_custom', edgeStats.counters.blocked_custom],
                      ['reverse_auth_hits', edgeStats.counters.reverse_auth_hits],
                      ['rrl_drops', edgeStats.counters.rrl_drops],
                      ['rrl_slips', edgeStats.counters.rrl_slips],
                      ['refused_count', edgeStats.counters.refused_count],
                      ['servfail_count', edgeStats.counters.servfail_count],
                      ['dropped_events', edgeStats.counters.dropped_events],
                    ] as const
                  ).map(([k, v]) => (
                    <div
                      key={k}
                      className="flex items-center justify-between rounded-[11px] border px-4 py-2.5"
                      style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)' }}
                    >
                      <span className="font-normal" style={{ color: 'var(--text-secondary)' }}>
                        {k}
                      </span>
                      <span className="font-semibold">{v.toLocaleString()}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="p-6 text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                {loadingTab ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
              </div>
            )}
          </section>

          {rrlPolicy && (
            <section
              className="rounded-[18px] border p-6"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div className="mb-4 flex items-center justify-between">
                <span className="text-[15px] font-semibold tracking-[-0.015em]">
                  {translate(lang, 'node.rrlPolicyTitle')}
                </span>
                <StatusBadge variant={rrlPolicy.enabled ? 'ok' : 'neutral'}>
                  {translate(lang, rrlPolicy.enabled ? 'node.enabled' : 'node.disabled')}
                </StatusBadge>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 text-[13px] font-mono-tabular">
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>per_ip_qps: </span>
                  <span className="font-semibold">{rrlPolicy.per_ip_qps}</span>
                </div>
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>per_prefix_qps: </span>
                  <span className="font-semibold">{rrlPolicy.per_prefix_qps}</span>
                </div>
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>burst: </span>
                  <span className="font-semibold">{rrlPolicy.burst}</span>
                </div>
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>slip_ratio: </span>
                  <span className="font-semibold">{rrlPolicy.slip_ratio}</span>
                </div>
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>ipv4_prefix: </span>
                  <span className="font-semibold">/{rrlPolicy.ipv4_prefix_len}</span>
                </div>
                <div>
                  <span className="font-normal" style={{ color: 'var(--text-muted)' }}>ipv6_prefix: </span>
                  <span className="font-semibold">/{rrlPolicy.ipv6_prefix_len}</span>
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {/* Tab 3: Unbound Resolver & 50-Version Snapshots */}
      {tab === 'unbound' && (
        <div className="space-y-6">
          {/* Config Form & Flush */}
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2">
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'node.unboundConfigTitle')}
                </span>
                <HelpTip lang={lang} text={translate(lang, 'help.unboundSnapshots')} />
              </div>

              {canMutate && (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={ubFlushZone}
                    onChange={(e) => setUbFlushZone(e.target.value)}
                    placeholder={translate(lang, 'node.unboundFlushZonePlaceholder')}
                    className="w-48 rounded-[8px] border px-3 py-1.5 text-[13px] font-normal font-mono-tabular outline-none"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <button
                    type="button"
                    disabled={actionBusy !== null}
                    onClick={() => void handleUnboundFlush()}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3.5 py-1.5 text-[13px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--border)',
                      color: 'var(--warn)',
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>{translate(lang, 'node.unboundFlush')}</span>
                  </button>
                </div>
              )}
            </div>

            <form onSubmit={handleUnboundApply} className="p-6 space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-5 gap-4 text-[13px]">
                <label className="space-y-1.5">
                  <span className="block font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundThreads')}
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    disabled={!canMutate}
                    value={ubConfig.num_threads}
                    onChange={(e) => setUbConfig({ ...ubConfig, num_threads: Number(e.target.value) || 1 })}
                    className="w-full rounded-[8px] border px-3 py-2 font-normal font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </label>
                <label className="space-y-1.5">
                  <span className="block font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundMsgCache')}
                  </span>
                  <input
                    type="number"
                    min={16}
                    disabled={!canMutate}
                    value={ubConfig.msg_cache_size_mb}
                    onChange={(e) => setUbConfig({ ...ubConfig, msg_cache_size_mb: Number(e.target.value) || 16 })}
                    className="w-full rounded-[8px] border px-3 py-2 font-normal font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </label>
                <label className="space-y-1.5">
                  <span className="block font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundRrsetCache')}
                  </span>
                  <input
                    type="number"
                    min={32}
                    disabled={!canMutate}
                    value={ubConfig.rrset_cache_size_mb}
                    onChange={(e) => setUbConfig({ ...ubConfig, rrset_cache_size_mb: Number(e.target.value) || 32 })}
                    className="w-full rounded-[8px] border px-3 py-2 font-normal font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </label>
                <label className="space-y-1.5">
                  <span className="block font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundOutgoing')}
                  </span>
                  <input
                    type="number"
                    min={256}
                    disabled={!canMutate}
                    value={ubConfig.outgoing_range}
                    onChange={(e) => setUbConfig({ ...ubConfig, outgoing_range: Number(e.target.value) || 1024 })}
                    className="w-full rounded-[8px] border px-3 py-2 font-normal font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </label>
                <label className="space-y-1.5">
                  <span className="block font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'node.unboundServeExpiredTtl')}
                  </span>
                  <input
                    type="number"
                    min={0}
                    disabled={!canMutate}
                    value={ubConfig.serve_expired_ttl}
                    onChange={(e) => setUbConfig({ ...ubConfig, serve_expired_ttl: Number(e.target.value) || 0 })}
                    className="w-full rounded-[8px] border px-3 py-2 font-normal font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-5 text-[13px] font-normal">
                {(
                  [
                    ['so_reuseport', 'node.unboundReuseport'],
                    ['prefetch', 'node.unboundPrefetch'],
                    ['prefetch_key', 'node.unboundPrefetchKey'],
                    ['qname_minimisation', 'node.unboundQnameMin'],
                    ['serve_expired', 'node.unboundServeExpired'],
                  ] as const
                ).map(([field, labelKey]) => (
                  <label key={field} className="inline-flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      disabled={!canMutate}
                      checked={ubConfig[field]}
                      onChange={(e) => setUbConfig({ ...ubConfig, [field]: e.target.checked })}
                      className="accent-[#0066cc]"
                    />
                    <span>{translate(lang, labelKey)}</span>
                  </label>
                ))}
                <span className="text-[12px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  listen: {ubConfig.listen_addr} · control: {ubConfig.control_addr}
                </span>
              </div>

              {canMutate && (
                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <input
                    type="text"
                    value={ubNote}
                    onChange={(e) => setUbNote(e.target.value)}
                    placeholder={translate(lang, 'node.unboundNotePlaceholder')}
                    className="min-w-[220px] flex-1 rounded-[8px] border px-3.5 py-2 text-[14px] font-normal outline-none"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <button
                    type="submit"
                    disabled={actionBusy !== null}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                  >
                    <CheckCircle2 className="h-4 w-4" />
                    <span>{translate(lang, 'node.unboundApply')}</span>
                  </button>
                </div>
              )}
            </form>
          </section>

          {/* 50-Version Snapshots Table */}
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="border-b px-6 py-4 text-[15px] font-semibold tracking-[-0.015em]"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              {translate(lang, 'node.unboundSnapshotsTitle')} ({snapshots.length}/50)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13px] font-mono-tabular">
                <thead>
                  <tr
                    className="border-b text-[11px] uppercase tracking-[0.02em]"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-5 py-3 font-semibold">ID</th>
                    <th className="px-4 py-3 font-semibold">Created</th>
                    <th className="px-4 py-3 font-semibold">Actor</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'node.unboundNote')}</th>
                    <th className="px-5 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--divider-soft)' }}>
                  {snapshots.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-6 py-8 text-center font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    snapshots.map((snap, idx) => {
                      const isExpanded = expandedSnapId === snap.id;
                      return (
                        <tr key={snap.id} style={{ borderColor: 'var(--divider-soft)' }}>
                          <td className="px-5 py-3.5 align-top font-normal">
                            <span>{snap.id}</span>
                            {idx === 0 && (
                              <StatusBadge variant="ok" className="ml-2">
                                {translate(lang, 'node.latestBadge')}
                              </StatusBadge>
                            )}
                            {isExpanded && (
                              <pre
                                className="mt-3 max-h-56 overflow-auto rounded-[11px] border p-3 text-[11.5px]"
                                style={{
                                  backgroundColor: 'var(--bg-inset)',
                                  borderColor: 'var(--border)',
                                  color: 'var(--text-secondary)',
                                }}
                              >
                                {snap.config_text}
                              </pre>
                            )}
                          </td>
                          <td className="px-4 py-3.5 align-top whitespace-nowrap font-normal" style={{ color: 'var(--text-secondary)' }}>
                            {formatDateTime(snap.created_at)}
                          </td>
                          <td className="px-4 py-3.5 align-top font-normal">{snap.created_by}</td>
                          <td className="px-4 py-3.5 align-top font-normal">{snap.note || '-'}</td>
                          <td className="px-5 py-3.5 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => setExpandedSnapId(isExpanded ? null : snap.id)}
                                className="apple-pressable rounded-[11px] border px-3 py-1.5 text-[12px] font-normal cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--bg-surface-2)',
                                  borderColor: 'var(--border)',
                                  color: 'var(--text-secondary)',
                                }}
                              >
                                {translate(lang, 'node.unboundShowConfig')}
                              </button>
                              {canMutate && (
                                <button
                                  type="button"
                                  disabled={actionBusy !== null}
                                  onClick={() => void handleUnboundRollback(snap.id)}
                                  className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal disabled:opacity-50 cursor-pointer"
                                  style={{
                                    backgroundColor: 'var(--bg-surface-2)',
                                    borderColor: 'var(--border)',
                                    color: 'var(--warn)',
                                  }}
                                >
                                  <RotateCcw className="h-3 w-3" />
                                  <span>{translate(lang, 'node.unboundRollback')}</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Tab 4: Komdigi Sync */}
      {tab === 'komdigi' && (
        <section
          className="overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex items-center gap-2">
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'node.komdigiTitle')}
              </span>
              <HelpTip lang={lang} text={translate(lang, 'help.komdigiSync')} />
            </div>
            {canMutate && (
              <button
                type="button"
                disabled={actionBusy !== null}
                onClick={() => void handleKomdigiSync()}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <RefreshCw className={`h-4 w-4 ${actionBusy === 'komdigi-sync' ? 'animate-spin' : ''}`} />
                <span>{translate(lang, 'node.komdigiTrigger')}</span>
              </button>
            )}
          </div>

          {komdigiState ? (
            <div className="p-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-[13px] font-mono-tabular">
              {[
                [translate(lang, 'node.komdigiZone'), komdigiState.zone || '-'],
                [translate(lang, 'node.komdigiSerial'), String(komdigiState.soa_serial)],
                [translate(lang, 'node.rpzDomains'), komdigiState.domain_count.toLocaleString()],
                [translate(lang, 'node.komdigiMode'), komdigiState.last_sync_mode || '-'],
                [translate(lang, 'node.komdigiSource'), komdigiState.source_node_id || '-'],
                [translate(lang, 'node.komdigiLastSync'), formatDateTime(komdigiState.last_sync_at)],
                [translate(lang, 'node.komdigiSha'), komdigiState.bundle_sha256 || '-'],
                [translate(lang, 'node.komdigiError'), komdigiState.last_error || '-'],
              ].map(([lbl, val]) => (
                <div
                  key={lbl}
                  className="rounded-[11px] border p-4"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  <div className="text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                    {lbl}
                  </div>
                  <div className="mt-1 break-all font-semibold">{val}</div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-6 text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
              {loadingTab ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
            </div>
          )}
        </section>
      )}

      {/* Tab 5: Dig & Trace (4-Node) */}
      {tab === 'dig' && (
        <DigPanel
          lang={lang}
          mode="cluster"
          nodeId={nodeId}
          nodes={overview?.nodes.map((n) => ({ node_id: n.node_id, name: n.name }))}
          allowModeSwitch
        />
      )}

      {/* Tab 6: Logs & Sync Diff */}
      {tab === 'logs' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* Policy Diff */}
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[15px] font-semibold tracking-[-0.015em]">
                {translate(lang, 'overview.diffModalTitle')}
              </span>
              {policyDiff && (
                <StatusBadge variant={variantForStatus(policyDiff.sync_status)} dot>
                  v{policyDiff.applied_version} / v{policyDiff.target_version}
                </StatusBadge>
              )}
            </div>
            <div className="p-6 space-y-3">
              {policyDiff ? (
                policyDiff.policies.map((pol) => {
                  const isExp = expandedPolicyKey === pol.key;
                  return (
                    <div
                      key={pol.key}
                      className="overflow-hidden rounded-[11px] border"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <button
                        type="button"
                        onClick={() => setExpandedPolicyKey(isExp ? null : pol.key)}
                        className="flex w-full items-center justify-between px-4 py-2.5 text-left text-[13px] font-mono-tabular cursor-pointer"
                      >
                        <span className="font-semibold">{pol.key}</span>
                        <StatusBadge variant={pol.version > policyDiff.applied_version ? 'warn' : 'neutral'}>
                          v{pol.version}
                        </StatusBadge>
                      </button>
                      {isExp && (
                        <pre
                          className="m-0 max-h-48 overflow-auto border-t p-3.5 text-[12px] font-mono-tabular"
                          style={{
                            backgroundColor: 'var(--bg-inset)',
                            borderColor: 'var(--divider-soft)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          {formatJsonPretty(pol.payload_json)}
                        </pre>
                      )}
                    </div>
                  );
                })
              ) : (
                <div className="text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.noData')}
                </div>
              )}
            </div>
          </section>

          {/* Audit Logs */}
          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2">
                <History className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                <span className="text-[15px] font-semibold tracking-[-0.015em]">
                  {translate(lang, 'overview.auditTitle')}
                </span>
              </div>
              <div
                className="inline-flex rounded-full border p-1 text-[12px]"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)' }}
              >
                <button
                  type="button"
                  onClick={() => setAuditNodeOnly(true)}
                  className="apple-pressable rounded-full px-3 py-1 cursor-pointer"
                  style={{
                    backgroundColor: auditNodeOnly ? 'var(--bg-surface)' : 'transparent',
                    color: auditNodeOnly ? 'var(--accent)' : 'var(--text-secondary)',
                    fontWeight: auditNodeOnly ? 600 : 400,
                  }}
                >
                  {translate(lang, 'node.auditNodeOnly')}
                </button>
                <button
                  type="button"
                  onClick={() => setAuditNodeOnly(false)}
                  className="apple-pressable rounded-full px-3 py-1 cursor-pointer"
                  style={{
                    backgroundColor: !auditNodeOnly ? 'var(--bg-surface)' : 'transparent',
                    color: !auditNodeOnly ? 'var(--accent)' : 'var(--text-secondary)',
                    fontWeight: !auditNodeOnly ? 600 : 400,
                  }}
                >
                  {translate(lang, 'node.auditAllCluster')}
                </button>
              </div>
            </div>
            <div
              className="max-h-96 overflow-y-auto divide-y p-6 text-[12px] font-mono-tabular"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              {filteredAuditLogs.length === 0 ? (
                <div className="py-8 text-center font-normal" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.noData')}
                </div>
              ) : (
                filteredAuditLogs.map((log) => (
                  <div key={log.id} className="py-3 first:pt-0 last:pb-0 space-y-1" style={{ borderColor: 'var(--divider-soft)' }}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold" style={{ color: 'var(--accent)' }}>
                        {log.action}
                      </span>
                      <span className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {formatDateTime(log.ts)}
                      </span>
                    </div>
                    <div className="text-[11px] font-normal" style={{ color: 'var(--text-secondary)' }}>
                      {log.actor} ({log.actor_role}) · node: {log.node_id} · target: {log.target || '-'}
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
