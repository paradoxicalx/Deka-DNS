import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import type {
  AuditLog,
  AuthMeResponse,
  ClusterOverview as ClusterOverviewType,
  ClusterSyncAllResponse,
  EdgeStatsResponse,
  LocalMetricsResponse,
  Peer,
  PolicyDiff,
  SyncNodeResult,
} from '../lib/types';
import { DigPanel } from '../components/DigPanel';
import { HelpTip } from '../components/HelpTip';
import { MetricsChart } from '../components/MetricsChart';
import type { Theme } from '../components/Shell';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';

interface ClusterOverviewProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  overview: ClusterOverviewType | null;
  peers: Peer[];
  firingAlertsCount: number;
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onRefreshCluster: () => Promise<void>;
}

function formatJsonPretty(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function ClusterOverview({
  lang,
  theme,
  user,
  overview,
  peers,
  firingAlertsCount,
  onNavigate,
  onRefreshCluster,
}: ClusterOverviewProps) {
  const canMutate = user.role !== 'viewer';

  const [metricsByNode, setMetricsByNode] = useState<Record<string, LocalMetricsResponse>>({});
  const [edgeStatsByNode, setEdgeStatsByNode] = useState<Record<string, EdgeStatsResponse>>({});
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loadingDetails, setLoadingDetails] = useState(false);

  const [syncAllBusy, setSyncAllBusy] = useState(false);
  const [syncAllRes, setSyncAllRes] = useState<ClusterSyncAllResponse | null>(null);
  const [syncAllErr, setSyncAllErr] = useState<string | null>(null);

  const [syncingNodeId, setSyncingNodeId] = useState<string | null>(null);
  const [nodeSyncMsg, setNodeSyncMsg] = useState<SyncNodeResult | null>(null);
  const [nodeSyncErr, setNodeSyncErr] = useState<string | null>(null);

  const [diffModalNodeId, setDiffModalNodeId] = useState<string | null>(null);
  const [diffData, setDiffData] = useState<PolicyDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffErr, setDiffErr] = useState<string | null>(null);
  const [expandedPolicyKey, setExpandedPolicyKey] = useState<string | null>(null);

  const loadClusterTelemetry = useCallback(async () => {
    const onlineNodes = overview?.nodes ?? [];
    setLoadingDetails(true);
    try {
      const [metricsSettled, statsSettled, auditSettled] = await Promise.all([
        Promise.allSettled(
          onlineNodes.map(async (n) => {
            const res = await api.nodeMetrics(n.node_id, { resolution: 'raw', limit: 60 });
            return [n.node_id, res] as const;
          }),
        ),
        Promise.allSettled(
          onlineNodes.map(async (n) => {
            const res = await api.nodeEdgeStats(n.node_id);
            return [n.node_id, res] as const;
          }),
        ),
        api.listAuditLogs(10).catch(() => [] as AuditLog[]),
      ]);

      const nextMetrics: Record<string, LocalMetricsResponse> = {};
      for (const item of metricsSettled) {
        if (item.status === 'fulfilled') {
          nextMetrics[item.value[0]] = item.value[1];
        }
      }
      setMetricsByNode(nextMetrics);

      const nextStats: Record<string, EdgeStatsResponse> = {};
      for (const item of statsSettled) {
        if (item.status === 'fulfilled') {
          nextStats[item.value[0]] = item.value[1];
        }
      }
      setEdgeStatsByNode(nextStats);
      setAuditLogs(auditSettled);
    } finally {
      setLoadingDetails(false);
    }
  }, [overview]);

  useEffect(() => {
    void loadClusterTelemetry();
  }, [loadClusterTelemetry]);

  const kpis = useMemo(() => {
    const onlineNodes = overview?.nodes ?? [];
    let totalQps = 0;
    let l1Sum = 0;
    let l1Count = 0;
    let ubSum = 0;
    let ubCount = 0;
    let latencySum = 0;
    let latencyCount = 0;

    for (const n of onlineNodes) {
      const m = metricsByNode[n.node_id];
      const latest = m?.latest?.metrics ?? (m?.raw.length ? m.raw[m.raw.length - 1] : undefined);
      if (latest) {
        totalQps += latest.qps;
        l1Sum += latest.l1_hit_ratio;
        l1Count += 1;
        ubSum += latest.unbound_hit_ratio;
        ubCount += 1;
        latencySum += latest.avg_latency_ms;
        latencyCount += 1;
      }
    }

    let blockedTotal = 0;
    let maxRpzDomains = 0;
    for (const st of Object.values(edgeStatsByNode)) {
      blockedTotal += st.counters.blocked_komdigi + st.counters.blocked_custom;
      if (st.rpz_domain_count > maxRpzDomains) {
        maxRpzDomains = st.rpz_domain_count;
      }
    }

    const pendingCount = onlineNodes.filter((n) => n.policy_sync_status === 'pending_sync').length;

    return {
      totalQps,
      avgLatencyMs: latencyCount > 0 ? latencySum / latencyCount : 0,
      avgL1Pct: l1Count > 0 ? (l1Sum / l1Count) * 100 : 0,
      avgUbPct: ubCount > 0 ? (ubSum / ubCount) * 100 : 0,
      blockedTotal,
      maxRpzDomains,
      pendingCount,
    };
  }, [edgeStatsByNode, metricsByNode, overview]);

  const { qpsLatencySeries, cacheHitSeries } = useMemo(() => {
    const bucketMap = new Map<
      number,
      { qps: number; latSum: number; l1Sum: number; ubSum: number; nodeCount: number }
    >();

    for (const m of Object.values(metricsByNode)) {
      const nodeBuckets = new Map<
        number,
        { qpsSum: number; latSum: number; l1Sum: number; ubSum: number; count: number }
      >();
      for (const pt of m.raw) {
        const bucket = Math.floor(pt.ts / 5) * 5;
        const cur = nodeBuckets.get(bucket) ?? { qpsSum: 0, latSum: 0, l1Sum: 0, ubSum: 0, count: 0 };
        cur.qpsSum += pt.qps;
        cur.latSum += pt.avg_latency_ms;
        cur.l1Sum += pt.l1_hit_ratio * 100;
        cur.ubSum += pt.unbound_hit_ratio * 100;
        cur.count += 1;
        nodeBuckets.set(bucket, cur);
      }

      for (const [bucket, nb] of nodeBuckets.entries()) {
        const cur = bucketMap.get(bucket) ?? { qps: 0, latSum: 0, l1Sum: 0, ubSum: 0, nodeCount: 0 };
        cur.qps += nb.qpsSum / nb.count;
        cur.latSum += nb.latSum / nb.count;
        cur.l1Sum += nb.l1Sum / nb.count;
        cur.ubSum += nb.ubSum / nb.count;
        cur.nodeCount += 1;
        bucketMap.set(bucket, cur);
      }
    }

    const sorted = Array.from(bucketMap.entries()).sort((a, b) => a[0] - b[0]);
    return {
      qpsLatencySeries:
        sorted.length === 0
          ? []
          : [
              {
                name: 'Cluster QPS',
                color: '#0066cc',
                area: true,
                yAxisIndex: 0,
                data: sorted.map(([ts, v]) => [ts, v.qps] as [number, number]),
              },
              {
                name: 'Avg Latency (ms)',
                color: '#a66200',
                yAxisIndex: 1,
                data: sorted.map(([ts, v]) => [ts, v.nodeCount > 0 ? v.latSum / v.nodeCount : 0] as [number, number]),
              },
            ],
      cacheHitSeries:
        sorted.length === 0
          ? []
          : [
              {
                name: 'L1 Edge Hit %',
                color: '#1b7f4b',
                area: true,
                data: sorted.map(([ts, v]) => [ts, v.nodeCount > 0 ? v.l1Sum / v.nodeCount : 0] as [number, number]),
              },
              {
                name: 'Unbound Hit %',
                color: '#2997ff',
                dashed: true,
                data: sorted.map(([ts, v]) => [ts, v.nodeCount > 0 ? v.ubSum / v.nodeCount : 0] as [number, number]),
              },
            ],
    };
  }, [metricsByNode]);

  const offlineNodes = useMemo(() => {
    const peerById = new Map(peers.map((p) => [p.node_id, p]));
    const byId = new Map<string, { node_id: string; name: string; role: string; advertise_addr: string; error: string }>();
    const onlineSet = new Set((overview?.nodes ?? []).map((n) => n.node_id));

    for (const u of overview?.unreachable ?? []) {
      const peer = peerById.get(u.node_id);
      byId.set(u.node_id, {
        node_id: u.node_id,
        name: u.name || peer?.name || u.node_id,
        role: peer?.role || '-',
        advertise_addr: u.advertise_addr || peer?.advertise_addr || '-',
        error: u.error,
      });
    }
    for (const p of peers) {
      if (!onlineSet.has(p.node_id) && !byId.has(p.node_id)) {
        byId.set(p.node_id, {
          node_id: p.node_id,
          name: p.name || p.node_id,
          role: p.role,
          advertise_addr: p.advertise_addr,
          error: translate(lang, 'status.offline'),
        });
      }
    }
    return Array.from(byId.values());
  }, [lang, overview, peers]);

  useEffect(() => {
    if (!diffModalNodeId) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setDiffModalNodeId(null);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [diffModalNodeId]);

  const handleSyncAllPending = async () => {
    if (!canMutate || syncAllBusy) return;
    setSyncAllBusy(true);
    setSyncAllErr(null);
    setSyncAllRes(null);
    try {
      const res = await api.clusterSyncAllPending();
      setSyncAllRes(res);
      await onRefreshCluster();
      await loadClusterTelemetry();
    } catch (err) {
      setSyncAllErr(err instanceof Error ? err.message : 'Sync All Pending failed');
    } finally {
      setSyncAllBusy(false);
    }
  };

  const handleSyncNode = async (nodeId: string) => {
    if (!canMutate || syncingNodeId) return;
    setSyncingNodeId(nodeId);
    setNodeSyncErr(null);
    setNodeSyncMsg(null);
    try {
      const res = await api.nodeSyncNow(nodeId);
      setNodeSyncMsg(res);
      await onRefreshCluster();
      await loadClusterTelemetry();
      if (diffModalNodeId === nodeId) {
        void openDiffModal(nodeId);
      }
    } catch (err) {
      setNodeSyncErr(err instanceof Error ? err.message : `Sync failed on ${nodeId}`);
    } finally {
      setSyncingNodeId(null);
    }
  };

  const openDiffModal = async (nodeId: string) => {
    setDiffModalNodeId(nodeId);
    setDiffLoading(true);
    setDiffErr(null);
    setDiffData(null);
    setExpandedPolicyKey(null);
    try {
      const res = await api.nodePolicyDiff(nodeId);
      setDiffData(res);
    } catch (err) {
      setDiffErr(err instanceof Error ? err.message : 'Failed to load policy diff');
    } finally {
      setDiffLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Hero KPI Surface — Apple Near-Black Tile */}
      <section
        className="rounded-[18px] p-6 sm:p-8"
        style={{ backgroundColor: 'var(--tile-dark)', color: 'var(--on-dark)' }}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <span
                className="text-[12px] font-normal font-mono-tabular tracking-[-0.01em]"
                style={{ color: 'var(--on-dark-muted)' }}
              >
                {overview?.cluster_id ?? '-'}
              </span>
              <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
            </div>
            <h1 className="m-0 font-display text-[34px] sm:text-[40px] font-semibold tracking-[-0.025em] leading-[1.1] text-white">
              {translate(lang, 'overview.title')}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('accessed-domains')}
              className="apple-pressable text-[14px] font-normal hover:underline cursor-pointer"
              style={{ color: 'var(--link-on-dark)' }}
            >
              {translate(lang, 'nav.accessedDomains')} ›
            </button>

            {canMutate ? (
              <button
                type="button"
                disabled={syncAllBusy || kpis.pendingCount === 0}
                onClick={() => void handleSyncAllPending()}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-45 cursor-pointer"
                style={{
                  backgroundColor: 'var(--accent)',
                  color: 'var(--on-accent)',
                }}
              >
                <RefreshCw className={`h-4 w-4 ${syncAllBusy ? 'animate-spin' : ''}`} />
                <span>{translate(lang, 'shell.syncAllPending')}</span>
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

        {/* 4 Tabular KPI Metrics */}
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
            <div className="font-display text-[32px] sm:text-[38px] font-semibold leading-[1.1] tracking-[-0.03em] tabular-nums text-white">
              {kpis.totalQps.toFixed(1)}
            </div>
            <div className="text-[12.5px] font-normal tabular-nums" style={{ color: 'var(--on-dark-muted)' }}>
              {translate(lang, 'overview.kpiQpsSub')} · {kpis.avgLatencyMs.toFixed(2)} ms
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
              <span className="font-display text-[32px] sm:text-[38px] font-semibold leading-[1.1] tracking-[-0.03em] tabular-nums text-white">
                {kpis.avgL1Pct.toFixed(1)}%
              </span>
              <span className="text-[13px] font-normal tabular-nums" style={{ color: 'var(--on-dark-muted)' }}>
                L1 / {kpis.avgUbPct.toFixed(1)}% Unbound
              </span>
            </div>
            <div className="text-[12.5px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
              {translate(lang, 'overview.kpiCacheHitSub')}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'overview.kpiBlocked')}
              </span>
              <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: '#ff453a' }} />
            </div>
            <div className="font-display text-[32px] sm:text-[38px] font-semibold leading-[1.1] tracking-[-0.03em] tabular-nums text-white">
              {kpis.blockedTotal.toLocaleString()}
            </div>
            <div className="text-[12.5px] font-normal tabular-nums" style={{ color: 'var(--on-dark-muted)' }}>
              {translate(lang, 'overview.kpiBlockedSub')} · {kpis.maxRpzDomains.toLocaleString()} RPZ
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-normal" style={{ color: 'var(--on-dark-muted)' }}>
                {translate(lang, 'overview.kpiNodes')}
              </span>
              <Server className="h-4 w-4 shrink-0" style={{ color: 'var(--link-on-dark)' }} />
            </div>
            <div className="font-display text-[32px] sm:text-[38px] font-semibold leading-[1.1] tracking-[-0.03em] tabular-nums text-white">
              {overview ? `${overview.online_nodes} / ${overview.total_nodes}` : '-'}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[12.5px] font-normal tabular-nums">
              <span style={{ color: kpis.pendingCount > 0 ? '#ff9f0a' : '#30d158' }}>
                {kpis.pendingCount} {translate(lang, 'shell.pendingSync')}
              </span>
              <span style={{ color: 'var(--on-dark-muted)' }}>·</span>
              <button
                type="button"
                onClick={() => onNavigate('alert-rules')}
                className="hover:underline cursor-pointer"
                style={{ color: firingAlertsCount > 0 ? '#ff453a' : 'var(--link-on-dark)' }}
              >
                {firingAlertsCount} {translate(lang, 'shell.alerts')}
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Pending Sync Warning Banner */}
      {kpis.pendingCount > 0 && (
        <div
          className="flex flex-wrap items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px]"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--warn) 38%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                {translate(lang, 'overview.pendingBannerTitle')} ({kpis.pendingCount})
              </div>
              <div className="text-[13px] font-normal" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'overview.pendingBannerDesc')}
              </div>
            </div>
          </div>
          <HelpTip lang={lang} text={translate(lang, 'help.pendingSync')} align="right" />
        </div>
      )}

      {/* Feedback Banners */}
      {syncAllRes && (() => {
        const failedSynced = syncAllRes.synced.filter((s) => s.status === 'failed');
        const okSyncedCount = syncAllRes.synced.length - failedSynced.length;
        const hasFailures = failedSynced.length > 0;
        return (
          <div
            className="flex flex-wrap items-start justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px] tabular-nums"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: hasFailures
                ? 'color-mix(in srgb, var(--warn) 38%, transparent)'
                : 'color-mix(in srgb, var(--ok) 35%, transparent)',
              color: hasFailures ? 'var(--warn)' : 'var(--ok)',
            }}
          >
            <div className="space-y-1">
              <div>
                {translate(lang, 'overview.syncAllSuccess')} (v{syncAllRes.target_version}):{' '}
                {translate(lang, 'overview.syncedLabel')}={okSyncedCount},{' '}
                {translate(lang, 'overview.failedLabel')}={failedSynced.length},{' '}
                {translate(lang, 'overview.skippedLabel')}={syncAllRes.skipped.length},{' '}
                {translate(lang, 'overview.unreachableLabel')}={syncAllRes.unreachable.length}
              </div>
              {failedSynced.length > 0 && (
                <div className="text-[12px]" style={{ color: 'var(--danger)' }}>
                  {failedSynced.map((f) => `${f.node_id}: ${f.error || 'failed'}`).join(' · ')}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => setSyncAllRes(null)}
              aria-label={translate(lang, 'common.close')}
              className="apple-pressable rounded-full p-1 cursor-pointer"
              style={{ color: 'var(--text-muted)' }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        );
      })()}

      {nodeSyncMsg && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-mono-tabular"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--ok) 35%, transparent)',
            color: 'var(--ok)',
          }}
        >
          <span>
            {nodeSyncMsg.node_id}: {nodeSyncMsg.status} → v{nodeSyncMsg.applied_version} (RPZ{' '}
            {nodeSyncMsg.rpz_domain_count.toLocaleString()} domains, {nodeSyncMsg.reload_ms} ms)
          </span>
          <button
            type="button"
            onClick={() => setNodeSyncMsg(null)}
            aria-label={translate(lang, 'common.close')}
            className="apple-pressable rounded-full p-1 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {(syncAllErr || nodeSyncErr) && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-mono-tabular"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <span>{syncAllErr || nodeSyncErr}</span>
          <button
            type="button"
            onClick={() => {
              setSyncAllErr(null);
              setNodeSyncErr(null);
            }}
            aria-label={translate(lang, 'common.close')}
            className="apple-pressable rounded-full p-1 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* ECharts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <MetricsChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'overview.chartQpsTitle')}
          series={qpsLatencySeries}
          yAxes={[{ min: 0 }, { min: 0, unit: 'ms' }]}
          loading={loadingDetails}
        />
        <MetricsChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'overview.chartCacheTitle')}
          series={cacheHitSeries}
          yAxes={[{ min: 0, max: 100, unit: '%' }]}
          loading={loadingDetails}
        />
      </div>

      {/* Cluster Nodes Table */}
      <section
        className="overflow-hidden rounded-[18px] border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-6 py-4"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
        >
          <span className="text-[17px] font-semibold tracking-[-0.02em]">
            {translate(lang, 'overview.nodesTableTitle')}
          </span>
          <span className="text-[12.5px] font-normal tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {overview
              ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'shell.online')}`
              : translate(lang, 'common.loading')}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13px]">
            <thead>
              <tr
                className="border-b text-[11px] uppercase tracking-[0.02em]"
                style={{
                  backgroundColor: 'var(--bg-surface-2)',
                  borderColor: 'var(--divider-soft)',
                  color: 'var(--text-muted)',
                }}
              >
                <th className="px-4 py-3 font-semibold">{translate(lang, 'overview.colNode')}</th>
                <th className="px-3 py-3 font-semibold">{translate(lang, 'overview.colRole')}</th>
                <th className="px-3 py-3 font-semibold">{translate(lang, 'overview.colAddr')}</th>
                <th className="px-3 py-3 font-semibold">{translate(lang, 'overview.colStatus')}</th>
                <th className="px-3 py-3 font-semibold text-right">{translate(lang, 'overview.colQps')}</th>
                <th className="px-3 py-3 font-semibold text-right">{translate(lang, 'overview.colL1Hit')}</th>
                <th className="px-3 py-3 font-semibold text-right">{translate(lang, 'overview.colBlocked')}</th>
                <th className="px-3 py-3 font-semibold whitespace-nowrap">{translate(lang, 'overview.colPolicyVer')}</th>
                <th className="px-3 py-3 font-semibold">{translate(lang, 'overview.colSyncStatus')}</th>
                <th className="px-4 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y tabular-nums" style={{ borderColor: 'var(--divider-soft)' }}>
              {(overview?.nodes ?? []).map((node) => {
                const m = metricsByNode[node.node_id];
                const latest = m?.latest?.metrics ?? (m?.raw.length ? m.raw[m.raw.length - 1] : undefined);
                const estats = edgeStatsByNode[node.node_id];
                const blocked = estats
                  ? estats.counters.blocked_komdigi + estats.counters.blocked_custom
                  : undefined;
                const isPending = node.policy_sync_status === 'pending_sync';

                return (
                  <tr
                    key={node.node_id}
                    className="transition-colors hover:bg-[var(--bg-surface-hover)]"
                    style={{ borderColor: 'var(--divider-soft)' }}
                  >
                    <td className="px-4 py-3.5 font-semibold whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onNavigate('node-detail', node.node_id)}
                        className="apple-pressable inline-flex items-center gap-2 text-left hover:underline cursor-pointer"
                        style={{ color: 'var(--accent)' }}
                      >
                        <Server className="h-3.5 w-3.5 shrink-0" />
                        <span>{node.name || node.node_id}</span>
                      </button>
                    </td>
                    <td className="px-3 py-3.5 font-normal font-mono-tabular text-[12px] whitespace-nowrap">{node.role}</td>
                    <td className="px-3 py-3.5 font-normal font-mono-tabular text-[12.5px] whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                      {node.advertise_addr}
                    </td>
                    <td className="px-3 py-3.5 whitespace-nowrap">
                      <StatusBadge variant="ok" dot>
                        {translate(lang, 'status.online')}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-3.5 text-right font-normal whitespace-nowrap">
                      {latest ? latest.qps.toFixed(1) : '-'}
                    </td>
                    <td className="px-3 py-3.5 text-right font-normal whitespace-nowrap">
                      {latest ? `${(latest.l1_hit_ratio * 100).toFixed(1)}%` : '-'}
                    </td>
                    <td className="px-3 py-3.5 text-right font-normal whitespace-nowrap">
                      {blocked !== undefined ? blocked.toLocaleString() : '-'}
                    </td>
                    <td className="px-3 py-3.5 font-normal whitespace-nowrap">
                      v{node.applied_policy_version} / v{node.target_policy_version}
                    </td>
                    <td className="px-3 py-3.5 whitespace-nowrap">
                      <StatusBadge variant={variantForStatus(node.policy_sync_status)} dot>
                        {isPending
                          ? translate(lang, 'status.pending_sync')
                          : translate(lang, 'status.in_sync')}
                      </StatusBadge>
                    </td>
                    <td className="px-4 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void openDiffModal(node.node_id)}
                          className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal cursor-pointer"
                          style={{
                            backgroundColor: 'var(--bg-surface-2)',
                            borderColor: 'var(--border)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          <Eye className="h-3.5 w-3.5" />
                          <span>{translate(lang, 'overview.viewDiff')}</span>
                        </button>
                        {canMutate && (
                          <button
                            type="button"
                            disabled={syncingNodeId !== null}
                            onClick={() => void handleSyncNode(node.node_id)}
                            className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-normal disabled:opacity-50 cursor-pointer"
                            style={
                              isPending
                                ? {
                                    backgroundColor: 'var(--accent)',
                                    color: 'var(--on-accent)',
                                  }
                                : {
                                    backgroundColor: 'var(--bg-surface)',
                                    border: '1px solid var(--accent)',
                                    color: 'var(--accent)',
                                  }
                            }
                          >
                            <Play className="h-3 w-3" />
                            <span>{translate(lang, 'shell.syncNow')}</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}

              {offlineNodes.map((u) => (
                <tr key={u.node_id} style={{ borderColor: 'var(--divider-soft)' }}>
                  <td className="px-5 py-3.5 font-semibold">
                    <button
                      type="button"
                      onClick={() => onNavigate('node-detail', u.node_id)}
                      className="apple-pressable inline-flex items-center gap-2 text-left hover:underline cursor-pointer"
                      style={{ color: 'var(--text-secondary)' }}
                    >
                      <Server className="h-3.5 w-3.5 shrink-0" />
                      <span>{u.name}</span>
                    </button>
                  </td>
                  <td className="px-4 py-3.5 font-normal">{u.role}</td>
                  <td className="px-4 py-3.5 font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {u.advertise_addr}
                  </td>
                  <td className="px-4 py-3.5">
                    <StatusBadge variant="danger" dot>
                      {translate(lang, 'status.offline')}
                    </StatusBadge>
                  </td>
                  <td className="px-4 py-3.5 text-right">-</td>
                  <td className="px-4 py-3.5 text-right">-</td>
                  <td className="px-4 py-3.5 text-right">-</td>
                  <td className="px-4 py-3.5">-</td>
                  <td className="px-5 py-3.5 text-[12px] font-normal" style={{ color: 'var(--danger)' }} colSpan={2}>
                    {u.error}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 4-Node Dig & Recent Audit */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2">
          <DigPanel
            lang={lang}
            mode="cluster"
            nodes={overview?.nodes.map((n) => ({ node_id: n.node_id, name: n.name }))}
            compact
          />
        </div>

        <section
          className="overflow-hidden rounded-[18px] border flex flex-col"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex items-center justify-between border-b px-6 py-4"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
          >
            <span className="text-[15px] font-semibold tracking-[-0.015em]">
              {translate(lang, 'overview.auditTitle')}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('users-audit')}
              className="apple-pressable text-[13px] font-normal hover:underline cursor-pointer"
              style={{ color: 'var(--accent)' }}
            >
              {translate(lang, 'nav.usersAudit')}
            </button>
          </div>
          <div
            className="flex-1 overflow-y-auto divide-y p-6 text-[12px] font-mono-tabular"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            {auditLogs.length === 0 ? (
              <div className="py-8 text-center font-normal" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'common.noData')}
              </div>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} className="py-3 first:pt-0 last:pb-0 space-y-1" style={{ borderColor: 'var(--divider-soft)' }}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold truncate" style={{ color: 'var(--accent)' }}>
                      {log.action}
                    </span>
                    <span className="text-[11px] font-normal shrink-0" style={{ color: 'var(--text-muted)' }}>
                      {new Date(log.ts * 1000).toLocaleTimeString([], { hour12: false })}
                    </span>
                  </div>
                  <div className="truncate text-[11px] font-normal" style={{ color: 'var(--text-secondary)' }}>
                    {log.actor} · {log.node_id} · {log.target || '-'}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Policy Diff Modal */}
      {diffModalNodeId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-sm"
            onClick={() => setDiffModalNodeId(null)}
          />
          <div
            role="dialog"
            aria-label={translate(lang, 'overview.diffModalTitle')}
            className="relative z-10 flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2.5">
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'overview.diffModalTitle')}
                </span>
                <span className="text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--accent)' }}>
                  {diffModalNodeId}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setDiffModalNodeId(null)}
                aria-label={translate(lang, 'common.close')}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5">
              {diffLoading && (
                <div className="text-[13px] font-normal font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.loading')}
                </div>
              )}

              {diffErr && (
                <div
                  className="rounded-[11px] border px-4 py-3 text-[13px] font-normal font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  {diffErr}
                </div>
              )}

              {diffData && (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.appliedVer')}
                      </div>
                      <div className="mt-1 font-display text-[19px] font-semibold tabular-nums">
                        v{diffData.applied_version}
                      </div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.targetVer')}
                      </div>
                      <div className="mt-1 font-display text-[19px] font-semibold tabular-nums">
                        v{diffData.target_version}
                      </div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.colSyncStatus')}
                      </div>
                      <div className="mt-1.5">
                        <StatusBadge variant={variantForStatus(diffData.sync_status)} dot>
                          {diffData.sync_status === 'pending_sync'
                            ? translate(lang, 'status.pending_sync')
                            : translate(lang, 'status.in_sync')}
                        </StatusBadge>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    <div className="text-[14px] font-semibold">
                      {translate(lang, 'overview.policiesCount')} ({diffData.policies.length})
                    </div>
                    {diffData.policies.map((pol) => {
                      const isExpanded = expandedPolicyKey === pol.key;
                      const isNewerThanApplied = pol.version > diffData.applied_version;
                      return (
                        <div
                          key={pol.key}
                          className="overflow-hidden rounded-[11px] border"
                          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                        >
                          <button
                            type="button"
                            onClick={() => setExpandedPolicyKey(isExpanded ? null : pol.key)}
                            className="flex w-full items-center justify-between gap-2 px-4 py-2.5 text-left text-[13px] font-mono-tabular cursor-pointer"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="font-semibold truncate">{pol.key}</span>
                              {isNewerThanApplied ? (
                                <StatusBadge variant="warn">v{pol.version}</StatusBadge>
                              ) : (
                                <StatusBadge variant="neutral">v{pol.version}</StatusBadge>
                              )}
                            </div>
                            <span className="text-[11px] font-normal shrink-0" style={{ color: 'var(--text-muted)' }}>
                              {pol.updated_by || '-'}
                            </span>
                          </button>
                          {isExpanded && (
                            <pre
                              className="m-0 max-h-56 overflow-auto border-t p-3.5 text-[12px] font-mono-tabular"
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
                    })}
                  </div>
                </>
              )}
            </div>

            <div
              className="flex items-center justify-end gap-3 border-t px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <button
                type="button"
                onClick={() => setDiffModalNodeId(null)}
                className="apple-pressable rounded-[11px] border px-4 py-2 text-[14px] font-normal cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface-2)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                {translate(lang, 'common.close')}
              </button>
              {canMutate && (
                <button
                  type="button"
                  disabled={syncingNodeId !== null}
                  onClick={() => void handleSyncNode(diffModalNodeId)}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'shell.syncNow')}</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
