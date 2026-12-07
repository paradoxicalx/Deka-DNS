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
                color: '#06b6d4',
                area: true,
                yAxisIndex: 0,
                data: sorted.map(([ts, v]) => [ts, v.qps] as [number, number]),
              },
              {
                name: 'Avg Latency (ms)',
                color: '#f59e0b',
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
                color: '#10b981',
                area: true,
                data: sorted.map(([ts, v]) => [ts, v.nodeCount > 0 ? v.l1Sum / v.nodeCount : 0] as [number, number]),
              },
              {
                name: 'Unbound Hit %',
                color: '#38bdf8',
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
    <div className="space-y-3">
      {/* Page Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-2">
          <h1 className="m-0 text-sm font-bold">{translate(lang, 'overview.title')}</h1>
          <span className="text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
            {overview?.cluster_id ?? '-'}
          </span>
          <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canMutate ? (
            <button
              type="button"
              disabled={syncAllBusy || kpis.pendingCount === 0}
              onClick={() => void handleSyncAllPending()}
              className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold transition-opacity disabled:opacity-45 cursor-pointer"
              style={{
                backgroundColor: kpis.pendingCount > 0 ? 'var(--warn)' : 'var(--bg-surface-2)',
                color: kpis.pendingCount > 0 ? '#04111a' : 'var(--text-secondary)',
                border: kpis.pendingCount > 0 ? 'none' : '1px solid var(--border)',
              }}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${syncAllBusy ? 'animate-spin' : ''}`} />
              <span>{translate(lang, 'shell.syncAllPending')}</span>
            </button>
          ) : (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
        </div>
      </div>

      {/* Pending Sync Warning Banner */}
      {kpis.pendingCount > 0 && (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs"
          style={{
            backgroundColor: 'var(--warn-soft)',
            borderColor: 'color-mix(in srgb, var(--warn) 40%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-semibold">
                {translate(lang, 'overview.pendingBannerTitle')} ({kpis.pendingCount})
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--text-primary)' }}>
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
            className="flex flex-wrap items-start justify-between gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
            style={{
              backgroundColor: hasFailures ? 'var(--warn-soft)' : 'var(--ok-soft)',
              borderColor: hasFailures
                ? 'color-mix(in srgb, var(--warn) 35%, transparent)'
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
                <div className="text-[11px]" style={{ color: 'var(--danger)' }}>
                  {failedSynced.map((f) => `${f.node_id}: ${f.error || 'failed'}`).join(' · ')}
                </div>
              )}
            </div>
            <button type="button" onClick={() => setSyncAllRes(null)} className="cursor-pointer">
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })()}

      {nodeSyncMsg && (
        <div
          className="flex items-center justify-between gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--ok-soft)',
            borderColor: 'color-mix(in srgb, var(--ok) 35%, transparent)',
            color: 'var(--ok)',
          }}
        >
          <span>
            {nodeSyncMsg.node_id}: {nodeSyncMsg.status} → v{nodeSyncMsg.applied_version} (RPZ{' '}
            {nodeSyncMsg.rpz_domain_count.toLocaleString()} domains, {nodeSyncMsg.reload_ms} ms)
          </span>
          <button type="button" onClick={() => setNodeSyncMsg(null)} className="cursor-pointer">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {(syncAllErr || nodeSyncErr) && (
        <div
          className="flex items-center justify-between gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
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
            className="cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* 4 KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <div
          className="rounded border p-3"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'overview.kpiQps')}
            </span>
            <Activity className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          </div>
          <div className="mt-1 text-xl font-bold font-mono-tabular">{kpis.totalQps.toFixed(1)}</div>
          <div className="mt-1 text-[11px] font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'overview.kpiQpsSub')} · {kpis.avgLatencyMs.toFixed(2)} ms
          </div>
        </div>

        <div
          className="rounded border p-3"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'overview.kpiCacheHit')}
            </span>
            <CheckCircle2 className="h-4 w-4" style={{ color: 'var(--ok)' }} />
          </div>
          <div className="mt-1 text-xl font-bold font-mono-tabular" style={{ color: 'var(--ok)' }}>
            {kpis.avgL1Pct.toFixed(1)}%
            <span className="ml-1.5 text-xs font-normal" style={{ color: 'var(--text-secondary)' }}>
              L1 / {kpis.avgUbPct.toFixed(1)}% Unbound
            </span>
          </div>
          <div className="mt-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'overview.kpiCacheHitSub')}
          </div>
        </div>

        <div
          className="rounded border p-3"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'overview.kpiBlocked')}
            </span>
            <ShieldAlert className="h-4 w-4" style={{ color: 'var(--danger)' }} />
          </div>
          <div className="mt-1 text-xl font-bold font-mono-tabular" style={{ color: 'var(--danger)' }}>
            {kpis.blockedTotal.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'overview.kpiBlockedSub')} · {kpis.maxRpzDomains.toLocaleString()} RPZ
          </div>
        </div>

        <div
          className="rounded border p-3"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'overview.kpiNodes')}
            </span>
            <Server className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          </div>
          <div className="mt-1 text-xl font-bold font-mono-tabular">
            {overview ? `${overview.online_nodes} / ${overview.total_nodes}` : '-'}
          </div>
          <div className="mt-1 flex items-center gap-2 text-[11px] font-mono-tabular">
            <span style={{ color: kpis.pendingCount > 0 ? 'var(--warn)' : 'var(--ok)' }}>
              {kpis.pendingCount} {translate(lang, 'shell.pendingSync')}
            </span>
            <span style={{ color: 'var(--text-muted)' }}>·</span>
            <button
              type="button"
              onClick={() => onNavigate('alert-rules')}
              className="hover:underline cursor-pointer"
              style={{ color: firingAlertsCount > 0 ? 'var(--danger)' : 'var(--text-secondary)' }}
            >
              {firingAlertsCount} {translate(lang, 'shell.alerts')}
            </button>
          </div>
        </div>
      </div>

      {/* ECharts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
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
      <div
        className="rounded border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <span className="text-xs font-semibold">{translate(lang, 'overview.nodesTableTitle')}</span>
          <span className="text-[11px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
            {overview
              ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'shell.online')}`
              : translate(lang, 'common.loading')}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr
                className="border-b text-[10.5px] uppercase"
                style={{
                  backgroundColor: 'var(--bg-surface-2)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-muted)',
                }}
              >
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colNode')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colRole')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colAddr')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colStatus')}</th>
                <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'overview.colQps')}</th>
                <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'overview.colL1Hit')}</th>
                <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'overview.colBlocked')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colPolicyVer')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'overview.colSyncStatus')}</th>
                <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'common.actions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
              {(overview?.nodes ?? []).map((node) => {
                const m = metricsByNode[node.node_id];
                const latest = m?.latest?.metrics ?? (m?.raw.length ? m.raw[m.raw.length - 1] : undefined);
                const estats = edgeStatsByNode[node.node_id];
                const blocked = estats
                  ? estats.counters.blocked_komdigi + estats.counters.blocked_custom
                  : undefined;

                return (
                  <tr
                    key={node.node_id}
                    className="transition-colors hover:bg-[var(--bg-surface-hover)]"
                    style={{ borderColor: 'var(--border)' }}
                  >
                    <td className="px-3 py-2 font-semibold">
                      <button
                        type="button"
                        onClick={() => onNavigate('node-detail', node.node_id)}
                        className="inline-flex items-center gap-1.5 text-left hover:underline cursor-pointer"
                        style={{ color: 'var(--accent)' }}
                      >
                        <Server className="h-3.5 w-3.5 shrink-0" />
                        <span>{node.name || node.node_id}</span>
                      </button>
                    </td>
                    <td className="px-3 py-2">{node.role}</td>
                    <td className="px-3 py-2" style={{ color: 'var(--text-secondary)' }}>
                      {node.advertise_addr}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge variant="ok" dot>
                        {translate(lang, 'status.online')}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 text-right">
                      {latest ? latest.qps.toFixed(1) : '-'}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {latest ? `${(latest.l1_hit_ratio * 100).toFixed(1)}%` : '-'}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {blocked !== undefined ? blocked.toLocaleString() : '-'}
                    </td>
                    <td className="px-3 py-2">
                      v{node.applied_policy_version} / v{node.target_policy_version}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge variant={variantForStatus(node.policy_sync_status)} dot>
                        {node.policy_sync_status === 'pending_sync'
                          ? translate(lang, 'status.pending_sync')
                          : translate(lang, 'status.in_sync')}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void openDiffModal(node.node_id)}
                          className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] hover:opacity-85 cursor-pointer"
                          style={{
                            backgroundColor: 'var(--bg-surface-2)',
                            borderColor: 'var(--border)',
                            color: 'var(--text-primary)',
                          }}
                        >
                          <Eye className="h-3 w-3" />
                          <span>{translate(lang, 'overview.viewDiff')}</span>
                        </button>
                        {canMutate && (
                          <button
                            type="button"
                            disabled={syncingNodeId !== null}
                            onClick={() => void handleSyncNode(node.node_id)}
                            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold disabled:opacity-50 cursor-pointer"
                            style={{
                              backgroundColor:
                                node.policy_sync_status === 'pending_sync'
                                  ? 'var(--warn)'
                                  : 'var(--accent)',
                              color: '#04111a',
                            }}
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
                <tr key={u.node_id} style={{ borderColor: 'var(--border)' }}>
                  <td className="px-3 py-2 font-semibold">
                    <button
                      type="button"
                      onClick={() => onNavigate('node-detail', u.node_id)}
                      className="inline-flex items-center gap-1.5 text-left hover:underline cursor-pointer"
                      style={{ color: 'var(--text-secondary)' }}
                    >
                      <Server className="h-3.5 w-3.5 shrink-0" />
                      <span>{u.name}</span>
                    </button>
                  </td>
                  <td className="px-3 py-2">{u.role}</td>
                  <td className="px-3 py-2" style={{ color: 'var(--text-secondary)' }}>
                    {u.advertise_addr}
                  </td>
                  <td className="px-3 py-2">
                    <StatusBadge variant="danger" dot>
                      {translate(lang, 'status.offline')}
                    </StatusBadge>
                  </td>
                  <td className="px-3 py-2 text-right">-</td>
                  <td className="px-3 py-2 text-right">-</td>
                  <td className="px-3 py-2 text-right">-</td>
                  <td className="px-3 py-2">-</td>
                  <td className="px-3 py-2 text-[11px]" style={{ color: 'var(--danger)' }} colSpan={2}>
                    {u.error}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 4-Node Dig & Recent Audit */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <div className="xl:col-span-2">
          <DigPanel
            lang={lang}
            mode="cluster"
            nodes={overview?.nodes.map((n) => ({ node_id: n.node_id, name: n.name }))}
            compact
          />
        </div>

        <div
          className="rounded border flex flex-col"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex items-center justify-between border-b px-3 py-2"
            style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
          >
            <span className="text-xs font-semibold">{translate(lang, 'overview.auditTitle')}</span>
            <button
              type="button"
              onClick={() => onNavigate('users-audit')}
              className="text-[11px] hover:underline cursor-pointer"
              style={{ color: 'var(--accent)' }}
            >
              {translate(lang, 'nav.usersAudit')}
            </button>
          </div>
          <div className="flex-1 overflow-y-auto divide-y p-2 text-[11.5px] font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
            {auditLogs.length === 0 ? (
              <div className="py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'common.noData')}
              </div>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} className="py-1.5 space-y-0.5" style={{ borderColor: 'var(--border)' }}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold truncate" style={{ color: 'var(--accent)' }}>
                      {log.action}
                    </span>
                    <span className="text-[10.5px] shrink-0" style={{ color: 'var(--text-muted)' }}>
                      {new Date(log.ts * 1000).toLocaleTimeString([], { hour12: false })}
                    </span>
                  </div>
                  <div className="truncate text-[10.5px]" style={{ color: 'var(--text-secondary)' }}>
                    {log.actor} · {log.node_id} · {log.target || '-'}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Policy Diff Modal */}
      {diffModalNodeId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60" onClick={() => setDiffModalNodeId(null)} />
          <div
            role="dialog"
            aria-label={translate(lang, 'overview.diffModalTitle')}
            className="relative z-10 flex max-h-[85vh] w-full max-w-2xl flex-col rounded border shadow-2xl"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold">{translate(lang, 'overview.diffModalTitle')}</span>
                <span className="text-xs font-mono-tabular" style={{ color: 'var(--accent)' }}>
                  {diffModalNodeId}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setDiffModalNodeId(null)}
                aria-label={translate(lang, 'common.close')}
                className="rounded p-1 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-3">
              {diffLoading && (
                <div className="text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.loading')}
                </div>
              )}

              {diffErr && (
                <div
                  className="rounded border px-3 py-2 text-xs font-mono-tabular"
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
                  <div className="grid grid-cols-3 gap-2">
                    <div
                      className="rounded border p-2.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.appliedVer')}
                      </div>
                      <div className="text-sm font-bold font-mono-tabular">v{diffData.applied_version}</div>
                    </div>
                    <div
                      className="rounded border p-2.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.targetVer')}
                      </div>
                      <div className="text-sm font-bold font-mono-tabular">v{diffData.target_version}</div>
                    </div>
                    <div
                      className="rounded border p-2.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'overview.colSyncStatus')}
                      </div>
                      <div className="mt-0.5">
                        <StatusBadge variant={variantForStatus(diffData.sync_status)} dot>
                          {diffData.sync_status === 'pending_sync'
                            ? translate(lang, 'status.pending_sync')
                            : translate(lang, 'status.in_sync')}
                        </StatusBadge>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-xs font-semibold">
                      {translate(lang, 'overview.policiesCount')} ({diffData.policies.length})
                    </div>
                    {diffData.policies.map((pol) => {
                      const isExpanded = expandedPolicyKey === pol.key;
                      const isNewerThanApplied = pol.version > diffData.applied_version;
                      return (
                        <div
                          key={pol.key}
                          className="rounded border"
                          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                        >
                          <button
                            type="button"
                            onClick={() => setExpandedPolicyKey(isExpanded ? null : pol.key)}
                            className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs font-mono-tabular cursor-pointer"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="font-semibold truncate">{pol.key}</span>
                              {isNewerThanApplied && (
                                <StatusBadge variant="warn">v{pol.version}</StatusBadge>
                              )}
                              {!isNewerThanApplied && (
                                <StatusBadge variant="neutral">v{pol.version}</StatusBadge>
                              )}
                            </div>
                            <span className="text-[10.5px] shrink-0" style={{ color: 'var(--text-muted)' }}>
                              {pol.updated_by || '-'}
                            </span>
                          </button>
                          {isExpanded && (
                            <pre
                              className="m-0 max-h-56 overflow-auto border-t p-2.5 text-[11px] font-mono-tabular"
                              style={{
                                backgroundColor: 'var(--bg-inset)',
                                borderColor: 'var(--border)',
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
              className="flex items-center justify-end gap-2 border-t px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <button
                type="button"
                onClick={() => setDiffModalNodeId(null)}
                className="rounded border px-3 py-1 text-xs cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                {translate(lang, 'common.close')}
              </button>
              {canMutate && (
                <button
                  type="button"
                  disabled={syncingNodeId !== null}
                  onClick={() => void handleSyncNode(diffModalNodeId)}
                  className="inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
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
