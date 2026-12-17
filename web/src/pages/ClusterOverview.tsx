import { useCallback, useEffect, useMemo, useState } from 'react';
import { Eye, Play, Power, RefreshCw, Server } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import {
  formatVersion,
  type AuditLog,
  type AuthMeResponse,
  ClusterOverview as ClusterOverviewType,
  ClusterSyncAllResponse,
  EdgeStatsResponse,
  LocalInfo,
  LocalMetricsResponse,
  Peer,
  PolicyDiff,
  SyncNodeResult,
} from '../lib/types';
import { DigPanel } from '../components/DigPanel';
import { HelpTip } from '../components/HelpTip';
import { GroupedBarChart } from '../components/AnalyticsCharts';
import { MetricsChart } from '../components/MetricsChart';
import { NodeRestartModal, type NodeRestartSuccess } from '../components/NodeRestartModal';
import type { Theme } from '../components/Shell';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { IconButton } from '../components/ui/IconButton';
import { DataTable, type Column } from '../components/ui/DataTable';
import { EmptyState } from '../components/ui/EmptyState';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { StatStrip } from '../components/ui/StatStrip';
import { policyKeyLabel } from '../lib/ruleLabels';

type OfflineNode = { node_id: string; name: string; role: string; advertise_addr: string; error: string };
type NodeRow = { kind: 'online'; node: LocalInfo } | { kind: 'offline'; node: OfflineNode };

interface ClusterOverviewProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  overview: ClusterOverviewType | null;
  peers: Peer[];
  firingAlertsCount: number;
  outdatedNodesCount?: number;
  latestVersion?: string;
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

function latestMetricsOf(m: LocalMetricsResponse | undefined) {
  return m?.latest?.metrics ?? (m?.raw.length ? m.raw[m.raw.length - 1] : undefined);
}

export function ClusterOverview({
  lang,
  theme,
  user,
  overview,
  peers,
  firingAlertsCount,
  outdatedNodesCount = 0,
  latestVersion,
  onNavigate,
  onRefreshCluster,
}: ClusterOverviewProps) {
  const canMutate = user.role !== 'viewer';
  const isAdmin = user.role === 'admin';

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

  const [restartTarget, setRestartTarget] = useState<{ nodeId: string; name: string } | null>(null);
  const [restartNotice, setRestartNotice] = useState<string | null>(null);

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

  const { qpsLatencySeries, cacheHitSeries, incidentSeries } = useMemo(() => {
    const bucketMap = new Map<
      number,
      {
        qps: number;
        latSum: number;
        l1Sum: number;
        ubSum: number;
        blocked: number;
        refused: number;
        rrlDrops: number;
        rrlSlips: number;
        servfail: number;
        nodeCount: number;
      }
    >();

    for (const m of Object.values(metricsByNode)) {
      const nodeBuckets = new Map<
        number,
        {
          qpsSum: number;
          latSum: number;
          l1Sum: number;
          ubSum: number;
          blocked: number;
          refused: number;
          rrlDrops: number;
          rrlSlips: number;
          servfail: number;
          count: number;
        }
      >();
      for (const pt of m.raw) {
        const bucket = Math.floor(pt.ts / 5) * 5;
        const cur = nodeBuckets.get(bucket) ?? {
          qpsSum: 0,
          latSum: 0,
          l1Sum: 0,
          ubSum: 0,
          blocked: 0,
          refused: 0,
          rrlDrops: 0,
          rrlSlips: 0,
          servfail: 0,
          count: 0,
        };
        cur.qpsSum += pt.qps;
        cur.latSum += pt.avg_latency_ms;
        cur.l1Sum += pt.l1_hit_ratio * 100;
        cur.ubSum += pt.unbound_hit_ratio * 100;
        cur.blocked += pt.blocked_count;
        cur.refused += pt.refused_count ?? 0;
        cur.rrlDrops += pt.rrl_drops;
        cur.rrlSlips += pt.rrl_slips ?? 0;
        cur.servfail += pt.servfail_count;
        cur.count += 1;
        nodeBuckets.set(bucket, cur);
      }

      for (const [bucket, nb] of nodeBuckets.entries()) {
        const cur = bucketMap.get(bucket) ?? {
          qps: 0,
          latSum: 0,
          l1Sum: 0,
          ubSum: 0,
          blocked: 0,
          refused: 0,
          rrlDrops: 0,
          rrlSlips: 0,
          servfail: 0,
          nodeCount: 0,
        };
        cur.qps += nb.qpsSum / nb.count;
        cur.latSum += nb.latSum / nb.count;
        cur.l1Sum += nb.l1Sum / nb.count;
        cur.ubSum += nb.ubSum / nb.count;
        cur.blocked += nb.blocked / nb.count;
        cur.refused += nb.refused / nb.count;
        cur.rrlDrops += nb.rrlDrops / nb.count;
        cur.rrlSlips += nb.rrlSlips / nb.count;
        cur.servfail += nb.servfail / nb.count;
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
      incidentSeries:
        sorted.length === 0
          ? []
          : [
              {
                name: 'Blocked',
                color: '#c92a2a',
                area: true,
                data: sorted.map(([ts, v]) => [ts, v.blocked] as [number, number]),
              },
              {
                name: 'Refused',
                color: '#e8590c',
                data: sorted.map(([ts, v]) => [ts, v.refused] as [number, number]),
              },
              {
                name: 'RRL Drop',
                color: '#7950f2',
                data: sorted.map(([ts, v]) => [ts, v.rrlDrops] as [number, number]),
              },
              {
                name: 'RRL Slip',
                color: '#ae3ec9',
                dashed: true,
                data: sorted.map(([ts, v]) => [ts, v.rrlSlips] as [number, number]),
              },
              {
                name: 'SERVFAIL',
                color: '#a66200',
                data: sorted.map(([ts, v]) => [ts, v.servfail] as [number, number]),
              },
            ],
    };
  }, [metricsByNode]);

  const nodeComparison = useMemo(() => {
    const onlineNodes = overview?.nodes ?? [];
    if (onlineNodes.length === 0) return { categories: [], series: [], idByLabel: new Map<string, string>() };
    const categories: string[] = [];
    const qps: number[] = [];
    const l1Hit: number[] = [];
    const cpu: number[] = [];
    const idByLabel = new Map<string, string>();
    for (const n of onlineNodes) {
      const m = metricsByNode[n.node_id];
      const latest = m?.latest?.metrics ?? (m?.raw.length ? m.raw[m.raw.length - 1] : undefined);
      const label = n.name || n.node_id;
      categories.push(label);
      idByLabel.set(label, n.node_id);
      qps.push(latest?.qps ?? 0);
      l1Hit.push((latest?.l1_hit_ratio ?? 0) * 100);
      cpu.push(latest?.cpu_pct ?? 0);
    }
    return {
      categories,
      idByLabel,
      series: [
        { name: 'QPS', color: '#0066cc', yAxisIndex: 0, data: qps },
        { name: 'L1 Hit %', color: '#1b7f4b', yAxisIndex: 1, data: l1Hit },
        { name: 'CPU %', color: '#a66200', yAxisIndex: 1, data: cpu },
      ],
    };
  }, [metricsByNode, overview]);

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

  const handleRestartModalSuccess = async (res: NodeRestartSuccess) => {
    const label = restartTarget?.name || restartTarget?.nodeId || '';
    setRestartTarget(null);
    setRestartNotice(`${label}: ${res.message}`);
    await onRefreshCluster();
    if (res.async) {
      window.setTimeout(() => {
        void onRefreshCluster();
      }, 4000);
    }
  };

  const nodeRows: NodeRow[] = [
    ...(overview?.nodes ?? []).map((node): NodeRow => ({ kind: 'online', node })),
    ...offlineNodes.map((node): NodeRow => ({ kind: 'offline', node })),
  ];

  const syncAllFailed = syncAllRes ? syncAllRes.synced.filter((x) => x.status === 'failed') : [];

  const nodeColumns: Column<NodeRow>[] = [
    {
      key: 'node',
      header: translate(lang, 'overview.colNode'),
      help: translate(lang, 'help.overviewColNode'),
      render: (row) => (
        <div className="space-y-0.5">
          <button
            type="button"
            onClick={() => onNavigate('node-detail', row.node.node_id)}
            className="apple-pressable inline-flex cursor-pointer items-center gap-2 text-left font-semibold hover:underline"
            style={{ color: row.kind === 'online' ? 'var(--accent-text)' : 'var(--text-secondary)' }}
          >
            <Server className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{row.node.name || row.node.node_id}</span>
          </button>
          <div className="pl-[22px] font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {row.node.role}
            {row.kind === 'online' && row.node.version ? ` · ${formatVersion(row.node.version)}` : ''}
          </div>
        </div>
      ),
    },
    {
      key: 'addr',
      header: translate(lang, 'overview.colAddr'),
      help: translate(lang, 'help.nodeAdvertise'),
      mono: true,
      render: (row) => <span style={{ color: 'var(--text-secondary)' }}>{row.node.advertise_addr}</span>,
    },
    {
      key: 'status',
      header: translate(lang, 'overview.colStatus'),
      help: translate(lang, 'help.overviewColStatus'),
      render: (row) =>
        row.kind === 'online' ? (
          <StatusBadge variant="ok" dot>
            {translate(lang, 'status.online')}
          </StatusBadge>
        ) : (
          <StatusBadge variant="danger" dot>
            {translate(lang, 'status.offline')}
          </StatusBadge>
        ),
    },
    {
      key: 'qps',
      header: translate(lang, 'overview.colQps'),
      help: translate(lang, 'help.overviewColQps'),
      align: 'right',
      render: (row) => {
        const latest = row.kind === 'online' ? latestMetricsOf(metricsByNode[row.node.node_id]) : undefined;
        return latest ? latest.qps.toFixed(1) : '-';
      },
    },
    {
      key: 'l1',
      header: translate(lang, 'overview.colL1Hit'),
      help: translate(lang, 'help.overviewKpiCacheHit'),
      align: 'right',
      render: (row) => {
        const latest = row.kind === 'online' ? latestMetricsOf(metricsByNode[row.node.node_id]) : undefined;
        return latest ? `${(latest.l1_hit_ratio * 100).toFixed(1)}%` : '-';
      },
    },
    {
      key: 'blocked',
      header: translate(lang, 'overview.colBlocked'),
      help: translate(lang, 'help.overviewKpiBlocked'),
      align: 'right',
      render: (row) => {
        const estats = row.kind === 'online' ? edgeStatsByNode[row.node.node_id] : undefined;
        return estats ? (estats.counters.blocked_komdigi + estats.counters.blocked_custom).toLocaleString() : '-';
      },
    },
    {
      key: 'sync',
      header: translate(lang, 'overview.colSyncStatus'),
      help: translate(lang, 'help.overviewColPolicy'),
      render: (row) =>
        row.kind === 'online' ? (
          <span className="inline-flex items-center gap-2">
            <StatusBadge variant={variantForStatus(row.node.policy_sync_status)} dot>
              {row.node.policy_sync_status === 'pending_sync'
                ? translate(lang, 'status.pending_sync')
                : translate(lang, 'status.in_sync')}
            </StatusBadge>
            <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
              v{row.node.applied_policy_version} / v{row.node.target_policy_version}
            </span>
          </span>
        ) : (
          <span className="text-label" style={{ color: 'var(--danger)' }} title={row.node.error}>
            {row.node.error}
          </span>
        ),
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      help: translate(lang, 'help.overviewColAction'),
      align: 'right',
      render: (row) =>
        row.kind === 'online' ? (
          <div className="inline-flex items-center gap-2">
            <IconButton
              icon={Eye}
              label={translate(lang, 'overview.viewDiff')}
              onClick={() => void openDiffModal(row.node.node_id)}
            />
            {isAdmin && (
              <IconButton
                icon={Power}
                label={translate(lang, 'overview.restartNode')}
                onClick={() =>
                  setRestartTarget({
                    nodeId: row.node.node_id,
                    name: row.node.name || row.node.node_id,
                  })
                }
              />
            )}
            {canMutate && (
              <Button
                size="sm"
                variant={row.node.policy_sync_status === 'pending_sync' ? 'primary' : 'secondary'}
                icon={Play}
                disabled={syncingNodeId !== null}
                loading={syncingNodeId === row.node.node_id}
                onClick={() => void handleSyncNode(row.node.node_id)}
              >
                {translate(lang, 'shell.syncNow')}
              </Button>
            )}
          </div>
        ) : null,
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        meta={
          <span className="inline-flex items-center gap-1.5">
            {overview?.cluster_id ?? '-'}
            <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
          </span>
        }
        description={translate(lang, 'overview.pageDesc')}
        actions={
          <>
            <Button variant="secondary" onClick={() => onNavigate('accessed-domains')}>
              {translate(lang, 'nav.accessedDomains')}
            </Button>
            {canMutate ? (
              <Button
                icon={RefreshCw}
                loading={syncAllBusy}
                disabled={kpis.pendingCount === 0}
                onClick={() => void handleSyncAllPending()}
              >
                {translate(lang, 'shell.syncAllPending')}
              </Button>
            ) : (
              <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
            )}
          </>
        }
      />

      <StatStrip
        lang={lang}
        items={[
          {
            label: translate(lang, 'overview.kpiQps'),
            value: kpis.totalQps.toFixed(1),
            unit: 'qps',
            sub: `${translate(lang, 'overview.kpiQpsSub')} · ${kpis.avgLatencyMs.toFixed(2)} ms`,
            help: translate(lang, 'help.overviewKpiQps'),
          },
          {
            label: translate(lang, 'overview.kpiCacheHit'),
            value: `${kpis.avgL1Pct.toFixed(1)}%`,
            unit: `L1 · ${kpis.avgUbPct.toFixed(1)}% Unbound`,
            sub: translate(lang, 'overview.kpiCacheHitSub'),
            help: translate(lang, 'help.overviewKpiCacheHit'),
          },
          {
            label: translate(lang, 'overview.kpiBlocked'),
            value: kpis.blockedTotal.toLocaleString(),
            sub: `${translate(lang, 'overview.kpiBlockedSub')} · ${kpis.maxRpzDomains.toLocaleString()} RPZ`,
            help: translate(lang, 'help.overviewKpiBlocked'),
          },
          {
            label: translate(lang, 'overview.kpiNodes'),
            value: overview ? `${overview.online_nodes} / ${overview.total_nodes}` : '-',
            tone: overview && (overview.online_nodes < overview.total_nodes || kpis.pendingCount > 0) ? 'warn' : 'default',
            help: translate(lang, 'help.overviewKpiTotalNodes'),
            sub: (
              <span>
                <span style={{ color: kpis.pendingCount > 0 ? 'var(--warn)' : 'var(--ok)' }}>
                  {kpis.pendingCount} {translate(lang, 'shell.pendingSync')}
                </span>
                {' · '}
                <button
                  type="button"
                  onClick={() => onNavigate('alert-rules')}
                  className="cursor-pointer hover:underline"
                  style={{ color: firingAlertsCount > 0 ? 'var(--danger)' : 'var(--accent-text)' }}
                >
                  {firingAlertsCount} {translate(lang, 'shell.alerts')}
                </button>
              </span>
            ),
          },
        ]}
      />

      {kpis.pendingCount > 0 && (
        <Notice
          tone="warn"
          title={`${translate(lang, 'overview.pendingBannerTitle')} (${kpis.pendingCount})`}
          action={<HelpTip lang={lang} text={translate(lang, 'help.pendingSync')} align="right" />}
        >
          {translate(lang, 'overview.pendingBannerDesc')}
        </Notice>
      )}

      {outdatedNodesCount > 0 && (
        <Notice
          tone="info"
          title={`${translate(lang, 'updates.bannerOutdatedTitle')}${latestVersion ? ` (${latestVersion})` : ''}`}
          action={
            <Button size="sm" onClick={() => onNavigate('system-updates')}>
              {translate(lang, 'updates.goToUpdates')}
            </Button>
          }
        >
          {outdatedNodesCount} {translate(lang, 'updates.bannerOutdatedDesc')}
        </Notice>
      )}

      {syncAllRes && (
        <Notice
          tone={syncAllFailed.length > 0 ? 'warn' : 'ok'}
          onDismiss={() => setSyncAllRes(null)}
          dismissLabel={translate(lang, 'common.close')}
        >
          <div className="tabular-nums">
            {translate(lang, 'overview.syncAllSuccess')} (v{syncAllRes.target_version}):{' '}
            {translate(lang, 'overview.syncedLabel')}={syncAllRes.synced.length - syncAllFailed.length},{' '}
            {translate(lang, 'overview.failedLabel')}={syncAllFailed.length},{' '}
            {translate(lang, 'overview.skippedLabel')}={syncAllRes.skipped.length},{' '}
            {translate(lang, 'overview.unreachableLabel')}={syncAllRes.unreachable.length}
          </div>
          {syncAllFailed.length > 0 && (
            <div className="mt-1 text-label" style={{ color: 'var(--danger)' }}>
              {syncAllFailed.map((f) => `${f.node_id}: ${f.error || 'failed'}`).join(' · ')}
            </div>
          )}
        </Notice>
      )}

      {nodeSyncMsg && (
        <Notice tone="ok" onDismiss={() => setNodeSyncMsg(null)} dismissLabel={translate(lang, 'common.close')}>
          <span className="font-mono-tabular">
            {nodeSyncMsg.node_id}: {nodeSyncMsg.status} → v{nodeSyncMsg.applied_version} (RPZ{' '}
            {nodeSyncMsg.rpz_domain_count.toLocaleString()} domains, {nodeSyncMsg.reload_ms} ms)
          </span>
        </Notice>
      )}

      {restartNotice && (
        <Notice tone="ok" onDismiss={() => setRestartNotice(null)} dismissLabel={translate(lang, 'common.close')}>
          <span className="font-mono-tabular">{restartNotice}</span>
        </Notice>
      )}

      {(syncAllErr || nodeSyncErr) && (
        <Notice
          tone="danger"
          onDismiss={() => {
            setSyncAllErr(null);
            setNodeSyncErr(null);
          }}
          dismissLabel={translate(lang, 'common.close')}
        >
          <span className="font-mono-tabular">{syncAllErr || nodeSyncErr}</span>
        </Notice>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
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

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <GroupedBarChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'overview.chartNodeCompare')}
          helpTip={translate(lang, 'overview.chartNodeCompareHelp')}
          categories={nodeComparison.categories}
          series={nodeComparison.series}
          yAxes={[{ min: 0 }, { min: 0, max: 100, unit: '%' }]}
          loading={loadingDetails}
          onBarClick={(label) => {
            const targetId = nodeComparison.idByLabel.get(label);
            if (targetId) onNavigate('node-detail', targetId);
          }}
        />
        <MetricsChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'overview.chartIncidents')}
          helpTip={translate(lang, 'overview.chartIncidentsHelp')}
          series={incidentSeries}
          yAxes={[{ min: 0 }]}
          loading={loadingDetails}
        />
      </div>

      <Panel
        flush
        title={translate(lang, 'overview.nodesTableTitle')}
        actions={
          <span className="text-label tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {overview
              ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'shell.online')}`
              : translate(lang, 'common.loading')}
          </span>
        }
      >
        <DataTable
          lang={lang}
          caption={translate(lang, 'overview.nodesTableTitle')}
          columns={nodeColumns}
          rows={nodeRows}
          rowKey={(row) => `${row.kind}:${row.node.node_id}`}
          loading={!overview}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{
            title: translate(lang, 'shell.noNodes'),
            hint: translate(lang, 'overview.nodesEmptyHint'),
            action: canMutate ? (
              <Button variant="secondary" onClick={() => onNavigate('provision-node')}>
                {translate(lang, 'nav.provisionNode')}
              </Button>
            ) : undefined,
          }}
        />
      </Panel>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <DigPanel
            lang={lang}
            mode="cluster"
            nodes={overview?.nodes.map((n) => ({ node_id: n.node_id, name: n.name }))}
            compact
          />
        </div>

        <Panel
          flush
          title={translate(lang, 'overview.auditTitle')}
          actions={
            <button
              type="button"
              onClick={() => onNavigate('users-audit')}
              className="apple-pressable cursor-pointer text-label hover:underline"
              style={{ color: 'var(--accent-text)' }}
            >
              {translate(lang, 'nav.usersAudit')}
            </button>
          }
        >
          {auditLogs.length === 0 ? (
            <EmptyState title={translate(lang, 'common.noData')} />
          ) : (
            <ul className="m-0 max-h-[360px] list-none divide-y overflow-y-auto p-0" style={{ borderColor: 'var(--divider-soft)' }}>
              {auditLogs.map((log) => (
                <li key={log.id} className="space-y-0.5 px-5 py-3 font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  <div className="flex items-center justify-between gap-2 text-caption">
                    <span className="truncate font-semibold" style={{ color: 'var(--accent-text)' }}>
                      {log.action}
                    </span>
                    <span className="shrink-0" style={{ color: 'var(--text-muted)' }}>
                      {new Date(log.ts * 1000).toLocaleTimeString([], { hour12: false })}
                    </span>
                  </div>
                  <div className="truncate text-micro" style={{ color: 'var(--text-secondary)' }}>
                    {log.actor} · {log.node_id} · {log.target || '-'}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {diffModalNodeId && (
        <Modal
          size="lg"
          title={
            <span className="inline-flex items-baseline gap-2.5">
              {translate(lang, 'overview.diffModalTitle')}
              <span className="font-mono-tabular text-label font-normal" style={{ color: 'var(--accent-text)' }}>
                {diffModalNodeId}
              </span>
            </span>
          }
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setDiffModalNodeId(null)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setDiffModalNodeId(null)}>
                {translate(lang, 'common.close')}
              </Button>
              {canMutate && (
                <Button
                  icon={Play}
                  disabled={syncingNodeId !== null}
                  loading={syncingNodeId === diffModalNodeId}
                  onClick={() => void handleSyncNode(diffModalNodeId)}
                >
                  {translate(lang, 'shell.syncNow')}
                </Button>
              )}
            </>
          }
        >
          {diffLoading && (
            <div className="text-label font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'common.loading')}
            </div>
          )}

          {diffErr && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{diffErr}</span>
            </Notice>
          )}

          {diffData && (
            <>
              <dl className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {[
                  { label: translate(lang, 'overview.appliedVer'), value: `v${diffData.applied_version}` },
                  { label: translate(lang, 'overview.targetVer'), value: `v${diffData.target_version}` },
                ].map((cell) => (
                  <div
                    key={cell.label}
                    className="rounded-ctl border p-3.5"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                  >
                    <dt className="text-caption" style={{ color: 'var(--text-muted)' }}>
                      {cell.label}
                    </dt>
                    <dd className="m-0 mt-1 font-display text-title font-semibold tabular-nums">{cell.value}</dd>
                  </div>
                ))}
                <div
                  className="rounded-ctl border p-3.5"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  <dt className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'overview.colSyncStatus')}
                  </dt>
                  <dd className="m-0 mt-1.5">
                    <StatusBadge variant={variantForStatus(diffData.sync_status)} dot>
                      {diffData.sync_status === 'pending_sync'
                        ? translate(lang, 'status.pending_sync')
                        : translate(lang, 'status.in_sync')}
                    </StatusBadge>
                  </dd>
                </div>
              </dl>

              <div className="space-y-2.5">
                <div className="text-body font-semibold">
                  {translate(lang, 'overview.policiesCount')} ({diffData.policies.length})
                </div>
                {diffData.policies.map((pol) => {
                  const isExpanded = expandedPolicyKey === pol.key;
                  const isNewerThanApplied = pol.version > diffData.applied_version;
                  return (
                    <div
                      key={pol.key}
                      className="overflow-hidden rounded-ctl border"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                    >
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() => setExpandedPolicyKey(isExpanded ? null : pol.key)}
                        className="flex w-full cursor-pointer items-center justify-between gap-2 px-4 py-2.5 text-left font-mono-tabular text-label"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <span className="truncate font-semibold">{policyKeyLabel(pol.key)}</span>
                          <StatusBadge variant={isNewerThanApplied ? 'warn' : 'neutral'}>v{pol.version}</StatusBadge>
                        </span>
                        <span className="shrink-0 text-micro" style={{ color: 'var(--text-muted)' }}>
                          {pol.updated_by || '-'}
                        </span>
                      </button>
                      {isExpanded && (
                        <pre
                          className="m-0 max-h-56 overflow-auto border-t p-3.5 font-mono-tabular text-caption"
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
        </Modal>
      )}
      {restartTarget && (
        <NodeRestartModal
          lang={lang}
          nodeId={restartTarget.nodeId}
          nodeName={restartTarget.name}
          initialMode="service"
          onClose={() => setRestartTarget(null)}
          onSuccess={(res) => void handleRestartModalSuccess(res)}
        />
      )}
    </div>
  );
}
