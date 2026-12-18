import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ArrowLeft, CheckCircle2, Play, Power, RefreshCw, RotateCcw, Save, Terminal, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import {
  formatVersion,
  type AlertEvent,
  type AuditLog,
  AuthMeResponse,
  ClusterOverview,
  ClusterPolicy,
  EdgeStatsResponse,
  RpzSourceStatus,
  RpzSourcesResponse,
  LocalInfo,
  LocalMetricsResponse,
  NodeRole,
  Peer,
  PolicyDiff,
  RestartServiceTarget,
  RrlConfig,
  SyncNodeResult,
  UnboundConfig,
  UnboundSnapshot,
} from '../lib/types';
import { DigPanel } from '../components/DigPanel';
import { HelpTip } from '../components/HelpTip';
import { DonutChart } from '../components/AnalyticsCharts';
import { MetricsChart } from '../components/MetricsChart';
import { NodeRestartModal, type NodeRestartSuccess } from '../components/NodeRestartModal';
import type { Theme } from '../components/Shell';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { CheckboxField, Field, Select, TextArea, TextInput } from '../components/ui/Field';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';
import { counterLabel, policyKeyLabel, ruleTypeLabel } from '../lib/ruleLabels';

type NodeTab = 'overview' | 'edge' | 'unbound' | 'rpz' | 'dig' | 'logs' | 'config';

interface NodeDetailProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  nodeId: string;
  overview: ClusterOverview | null;
  peers: Peer[];
  onBackToCluster: () => void;
  onOpenTerminal?: (nodeId: string) => void;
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
  edns_buffer_size: 0,
  disable_dnssec: false,
  forwarders: [],
  forward_first: false,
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

function KeyValue({ label, value, help, lang = 'en' }: { label: string; value: string; help?: string; lang?: Lang }) {
  return (
    <div className="flex min-w-0 items-baseline justify-between gap-3 border-b py-2 text-label" style={{ borderColor: 'var(--divider-soft)' }}>
      <dt className="inline-flex shrink-0 items-center gap-1" style={{ color: 'var(--text-secondary)' }}>
        <span>{label}</span>
        {help && <HelpTip lang={lang} text={help} title={label} size="sm" />}
      </dt>
      <dd className="m-0 min-w-0 break-all text-right font-mono-tabular font-semibold">{value}</dd>
    </div>
  );
}

export function NodeDetail({
  lang,
  theme,
  user,
  nodeId,
  overview,
  peers,
  onBackToCluster,
  onOpenTerminal,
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
  const [rpzSources, setRpzSources] = useState<RpzSourcesResponse | null>(null);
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
  const [ubForwardersText, setUbForwardersText] = useState('');
  const [ubNote, setUbNote] = useState('');
  const [ubFlushZone, setUbFlushZone] = useState('');
  const [expandedSnapId, setExpandedSnapId] = useState<string | null>(null);

  // Logs tab state
  const [expandedPolicyKey, setExpandedPolicyKey] = useState<string | null>(null);
  const [auditNodeOnly, setAuditNodeOnly] = useState(true);
  const [svcLogUnit, setSvcLogUnit] = useState<'deka-dns' | 'deka-edge' | 'unbound'>('deka-dns');
  const [svcLogLines, setSvcLogLines] = useState(150);
  const [svcLogGrep, setSvcLogGrep] = useState('');
  const [svcLogLoading, setSvcLogLoading] = useState(false);
  const [svcLogErr, setSvcLogErr] = useState<string | null>(null);
  const [svcLogs, setSvcLogs] = useState<string[] | null>(null);

  // Node config tab state
  const [cfgName, setCfgName] = useState('');
  const [cfgRole, setCfgRole] = useState<NodeRole>('resolver');
  const [cfgAdvertise, setCfgAdvertise] = useState('');
  const [cfgDirty, setCfgDirty] = useState(false);

  // Power & restart state
  const [restartModal, setRestartModal] = useState<{ mode: 'service' | 'vps'; service?: RestartServiceTarget } | null>(null);
  const [reconnectingMsg, setReconnectingMsg] = useState<string | null>(null);

  const coreSeqRef = useRef(0);
  const tabSeqRef = useRef(0);
  const svcLogSeqRef = useRef(0);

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
              setUbForwardersText((parsed.forwarders ?? []).join('\n'));
            } catch {
              // ignore malformed policy json
            }
          }
        }
      } else if (tab === 'rpz') {
        const rRes = await api.nodeRpzSources(nodeId);
        if (tabSeqRef.current !== reqSeq) return;
        setRpzSources(rRes);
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
    svcLogSeqRef.current += 1;
    setInfo(null);
    setInfoError(null);
    setMetrics(null);
    setNodeAlerts([]);
    setEdgeStats(null);
    setRpzSources(null);
    setSnapshots([]);
    setPolicyDiff(null);
    setClusterPolicies([]);
    setTabError(null);
    setFeedback(null);
    setExpandedSnapId(null);
    setExpandedPolicyKey(null);
    setRestartModal(null);
    setReconnectingMsg(null);
    setUbConfig(DEFAULT_UNBOUND_CONFIG);
    setCfgDirty(false);
    void loadCore();
  }, [loadCore, nodeId]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  const loadServiceLogs = useCallback(async () => {
    if (!canMutate) return;
    const seq = ++svcLogSeqRef.current;
    setSvcLogLoading(true);
    setSvcLogErr(null);
    try {
      const res = await api.nodeLogs(nodeId, {
        unit: svcLogUnit,
        lines: svcLogLines,
        grep: svcLogGrep.trim() || undefined,
      });
      if (svcLogSeqRef.current !== seq) return;
      setSvcLogs(res.lines);
    } catch (err) {
      if (svcLogSeqRef.current !== seq) return;
      setSvcLogErr(err instanceof Error ? err.message : 'Failed to load logs');
    } finally {
      if (svcLogSeqRef.current === seq) {
        setSvcLogLoading(false);
      }
    }
  }, [canMutate, nodeId, svcLogUnit, svcLogLines, svcLogGrep]);

  useEffect(() => {
    if (tab !== 'logs' || !canMutate) return;
    const timer = window.setTimeout(() => {
      void loadServiceLogs();
    }, 300);
    return () => window.clearTimeout(timer);
  }, [tab, canMutate, loadServiceLogs]);

  useEffect(() => {
    if (!reconnectingMsg) return;
    let cancelled = false;
    let pollTimer: number | undefined;
    let sawDown = false;

    const pollOnce = async () => {
      if (cancelled) return;
      try {
        await api.nodeInfo(nodeId);
        if (cancelled) return;
        if (sawDown) {
          setReconnectingMsg(null);
          setFeedback({ kind: 'ok', text: translate(lang, 'node.powerBackOnline') });
          await Promise.all([loadCore(), loadTabData(), onRefreshCluster()]);
        }
      } catch {
        sawDown = true;
      }
    };

    const startTimer = window.setTimeout(() => {
      if (cancelled) return;
      sawDown = true;
      void pollOnce();
      pollTimer = window.setInterval(() => {
        void pollOnce();
      }, 3000);
    }, 2500);

    return () => {
      cancelled = true;
      window.clearTimeout(startTimer);
      if (pollTimer !== undefined) {
        window.clearInterval(pollTimer);
      }
    };
  }, [lang, loadCore, loadTabData, nodeId, onRefreshCluster, reconnectingMsg]);

  const handleRestartSuccess = async (res: NodeRestartSuccess) => {
    setRestartModal(null);
    setFeedback({ kind: 'ok', text: `${translate(lang, 'node.powerTriggeredOk')}: ${res.message}` });
    if (res.async) {
      setReconnectingMsg(translate(lang, 'node.powerReconnecting'));
      return;
    }
    await Promise.all([loadCore(), loadTabData(), onRefreshCluster()]);
  };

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
    const forwarders = ubForwardersText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const payloadConfig: UnboundConfig = {
      ...ubConfig,
      forwarders,
      forward_first: forwarders.length > 0 ? Boolean(ubConfig.forward_first) : false,
    };
    try {
      const snap = await api.nodeUnboundApply(nodeId, {
        config: payloadConfig,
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

  const handleRpzSync = async () => {
    if (!canMutate || actionBusy) return;
    setActionBusy('rpz-sync');
    setFeedback(null);
    try {
      const res = await api.nodeRpzSync(nodeId);
      const failed = res.results.filter((r) => r.error);
      const domains = res.results.reduce((sum, r) => sum + r.domain_count, 0);
      setFeedback({
        kind: failed.length > 0 ? 'err' : 'ok',
        text:
          failed.length > 0
            ? `${translate(lang, 'rpz.syncFailedSome')}: ${failed.map((r) => `${r.source_id} (${r.error})`).join('; ')}`
            : `${translate(lang, 'node.rpzSyncedMsg')}: ${res.results.length} source(s), ${domains.toLocaleString()} domains`,
      });
      await loadTabData();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'RPZ sync failed' });
    } finally {
      setActionBusy(null);
    }
  };

  const { trafficSeries, cacheSeries, resourceSeries, percentileSeries, incidentSeries } = useMemo(() => {
    if (!metrics) {
      return { trafficSeries: [], cacheSeries: [], resourceSeries: [], percentileSeries: [], incidentSeries: [] };
    }
    if (metrics.resolution === '5m') {
      const pts = metrics.rollup_5m;
      if (pts.length === 0) {
        return { trafficSeries: [], cacheSeries: [], resourceSeries: [], percentileSeries: [], incidentSeries: [] };
      }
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
        percentileSeries: [
          { name: 'P50 (ms)', color: '#1b7f4b', dashed: true, data: pts.map((p) => [p.bucket_ts, p.p50_latency_ms ?? p.avg_latency_ms] as [number, number]) },
          { name: 'P95 (ms)', color: '#a66200', data: pts.map((p) => [p.bucket_ts, p.p95_latency_ms ?? p.avg_latency_ms] as [number, number]) },
          { name: 'P99 (ms)', color: '#c92a2a', data: pts.map((p) => [p.bucket_ts, p.p99_latency_ms ?? p.avg_latency_ms] as [number, number]) },
        ],
        incidentSeries: [
          { name: 'Blocked', color: '#c92a2a', area: true, data: pts.map((p) => [p.bucket_ts, p.blocked_count] as [number, number]) },
          { name: 'Refused', color: '#e8590c', data: pts.map((p) => [p.bucket_ts, p.refused_count ?? 0] as [number, number]) },
          { name: 'RRL Drop', color: '#7950f2', data: pts.map((p) => [p.bucket_ts, p.rrl_drops] as [number, number]) },
          { name: 'RRL Slip', color: '#ae3ec9', dashed: true, data: pts.map((p) => [p.bucket_ts, p.rrl_slips ?? 0] as [number, number]) },
          { name: 'SERVFAIL', color: '#a66200', data: pts.map((p) => [p.bucket_ts, p.servfail_count] as [number, number]) },
        ],
      };
    }

    const pts = metrics.raw;
    if (pts.length === 0) {
      return { trafficSeries: [], cacheSeries: [], resourceSeries: [], percentileSeries: [], incidentSeries: [] };
    }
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
      percentileSeries: [
        { name: 'P50 (ms)', color: '#1b7f4b', dashed: true, data: pts.map((p) => [p.ts, p.p50_latency_ms ?? p.avg_latency_ms] as [number, number]) },
        { name: 'P95 (ms)', color: '#a66200', data: pts.map((p) => [p.ts, p.p95_latency_ms ?? p.avg_latency_ms] as [number, number]) },
        { name: 'P99 (ms)', color: '#c92a2a', data: pts.map((p) => [p.ts, p.p99_latency_ms ?? p.avg_latency_ms] as [number, number]) },
      ],
      incidentSeries: [
        { name: 'Blocked', color: '#c92a2a', area: true, data: pts.map((p) => [p.ts, p.blocked_count] as [number, number]) },
        { name: 'Refused', color: '#e8590c', data: pts.map((p) => [p.ts, p.refused_count ?? 0] as [number, number]) },
        { name: 'RRL Drop', color: '#7950f2', data: pts.map((p) => [p.ts, p.rrl_drops] as [number, number]) },
        { name: 'RRL Slip', color: '#ae3ec9', dashed: true, data: pts.map((p) => [p.ts, p.rrl_slips ?? 0] as [number, number]) },
        { name: 'SERVFAIL', color: '#a66200', data: pts.map((p) => [p.ts, p.servfail_count] as [number, number]) },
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
  const isAdmin = user.role === 'admin';

  const resolvedCfgName = info?.name || peerMeta.ovNode?.name || peerMeta.peer?.name || '';
  const resolvedRawRole = info?.role || peerMeta.ovNode?.role || peerMeta.peer?.role || 'resolver';
  const resolvedCfgRole: NodeRole =
    resolvedRawRole === 'rpz_puller' || resolvedRawRole === 'rpz_mirror' || resolvedRawRole === 'resolver'
      ? resolvedRawRole
      : 'resolver';
  const resolvedCfgAdvertise =
    info?.advertise_addr || peerMeta.ovNode?.advertise_addr || peerMeta.peer?.advertise_addr || '';

  useEffect(() => {
    if (cfgDirty) return;
    setCfgName(resolvedCfgName);
    setCfgRole(resolvedCfgRole);
    setCfgAdvertise(resolvedCfgAdvertise);
  }, [nodeId, cfgDirty, resolvedCfgName, resolvedCfgRole, resolvedCfgAdvertise]);

  const handleSaveNodeConfig = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || actionBusy) return;
    if (!cfgName.trim() || !cfgAdvertise.trim()) {
      setFeedback({ kind: 'err', text: translate(lang, 'node.configErrEmpty') });
      return;
    }
    setActionBusy('node-config');
    setFeedback(null);
    try {
      const updated = await api.updateNodeConfig(nodeId, {
        name: cfgName.trim(),
        role: cfgRole,
        advertise_addr: cfgAdvertise.trim(),
      });
      const savedRole: NodeRole =
        updated.role === 'rpz_puller' || updated.role === 'rpz_mirror' || updated.role === 'resolver'
          ? updated.role
          : 'resolver';
      setInfo(updated);
      setCfgName(updated.name);
      setCfgRole(savedRole);
      setCfgAdvertise(updated.advertise_addr);
      setCfgDirty(false);
      setFeedback({ kind: 'ok', text: `${translate(lang, 'node.configSaved')} (${updated.name} · ${updated.role})` });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setActionBusy(null);
    }
  };

  const latestMetric = metrics?.latest?.metrics ?? (metrics?.raw.length ? metrics.raw[metrics.raw.length - 1] : undefined);

  const tabs: Array<{ id: NodeTab; labelKey: Parameters<typeof translate>[1] }> = [
    { id: 'overview', labelKey: 'node.tabOverview' },
    { id: 'edge', labelKey: 'node.tabEdge' },
    { id: 'unbound', labelKey: 'node.tabUnbound' },
    { id: 'rpz', labelKey: 'node.tabRpz' },
    { id: 'dig', labelKey: 'node.tabDig' },
    { id: 'logs', labelKey: 'node.tabLogs' },
    { id: 'config', labelKey: 'node.tabConfig' },
  ];

  const closeLabel = translate(lang, 'common.close');
  const pending = displaySyncStatus === 'pending_sync';
  const busy = actionBusy !== null;

  const rpzColumns: Column<RpzSourceStatus>[] = [
    {
      key: 'source',
      header: translate(lang, 'rpz.colSource'),
      render: (row) => (
        <div>
          <div className="font-semibold">{row.source.name || row.source.id}</div>
          <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {row.source.zone}
          </div>
        </div>
      ),
    },
    {
      key: 'status',
      header: translate(lang, 'rpz.colStatus'),
      render: (row) => {
        if (!row.source.enabled) return <StatusBadge variant="neutral">{translate(lang, 'rpz.statusOff')}</StatusBadge>;
        if (!row.applied) return <StatusBadge variant="warn">{translate(lang, 'rpz.statusPending')}</StatusBadge>;
        if (row.state?.last_error) return <StatusBadge variant="danger">{translate(lang, 'rpz.statusError')}</StatusBadge>;
        if (!row.state || !row.state.last_sync_at) return <StatusBadge variant="neutral">{translate(lang, 'rpz.statusNever')}</StatusBadge>;
        return <StatusBadge variant="ok">{translate(lang, 'rpz.statusOk')}</StatusBadge>;
      },
    },
    { key: 'serial', header: translate(lang, 'node.rpzSerial'), mono: true, render: (row) => row.state?.soa_serial ?? '-' },
    { key: 'domains', header: translate(lang, 'node.rpzDomains'), align: 'right', render: (row) => (row.state ? row.state.domain_count.toLocaleString() : '-') },
    { key: 'mode', header: translate(lang, 'node.rpzMode'), mono: true, render: (row) => row.state?.last_sync_mode || row.source.mode },
    { key: 'last', header: translate(lang, 'node.rpzLastSync'), mono: true, render: (row) => (row.state ? formatDateTime(row.state.last_sync_at) : '-') },
    { key: 'from', header: translate(lang, 'node.rpzSource'), mono: true, render: (row) => row.state?.source_node_id || '-' },
    {
      key: 'error',
      header: translate(lang, 'node.rpzError'),
      wrap: true,
      render: (row) => (
        <span className="font-mono-tabular text-caption" style={{ color: row.state?.last_error ? 'var(--danger)' : 'var(--text-muted)' }}>
          {row.state?.last_error || '-'}
        </span>
      ),
    },
  ];

  const alertColumns: Column<AlertEvent>[] = [
    { key: 'sev', header: translate(lang, 'alerts.colSeverity'), render: (al) => <StatusBadge variant={variantForStatus(al.severity)} dot>{al.severity}</StatusBadge> },
    { key: 'rule', header: translate(lang, 'alerts.colRule'), mono: true, render: (al) => <span className="font-semibold">{ruleTypeLabel(al.rule_type)}</span> },
    { key: 'msg', header: translate(lang, 'alerts.colMessage'), wrap: true, render: (al) => al.message },
    { key: 'ts', header: translate(lang, 'alerts.colTriggered'), mono: true, render: (al) => formatDateTime(al.triggered_at) },
    ...(canMutate
      ? [
          {
            key: 'ack',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (al: AlertEvent) => (
              <Button variant="quiet" size="sm" icon={CheckCircle2} disabled={busy} onClick={() => void handleAckAlert(al.id)}>
                {translate(lang, 'node.ackAlert')}
              </Button>
            ),
          },
        ]
      : []),
  ];

  const snapshotColumns: Column<UnboundSnapshot>[] = [
    {
      key: 'id',
      header: 'ID',
      mono: true,
      render: (snap) => (
        <span className="inline-flex flex-wrap items-center gap-2">
          {snap.id}
          {snapshots[0]?.id === snap.id && <StatusBadge variant="ok">{translate(lang, 'node.latestBadge')}</StatusBadge>}
        </span>
      ),
    },
    { key: 'created', header: translate(lang, 'node.colCreated'), mono: true, render: (snap) => formatDateTime(snap.created_at) },
    { key: 'actor', header: translate(lang, 'node.colActor'), mono: true, render: (snap) => <span title={snap.created_by}>{snap.created_by.length > 14 ? `${snap.created_by.slice(0, 8)}…` : snap.created_by}</span> },
    { key: 'note', header: translate(lang, 'node.unboundNote'), wrap: true, render: (snap) => snap.note || '-' },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (snap) => (
        <div className="inline-flex items-center gap-2">
          <Button variant="quiet" size="sm" onClick={() => setExpandedSnapId(snap.id)}>
            {translate(lang, 'node.unboundShowConfig')}
          </Button>
          {canMutate && (
            <Button variant="quiet" size="sm" icon={RotateCcw} disabled={busy} onClick={() => void handleUnboundRollback(snap.id)}>
              {translate(lang, 'node.unboundRollback')}
            </Button>
          )}
        </div>
      ),
    },
  ];

  const policyColumns: Column<PolicyDiff['policies'][number]>[] = policyDiff
    ? [
        { key: 'key', header: translate(lang, 'node.colPolicy'), mono: true, render: (pol) => <span className="font-semibold">{policyKeyLabel(pol.key)}</span> },
        {
          key: 'ver',
          header: translate(lang, 'node.colVersion'),
          render: (pol) => <StatusBadge variant={pol.version > policyDiff.applied_version ? 'warn' : 'neutral'}>v{pol.version}</StatusBadge>,
        },
        {
          key: 'view',
          header: translate(lang, 'common.actions'),
          align: 'right',
          render: (pol) => (
            <Button variant="quiet" size="sm" onClick={() => setExpandedPolicyKey(pol.key)}>
              {translate(lang, 'node.viewJson')}
            </Button>
          ),
        },
      ]
    : [];

  const auditColumns: Column<AuditLog>[] = [
    { key: 'ts', header: translate(lang, 'node.colTime'), mono: true, render: (log) => formatDateTime(log.ts) },
    { key: 'action', header: translate(lang, 'node.colAction'), mono: true, render: (log) => <span className="font-semibold" style={{ color: 'var(--accent-text)' }}>{log.action}</span> },
    { key: 'actor', header: translate(lang, 'node.colActor'), render: (log) => `${log.actor.length > 14 ? `${log.actor.slice(0, 8)}…` : log.actor} (${log.actor_role})` },
    { key: 'target', header: translate(lang, 'node.colTarget'), mono: true, wrap: true, render: (log) => <span title={log.target || undefined}>{log.target ? (log.target.length > 24 ? `${log.target.slice(0, 8)}…` : log.target) : '-'}</span> },
  ];

  const numField = (
    id: string,
    label: string,
    help: string,
    value: number,
    min: number,
    set: (n: number) => void,
    fallback: number,
    max?: number,
  ) => (
    <Field label={label} htmlFor={id} lang={lang} help={help}>
      <TextInput id={id} type="number" min={min} max={max} disabled={!canMutate} value={value} onChange={(e) => set(Number(e.target.value) || fallback)} />
    </Field>
  );

  const expandedSnap = snapshots.find((x) => x.id === expandedSnapId) ?? null;
  const expandedPolicy = policyDiff?.policies.find((x) => x.key === expandedPolicyKey) ?? null;

  return (
    <div className="space-y-5">
      <PageHeader
        meta={`${nodeId} · ${displayRole} · ${displayAddr}${info?.version ? ` · ${formatVersion(info.version)}` : ''}`}
        description={translate(lang, 'node.pageDesc')}
        actions={
          <>
            <StatusBadge variant={isOnline ? 'ok' : 'danger'} dot>
              {translate(lang, isOnline ? 'status.online' : 'status.offline')}
            </StatusBadge>
            {displaySyncStatus && (
              <StatusBadge variant={pending ? 'warn' : 'ok'} dot>
                {translate(lang, pending ? 'status.pending_sync' : 'status.in_sync')}
              </StatusBadge>
            )}
            <Button variant="quiet" icon={ArrowLeft} onClick={onBackToCluster}>
              {translate(lang, 'node.backToCluster')}
            </Button>
            <Button
              variant="secondary"
              icon={RefreshCw}
              loading={loadingTab}
              onClick={() => {
                void loadCore();
                void loadTabData();
              }}
            >
              {translate(lang, 'shell.refresh')}
            </Button>
            {canMutate ? (
              <Button icon={Play} loading={actionBusy === 'sync-now'} disabled={busy || !isOnline} onClick={() => void handleSyncNow()}>
                {translate(lang, 'shell.syncNow')}
              </Button>
            ) : (
              <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
            )}
            {isAdmin && (
              <>
                {onOpenTerminal && (
                  <Button
                    variant="secondary"
                    icon={Terminal}
                    disabled={busy || !isOnline}
                    onClick={() => onOpenTerminal(nodeId)}
                  >
                    {translate(lang, 'node.openTerminal')}
                  </Button>
                )}
                <Button
                  variant="secondary"
                  icon={RotateCcw}
                  disabled={busy || !isOnline}
                  onClick={() => setRestartModal({ mode: 'service', service: 'deka-edge' })}
                >
                  {translate(lang, 'node.restartService')}
                </Button>
                <Button
                  variant="danger"
                  icon={Power}
                  disabled={busy || !isOnline}
                  onClick={() => setRestartModal({ mode: 'vps' })}
                >
                  {translate(lang, 'node.restartVps')}
                </Button>
              </>
            )}
          </>
        }
      />

      {(infoError || peerMeta.unreachable) && (
        <Notice tone="danger" title={translate(lang, 'shell.unreachable')}>
          <span className="font-mono-tabular">{infoError || peerMeta.unreachable?.error}</span>
        </Notice>
      )}

      {reconnectingMsg && (
        <Notice tone="warn" title={translate(lang, 'updates.state.restarting')}>
          {reconnectingMsg}
        </Notice>
      )}

      {feedback && (
        <Notice tone={feedback.kind === 'ok' ? 'ok' : 'danger'} onDismiss={() => setFeedback(null)} dismissLabel={closeLabel}>
          <span className="font-mono-tabular">{feedback.text}</span>
        </Notice>
      )}

      <StatStrip
        lang={lang}
        items={[
          {
            label: translate(lang, 'node.statQps'),
            value: latestMetric ? latestMetric.qps.toFixed(1) : '-',
            sub: latestMetric ? `${latestMetric.avg_latency_ms.toFixed(2)} ms ${translate(lang, 'node.statLatencySub')}` : translate(lang, 'node.statNoMetrics'),
            help: translate(lang, 'help.overviewKpiQps'),
          },
          {
            label: translate(lang, 'overview.kpiCacheHit'),
            value: latestMetric ? `${(latestMetric.l1_hit_ratio * 100).toFixed(1)}%` : '-',
            unit: 'L1',
            sub: latestMetric ? `${(latestMetric.unbound_hit_ratio * 100).toFixed(1)}% Unbound` : translate(lang, 'overview.kpiCacheHitSub'),
            help: translate(lang, 'help.overviewKpiCacheHit'),
          },
          {
            label: translate(lang, 'node.cpuPct'),
            value: latestMetric ? `${latestMetric.cpu_pct.toFixed(1)}%` : '-',
            sub: latestMetric ? `${latestMetric.mem_used_mb.toFixed(0)} / ${latestMetric.mem_total_mb.toFixed(0)} MB` : translate(lang, 'node.memUsage'),
          },
          {
            label: translate(lang, 'overview.colPolicyVer'),
            value: info ? `v${info.applied_policy_version}` : '-',
            unit: info ? `/ v${info.target_policy_version}` : undefined,
            tone: pending ? 'warn' : 'default',
            sub: info?.edge_version ? `${translate(lang, 'node.statEdge')} ${info.edge_version}` : undefined,
            help: translate(lang, 'help.overviewColPolicy'),
          },
        ]}
      />

      <Segmented
        ariaLabel={displayName}
        options={tabs.map((t) => ({ value: t.id, label: translate(lang, t.labelKey) }))}
        value={tab}
        onChange={setTab}
      />

      {tabError && <Notice tone="warn"><span className="font-mono-tabular">{tabError}</span></Notice>}

      {tab === 'overview' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Segmented
              ariaLabel={translate(lang, 'node.chartTraffic')}
              options={[
                { value: 'raw', label: translate(lang, 'node.resolutionRaw') },
                { value: '5m', label: translate(lang, 'node.resolution5m') },
              ]}
              value={resolution}
              onChange={setResolution}
            />
            {metrics && (
              <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'node.droppedEvents')}: {metrics.edge_dropped_events.toLocaleString()}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <MetricsChart lang={lang} theme={theme} title={translate(lang, 'node.chartTraffic')} series={trafficSeries} yAxes={[{ min: 0 }, { min: 0, unit: 'ms' }]} loading={loadingTab} />
            <MetricsChart lang={lang} theme={theme} title={translate(lang, 'node.chartCache')} series={cacheSeries} yAxes={[{ min: 0, max: 100, unit: '%' }]} loading={loadingTab} />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'node.chartPercentiles')}
              helpTip={translate(lang, 'node.chartPercentilesHelp')}
              series={percentileSeries}
              yAxes={[{ min: 0, unit: 'ms' }]}
              loading={loadingTab}
            />
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'node.chartIncidents')}
              helpTip={translate(lang, 'node.chartIncidentsHelp')}
              series={incidentSeries}
              yAxes={[{ min: 0 }]}
              loading={loadingTab}
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <MetricsChart lang={lang} theme={theme} title={translate(lang, 'node.chartResources')} series={resourceSeries} yAxes={[{ min: 0, max: 100, unit: '%' }]} height={185} loading={loadingTab} />
            </div>
            <Panel title={translate(lang, 'node.serviceHealth')}>
              <div className="space-y-3">
                <div className="flex items-center justify-between text-label">
                  <span style={{ color: 'var(--text-secondary)' }}>{translate(lang, 'node.edgeUp')}</span>
                  <StatusBadge variant={metrics?.latest?.edge_up ? 'ok' : 'danger'} dot>
                    {translate(lang, metrics?.latest?.edge_up ? 'node.up' : 'node.down')}
                  </StatusBadge>
                </div>
                <div className="flex items-center justify-between text-label">
                  <span style={{ color: 'var(--text-secondary)' }}>{translate(lang, 'node.unboundUp')}</span>
                  <StatusBadge variant={metrics?.latest?.unbound_up ? 'ok' : 'danger'} dot>
                    {translate(lang, metrics?.latest?.unbound_up ? 'node.up' : 'node.down')}
                  </StatusBadge>
                </div>
                <dl className="m-0">
                  <KeyValue label={translate(lang, 'node.cpuPct')} value={metrics?.latest ? `${metrics.latest.metrics.cpu_pct.toFixed(1)}%` : '-'} />
                  <KeyValue
                    label={translate(lang, 'node.memUsage')}
                    value={metrics?.latest ? `${metrics.latest.metrics.mem_used_mb.toFixed(0)} / ${metrics.latest.metrics.mem_total_mb.toFixed(0)} MB` : '-'}
                  />
                  <KeyValue label={translate(lang, 'node.diskUsage')} value={metrics?.latest ? `${metrics.latest.metrics.disk_used_pct.toFixed(1)}%` : '-'} />
                </dl>
                {metrics?.latest?.last_edge_error && (
                  <div className="font-mono-tabular text-caption" style={{ color: 'var(--danger)' }}>
                    edge: {metrics.latest.last_edge_error}
                  </div>
                )}
                {metrics?.latest?.last_unbound_error && (
                  <div className="font-mono-tabular text-caption" style={{ color: 'var(--danger)' }}>
                    unbound: {metrics.latest.last_unbound_error}
                  </div>
                )}
                {isAdmin && (
                  <div className="flex flex-wrap gap-2 border-t pt-3" style={{ borderColor: 'var(--divider-soft)' }}>
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={RotateCcw}
                      disabled={busy || !isOnline}
                      onClick={() => setRestartModal({ mode: 'service', service: 'deka-edge' })}
                    >
                      deka-edge
                    </Button>
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={RotateCcw}
                      disabled={busy || !isOnline}
                      onClick={() => setRestartModal({ mode: 'service', service: 'unbound' })}
                    >
                      unbound
                    </Button>
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={RotateCcw}
                      disabled={busy || !isOnline}
                      onClick={() => setRestartModal({ mode: 'service', service: 'deka-dns' })}
                    >
                      deka-dns
                    </Button>
                  </div>
                )}
              </div>
            </Panel>
          </div>

          <Panel flush title={`${translate(lang, 'node.nodeAlerts')} (${nodeAlerts.length})`}>
            <DataTable
              caption={translate(lang, 'node.nodeAlerts')}
              columns={alertColumns}
              rows={nodeAlerts}
              rowKey={(al) => al.id}
              loading={loadingTab && nodeAlerts.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'node.emptyAlerts'), hint: translate(lang, 'node.emptyAlertsHint') }}
            />
          </Panel>
        </div>
      )}

      {tab === 'edge' && (
        <div className="space-y-5">
          <Panel
            title={translate(lang, 'node.edgeStatsTitle')}
            actions={
              <>
                <HelpTip lang={lang} text={translate(lang, 'help.edgeFlush')} align="right" />
                {canMutate && (
                  <Button variant="secondary" size="sm" icon={Trash2} loading={actionBusy === 'edge-flush'} disabled={busy} onClick={() => void handleFlushEdge()}>
                    {translate(lang, 'node.flushEdgeCache')}
                  </Button>
                )}
              </>
            }
          >
            {edgeStats ? (
              <div className="space-y-5">
                <StatStrip
                  items={[
                    { label: translate(lang, 'node.snapshotVersion'), value: `v${edgeStats.snapshot_version}` },
                    { label: translate(lang, 'node.rpzSerial'), value: String(edgeStats.komdigi_serial) },
                    { label: translate(lang, 'node.rpzDomains'), value: edgeStats.rpz_domain_count.toLocaleString() },
                    { label: translate(lang, 'node.cacheEntries'), value: edgeStats.cache_entries.toLocaleString() },
                  ]}
                />
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-5">
                  <div className="lg:col-span-3">
                    <h3 className="m-0 mb-1 text-label font-semibold">{translate(lang, 'node.countersTitle')}</h3>
                    <dl className="m-0 grid grid-cols-1 gap-x-8 sm:grid-cols-2">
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
                        <KeyValue key={k} label={counterLabel(k)} value={v.toLocaleString()} />
                      ))}
                    </dl>
                  </div>
                  <div className="lg:col-span-2">
                    <DonutChart
                      lang={lang}
                      theme={theme}
                      title={translate(lang, 'node.chartEdgeBreakdown')}
                      helpTip={translate(lang, 'node.chartEdgeBreakdownHelp')}
                      centerLabel="Edge"
                      height={255}
                      slices={[
                        { name: counterLabel('cache_hits'), value: edgeStats.counters.cache_hits, color: '#1b7f4b' },
                        { name: counterLabel('cache_misses'), value: edgeStats.counters.cache_misses, color: '#0066cc' },
                        { name: counterLabel('blocked_komdigi'), value: edgeStats.counters.blocked_komdigi, color: '#c92a2a' },
                        { name: counterLabel('blocked_custom'), value: edgeStats.counters.blocked_custom, color: '#e8590c' },
                        { name: counterLabel('refused_count'), value: edgeStats.counters.refused_count, color: '#a66200' },
                        { name: 'RRL Drop/Slip', value: edgeStats.counters.rrl_drops + edgeStats.counters.rrl_slips, color: '#7950f2' },
                        { name: counterLabel('reverse_auth_hits'), value: edgeStats.counters.reverse_auth_hits, color: '#0ca678' },
                      ]}
                    />
                  </div>
                </div>
              </div>
            ) : (
              <div className="text-label" style={{ color: 'var(--text-muted)' }}>
                {loadingTab ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
              </div>
            )}
          </Panel>

          {rrlPolicy && (
            <Panel
              title={translate(lang, 'node.rrlPolicyTitle')}
              actions={<StatusBadge variant={rrlPolicy.enabled ? 'ok' : 'neutral'}>{translate(lang, rrlPolicy.enabled ? 'node.enabled' : 'node.disabled')}</StatusBadge>}
            >
              <dl className="m-0 grid grid-cols-1 gap-x-8 sm:grid-cols-2 lg:grid-cols-3">
                <KeyValue label="per_ip_qps" value={String(rrlPolicy.per_ip_qps)} lang={lang} help={translate(lang, 'help.subnetsRrlPerIp')} />
                <KeyValue label="per_prefix_qps" value={String(rrlPolicy.per_prefix_qps)} lang={lang} help={translate(lang, 'help.subnetsRrlPerPrefix')} />
                <KeyValue label="burst" value={String(rrlPolicy.burst)} lang={lang} help={translate(lang, 'help.subnetsRrlBurst')} />
                <KeyValue label="slip_ratio" value={String(rrlPolicy.slip_ratio)} lang={lang} help={translate(lang, 'help.subnetsRrlSlip')} />
                <KeyValue label="ipv4_prefix" value={`/${rrlPolicy.ipv4_prefix_len}`} lang={lang} help={translate(lang, 'help.subnetsRrlV4Prefix')} />
                <KeyValue label="ipv6_prefix" value={`/${rrlPolicy.ipv6_prefix_len}`} lang={lang} help={translate(lang, 'help.subnetsRrlV6Prefix')} />
              </dl>
            </Panel>
          )}
        </div>
      )}

      {tab === 'unbound' && (
        <div className="space-y-5">
          <form onSubmit={handleUnboundApply}>
            <Panel
              title={translate(lang, 'node.unboundConfigTitle')}
              description={
                <span className="font-mono-tabular">
                  {translate(lang, 'node.unboundListen')} {ubConfig.listen_addr} · {translate(lang, 'node.unboundControl')} {ubConfig.control_addr}
                </span>
              }
              actions={<HelpTip lang={lang} text={translate(lang, 'help.unboundSnapshots')} />}
            >
              <div className="space-y-5">
                <div className="grid grid-cols-2 gap-4 lg:grid-cols-6">
                  {numField('ub-threads', translate(lang, 'node.unboundThreads'), translate(lang, 'help.nodeUnboundThreads'), ubConfig.num_threads, 1, (n) => setUbConfig({ ...ubConfig, num_threads: n }), 1, 64)}
                  {numField('ub-msg', translate(lang, 'node.unboundMsgCache'), translate(lang, 'help.nodeUnboundMsg'), ubConfig.msg_cache_size_mb, 16, (n) => setUbConfig({ ...ubConfig, msg_cache_size_mb: n }), 16)}
                  {numField('ub-rrset', translate(lang, 'node.unboundRrsetCache'), translate(lang, 'help.nodeUnboundRrset'), ubConfig.rrset_cache_size_mb, 32, (n) => setUbConfig({ ...ubConfig, rrset_cache_size_mb: n }), 32)}
                  {numField('ub-out', translate(lang, 'node.unboundOutgoing'), translate(lang, 'help.nodeUnboundOutgoing'), ubConfig.outgoing_range, 256, (n) => setUbConfig({ ...ubConfig, outgoing_range: n }), 1024)}
                  {numField('ub-ttl', translate(lang, 'node.unboundServeExpiredTtl'), translate(lang, 'help.nodeUnboundExpiredTtl'), ubConfig.serve_expired_ttl, 0, (n) => setUbConfig({ ...ubConfig, serve_expired_ttl: n }), 0)}
                  {numField('ub-edns', translate(lang, 'node.unboundEdnsBuffer'), translate(lang, 'help.nodeUnboundEdnsBuffer'), ubConfig.edns_buffer_size ?? 0, 0, (n) => setUbConfig({ ...ubConfig, edns_buffer_size: n }), 0, 4096)}
                </div>

                <Field
                  label={translate(lang, 'node.unboundForwarders')}
                  htmlFor="ub-forwarders"
                  lang={lang}
                  help={translate(lang, 'help.nodeUnboundForwarders')}
                >
                  <TextArea
                    id="ub-forwarders"
                    rows={2}
                    disabled={!canMutate}
                    value={ubForwardersText}
                    onChange={(e) => setUbForwardersText(e.target.value)}
                    placeholder={translate(lang, 'node.unboundForwardersPlaceholder')}
                  />
                </Field>

                <fieldset className="m-0 flex flex-wrap gap-x-6 gap-y-3 border-0 p-0">
                  <legend className="sr-only">{translate(lang, 'node.unboundOptions')}</legend>
                  {(
                    [
                      ['so_reuseport', 'node.unboundReuseport', 'help.nodeUnboundReuseport'],
                      ['prefetch', 'node.unboundPrefetch', 'help.nodeUnboundPrefetch'],
                      ['prefetch_key', 'node.unboundPrefetchKey', 'help.nodeUnboundPrefetchKey'],
                      ['qname_minimisation', 'node.unboundQnameMin', 'help.nodeUnboundQnameMin'],
                      ['serve_expired', 'node.unboundServeExpired', 'help.nodeUnboundServeExpired'],
                    ] as const
                  ).map(([field, labelKey, helpKey]) => (
                    <CheckboxField
                      key={field}
                      label={translate(lang, labelKey)}
                      checked={ubConfig[field]}
                      disabled={!canMutate}
                      onChange={(checked) => setUbConfig({ ...ubConfig, [field]: checked })}
                      lang={lang}
                      help={translate(lang, helpKey)}
                    />
                  ))}
                  <CheckboxField
                    label={translate(lang, 'node.unboundForwardFirst')}
                    checked={Boolean(ubConfig.forward_first)}
                    disabled={!canMutate || ubForwardersText.trim().length === 0}
                    onChange={(checked) => setUbConfig({ ...ubConfig, forward_first: checked })}
                    lang={lang}
                    help={translate(lang, 'help.nodeUnboundForwardFirst')}
                  />
                  <CheckboxField
                    label={translate(lang, 'node.unboundDisableDnssec')}
                    checked={Boolean(ubConfig.disable_dnssec)}
                    disabled={!canMutate}
                    onChange={(checked) => setUbConfig({ ...ubConfig, disable_dnssec: checked })}
                    lang={lang}
                    help={translate(lang, 'help.nodeUnboundDisableDnssec')}
                  />
                </fieldset>

                {canMutate && (
                  <div className="flex flex-wrap items-end gap-3 border-t pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                    <div className="min-w-56 flex-1">
                      <Field label={translate(lang, 'node.unboundNote')} htmlFor="ub-note" lang={lang} help={translate(lang, 'help.nodeUnboundNote')}>
                        <TextInput id="ub-note" type="text" value={ubNote} onChange={(e) => setUbNote(e.target.value)} placeholder={translate(lang, 'node.unboundNotePlaceholder')} />
                      </Field>
                    </div>
                    <Button type="submit" icon={CheckCircle2} loading={actionBusy === 'ub-apply'} disabled={busy}>
                      {translate(lang, 'node.unboundApply')}
                    </Button>
                  </div>
                )}
              </div>
            </Panel>
          </form>

          {canMutate && (
            <Panel title={translate(lang, 'node.unboundFlush')}>
              <div className="flex flex-wrap items-end gap-3">
                <div className="min-w-56 flex-1">
                  <Field label={translate(lang, 'node.unboundFlushZonePlaceholder')} htmlFor="ub-flush-zone" lang={lang} help={translate(lang, 'help.nodeUnboundFlushZone')}>
                    <TextInput id="ub-flush-zone" type="text" value={ubFlushZone} onChange={(e) => setUbFlushZone(e.target.value)} placeholder="example.com" />
                  </Field>
                </div>
                <Button variant="secondary" icon={Trash2} loading={actionBusy === 'ub-flush'} disabled={busy} onClick={() => void handleUnboundFlush()}>
                  {translate(lang, 'node.unboundFlush')}
                </Button>
              </div>
            </Panel>
          )}

          <Panel flush title={`${translate(lang, 'node.unboundSnapshotsTitle')} (${snapshots.length}/50)`}>
            <DataTable
              caption={translate(lang, 'node.unboundSnapshotsTitle')}
              columns={snapshotColumns}
              rows={snapshots}
              rowKey={(snap) => snap.id}
              loading={loadingTab && snapshots.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'node.emptySnapshots'), hint: translate(lang, 'node.emptySnapshotsHint') }}
            />
          </Panel>
        </div>
      )}

      {tab === 'rpz' && (
        <Panel
          flush
          title={translate(lang, 'node.rpzTitle')}
          actions={
            <>
              <HelpTip lang={lang} text={translate(lang, 'help.rpzSync')} />
              {canMutate && (
                <Button icon={RefreshCw} loading={actionBusy === 'rpz-sync'} disabled={busy} onClick={() => void handleRpzSync()}>
                  {translate(lang, 'node.rpzTrigger')}
                </Button>
              )}
            </>
          }
        >
          <DataTable
            caption={translate(lang, 'node.rpzTitle')}
            columns={rpzColumns}
            rows={rpzSources?.sources ?? []}
            rowKey={(row) => row.source.id}
            loading={loadingTab && !rpzSources}
            loadingLabel={translate(lang, 'common.loading')}
            empty={{ title: translate(lang, 'rpz.srcEmpty'), hint: translate(lang, 'rpz.srcEmptyHint') }}
          />
        </Panel>
      )}

      {tab === 'dig' && (
        <DigPanel lang={lang} mode="cluster" nodeId={nodeId} nodes={overview?.nodes.map((n) => ({ node_id: n.node_id, name: n.name }))} allowModeSwitch />
      )}

      {tab === 'logs' && (
        <div className="space-y-5">
          <Panel
            flush
            title={translate(lang, 'overview.diffModalTitle')}
            actions={policyDiff && <StatusBadge variant={variantForStatus(policyDiff.sync_status)} dot>v{policyDiff.applied_version} / v{policyDiff.target_version}</StatusBadge>}
          >
            <DataTable
              caption={translate(lang, 'overview.diffModalTitle')}
              columns={policyColumns}
              rows={policyDiff?.policies ?? []}
              rowKey={(pol) => pol.key}
              loading={loadingTab && !policyDiff}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'common.noData') }}
            />
          </Panel>

          <Panel
            flush
            title={translate(lang, 'overview.auditTitle')}
            actions={
              <Segmented
                ariaLabel={translate(lang, 'overview.auditTitle')}
                options={[
                  { value: 'node', label: translate(lang, 'node.auditNodeOnly') },
                  { value: 'all', label: translate(lang, 'node.auditAllCluster') },
                ]}
                value={auditNodeOnly ? 'node' : 'all'}
                onChange={(v) => setAuditNodeOnly(v === 'node')}
              />
            }
          >
            <div className="max-h-96 overflow-y-auto">
              <DataTable
                caption={translate(lang, 'overview.auditTitle')}
                columns={auditColumns}
                rows={filteredAuditLogs}
                rowKey={(log) => log.id}
                loading={loadingTab && auditLogs.length === 0}
                loadingLabel={translate(lang, 'common.loading')}
                empty={{ title: translate(lang, 'node.emptyAudit') }}
              />
            </div>
          </Panel>

          {canMutate && (
            <Panel
              title={translate(lang, 'logs.title')}
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <div className="w-36">
                    <Select
                      aria-label={translate(lang, 'logs.unit')}
                      value={svcLogUnit}
                      onChange={(e) => setSvcLogUnit(e.target.value as 'deka-dns' | 'deka-edge' | 'unbound')}
                    >
                      <option value="deka-dns">deka-dns</option>
                      <option value="deka-edge">deka-edge</option>
                      <option value="unbound">unbound</option>
                    </Select>
                  </div>
                  <div className="w-24">
                    <Select
                      aria-label={translate(lang, 'logs.lines')}
                      value={svcLogLines}
                      onChange={(e) => setSvcLogLines(Number(e.target.value))}
                    >
                      {[50, 150, 300, 500].map((n) => (
                        <option key={n} value={n}>{n}</option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-44">
                    <TextInput
                      type="text"
                      aria-label={translate(lang, 'logs.grep')}
                      value={svcLogGrep}
                      onChange={(e) => setSvcLogGrep(e.target.value)}
                      placeholder={translate(lang, 'logs.grepPlaceholder')}
                    />
                  </div>
                  <Button size="sm" variant="secondary" icon={RefreshCw} loading={svcLogLoading} onClick={() => void loadServiceLogs()}>
                    {translate(lang, 'logs.refresh')}
                  </Button>
                </div>
              }
            >
              {svcLogErr && <Notice tone="danger">{svcLogErr}</Notice>}
              {svcLogs && svcLogs.length > 0 ? (
                <pre
                  className="m-0 max-h-96 overflow-auto rounded-ctl border p-3 font-mono-tabular text-caption leading-[1.55]"
                  style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-inset)', color: 'var(--text-primary)' }}
                >
                  {svcLogs.join('\n')}
                </pre>
              ) : (
                <div className="text-label" style={{ color: 'var(--text-muted)' }}>
                  {svcLogLoading ? translate(lang, 'common.loading') : translate(lang, 'logs.empty')}
                </div>
              )}
            </Panel>
          )}
        </div>
      )}

      {tab === 'config' && (
        <div className="space-y-5">
          <form onSubmit={(e) => void handleSaveNodeConfig(e)}>
            <Panel
              title={translate(lang, 'node.configTitle')}
              description={translate(lang, 'node.configDesc')}
              actions={
                isAdmin ? (
                  <Button type="submit" size="sm" icon={Save} loading={actionBusy === 'node-config'} disabled={busy || !isOnline}>
                    {actionBusy === 'node-config' ? translate(lang, 'node.configSaving') : translate(lang, 'node.configSave')}
                  </Button>
                ) : (
                  <StatusBadge variant="neutral">{translate(lang, 'node.configAdminOnly')}</StatusBadge>
                )
              }
            >
              <div className="space-y-5">
                {!isAdmin && <Notice tone="info">{translate(lang, 'node.configAdminOnly')}</Notice>}

                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <Field label={translate(lang, 'node.configName')} htmlFor="nc-name" lang={lang} help={translate(lang, 'help.nodeName')}>
                    <TextInput
                      id="nc-name"
                      type="text"
                      disabled={!isAdmin}
                      value={cfgName}
                      onChange={(e) => {
                        setCfgName(e.target.value);
                        setCfgDirty(true);
                      }}
                      placeholder="ns1-jkt"
                    />
                  </Field>
                  <Field label={translate(lang, 'node.configRole')} htmlFor="nc-role" lang={lang} help={translate(lang, 'help.nodeRole')}>
                    <Select
                      id="nc-role"
                      disabled={!isAdmin}
                      value={cfgRole}
                      onChange={(e) => {
                        setCfgRole(e.target.value as NodeRole);
                        setCfgDirty(true);
                      }}
                    >
                      <option value="rpz_puller">rpz_puller</option>
                      <option value="rpz_mirror">rpz_mirror</option>
                      <option value="resolver">resolver</option>
                    </Select>
                  </Field>
                  <Field label={translate(lang, 'node.configAdvertise')} htmlFor="nc-adv" lang={lang} help={translate(lang, 'help.nodeAdvertise')}>
                    <TextInput
                      id="nc-adv"
                      type="text"
                      disabled={!isAdmin}
                      value={cfgAdvertise}
                      onChange={(e) => {
                        setCfgAdvertise(e.target.value);
                        setCfgDirty(true);
                      }}
                      placeholder="10.10.0.11:8443"
                    />
                  </Field>
                </div>

                <dl className="m-0 grid grid-cols-1 gap-x-8 border-t pt-4 sm:grid-cols-3" style={{ borderColor: 'var(--divider-soft)' }}>
                  <KeyValue label={translate(lang, 'node.configNodeId')} value={info?.node_id ?? nodeId} lang={lang} help={translate(lang, 'help.nodeId')} />
                  <KeyValue label={translate(lang, 'node.configClusterId')} value={info?.cluster_id ?? '-'} lang={lang} help={translate(lang, 'help.nodeClusterId')} />
                  <KeyValue label={translate(lang, 'node.configEdgeVersion')} value={info?.edge_version || '-'} lang={lang} help={translate(lang, 'help.nodeEdgeVer')} />
                </dl>
              </div>
            </Panel>
          </form>

          <Panel
            title={translate(lang, 'node.powerTitle')}
            description={translate(lang, 'node.powerDesc')}
            actions={
              <div className="inline-flex items-center gap-2">
                <HelpTip lang={lang} text={translate(lang, 'help.powerRestartService')} />
                <HelpTip lang={lang} text={translate(lang, 'help.powerRestartVps')} />
              </div>
            }
          >
            {!isAdmin ? (
              <Notice tone="info">{translate(lang, 'node.configAdminOnly')}</Notice>
            ) : (
              <div className="flex flex-wrap items-center gap-3">
                <Button
                  variant="secondary"
                  icon={RotateCcw}
                  disabled={busy || !isOnline}
                  onClick={() => setRestartModal({ mode: 'service', service: 'deka-edge' })}
                >
                  {translate(lang, 'node.restartService')}
                </Button>
                <Button
                  variant="danger"
                  icon={Power}
                  disabled={busy || !isOnline}
                  onClick={() => setRestartModal({ mode: 'vps' })}
                >
                  {translate(lang, 'node.restartVps')}
                </Button>
              </div>
            )}
          </Panel>
        </div>
      )}

      {expandedSnap && (
        <Modal size="lg" title={`${translate(lang, 'node.unboundSnapshotsTitle')} · ${expandedSnap.id}`} closeLabel={closeLabel} onClose={() => setExpandedSnapId(null)}>
          <pre className="m-0 max-h-[60vh] overflow-auto rounded-ctl border p-4 font-mono-tabular text-caption" style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}>
            {expandedSnap.config_text}
          </pre>
        </Modal>
      )}

      {expandedPolicy && (
        <Modal size="lg" title={policyKeyLabel(expandedPolicy.key)} closeLabel={closeLabel} onClose={() => setExpandedPolicyKey(null)}>
          <pre className="m-0 max-h-[60vh] overflow-auto rounded-ctl border p-4 font-mono-tabular text-caption" style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}>
            {formatJsonPretty(expandedPolicy.payload_json)}
          </pre>
        </Modal>
      )}
      {restartModal && (
        <NodeRestartModal
          lang={lang}
          nodeId={nodeId}
          nodeName={displayName}
          initialMode={restartModal.mode}
          initialService={restartModal.service}
          onClose={() => setRestartModal(null)}
          onSuccess={(res) => void handleRestartSuccess(res)}
        />
      )}
    </div>
  );
}
