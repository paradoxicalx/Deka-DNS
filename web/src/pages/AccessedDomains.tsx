import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  Download,
  Filter,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import type {
  AuthMeResponse,
  ClusterOverview,
  DomainHourlyStat,
  EdgeQueryEvent,
  NodeQueryEventRow,
  Peer,
  QuickActionResponse,
  StreamFilter,
  StreamMessage,
  TelemetrySummary,
  UnreachablePeer,
} from '../lib/types';
import { DomainDrilldown } from '../components/DomainDrilldown';
import { HelpTip } from '../components/HelpTip';
import { MetricsChart } from '../components/MetricsChart';
import type { Theme } from '../components/Shell';
import { StatusBadge, type BadgeVariant } from '../components/StatusBadge';

type RangePreset = 'realtime' | '15m' | '1h' | '24h' | '7d' | '30d' | 'custom';
type ExplorerTab = 'live' | 'grouped' | 'raw';

interface AccessedDomainsProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onRefreshCluster: () => Promise<void>;
}

interface FilterState {
  domain: string;
  clientIp: string;
  subnetGroup: string;
  qtype: string;
  rcode: string;
  action: string;
  onlyBlocked: boolean;
}

const EMPTY_FILTERS: FilterState = {
  domain: '',
  clientIp: '',
  subnetGroup: '',
  qtype: '',
  rcode: '',
  action: '',
  onlyBlocked: false,
};

const MAX_LIVE_ROWS = 300;
const PAGE_SIZE = 50;

const QTYPE_OPTIONS = ['', 'A', 'AAAA', 'HTTPS', 'SVCB', 'PTR', 'TXT', 'MX', 'CNAME', 'NS', 'SOA'] as const;
const RCODE_OPTIONS = ['', 'NOERROR', 'NXDOMAIN', 'REFUSED', 'SERVFAIL', 'FORMERR'] as const;
const ACTION_OPTIONS = [
  '',
  'allow',
  'block',
  'blocked',
  'block_page_redirect',
  'nx_domain',
  'no_data',
  'cname_block',
  'cname',
  'override',
  'refuse',
  'servfail',
  'formerr',
  'rrl_slip',
  'rrl_drop',
  'reverse_auth',
] as const;

function isValidIpOrCidr(raw: string): boolean {
  const s = raw.trim();
  if (!s) return true;
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  if (parts.length === 2) {
    const prefix = Number(parts[1]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  }
  // Basic IPv4 or IPv6 syntax check before sending to backend CompileFilter
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
  if (ipv4) {
    const validOctets = ip.split('.').every((o) => {
      const n = Number(o);
      return n >= 0 && n <= 255;
    });
    if (!validOctets) return false;
    if (parts.length === 2 && Number(parts[1]) > 32) return false;
    return true;
  }
  // IPv6 contains ':' and hex/dots
  if (ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip)) {
    return true;
  }
  return false;
}

function actionVariant(action: string, ruleSource: string): BadgeVariant {
  const a = action.toLowerCase().trim();
  const rs = ruleSource.toLowerCase().trim();
  if (
    a === 'block' ||
    a === 'blocked' ||
    a === 'block_page_redirect' ||
    a === 'nx_domain' ||
    a === 'no_data' ||
    a === 'cname_block' ||
    a === 'cname' ||
    a === 'refuse' ||
    a === 'servfail' ||
    a === 'formerr' ||
    rs === 'wire_parse' ||
    rs === 'custom' ||
    rs === 'custom_blocklist' ||
    rs === 'komdigi' ||
    rs === 'komdigi_rpz'
  ) {
    return 'danger';
  }
  if (a === 'rrl_slip' || a === 'rrl_drop') return 'warn';
  if (a === 'override' || a === 'reverse_auth') return 'info';
  return 'ok';
}

function rcodeVariant(rcode: string): BadgeVariant {
  switch (rcode.toUpperCase()) {
    case 'NOERROR':
      return 'ok';
    case 'NXDOMAIN':
      return 'warn';
    case 'REFUSED':
    case 'SERVFAIL':
    case 'FORMERR':
      return 'danger';
    default:
      return 'neutral';
  }
}

function formatTs(tsSec: number): string {
  if (!tsSec) return '-';
  return new Date(tsSec * 1000).toLocaleString(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function toLocalDatetimeInput(tsSec: number): string {
  const d = new Date(tsSec * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function computeRangeSeconds(preset: RangePreset, customFrom: string, customTo: string): { from?: number; to?: number } {
  const now = Math.floor(Date.now() / 1000);
  switch (preset) {
    case '15m':
      return { from: now - 15 * 60, to: now };
    case '1h':
      return { from: now - 3600, to: now };
    case '24h':
      return { from: now - 86400, to: now };
    case '7d':
      return { from: now - 7 * 86400, to: now };
    case '30d':
      return { from: now - 30 * 86400, to: now };
    case 'custom': {
      const f = customFrom ? Math.floor(new Date(customFrom).getTime() / 1000) : undefined;
      const t = customTo ? Math.floor(new Date(customTo).getTime() / 1000) : undefined;
      return {
        from: f && Number.isFinite(f) ? f : undefined,
        to: t && Number.isFinite(t) ? t : undefined,
      };
    }
    default:
      return { from: now - 3600, to: now };
  }
}

interface LiveEventRow extends EdgeQueryEvent {
  _key: string;
}

export function AccessedDomains({
  lang,
  theme,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: AccessedDomainsProps) {
  const [scopeNode, setScopeNode] = useState<string>('cluster');
  const [range, setRange] = useState<RangePreset>('1h');
  const [tab, setTab] = useState<ExplorerTab>('grouped');
  const [customFrom, setCustomFrom] = useState<string>(() => toLocalDatetimeInput(Math.floor(Date.now() / 1000) - 3600));
  const [customTo, setCustomTo] = useState<string>(() => toLocalDatetimeInput(Math.floor(Date.now() / 1000)));

  const [draftFilters, setDraftFilters] = useState<FilterState>(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState<FilterState>(EMPTY_FILTERS);

  // Historical data
  const [summary, setSummary] = useState<TelemetrySummary | null>(null);
  const [domains, setDomains] = useState<DomainHourlyStat[]>([]);
  const [domainsTotal, setDomainsTotal] = useState(0);
  const [domainsOffset, setDomainsOffset] = useState(0);

  const [queries, setQueries] = useState<NodeQueryEventRow[]>([]);
  const [queriesTotal, setQueriesTotal] = useState(0);
  const [queriesOffset, setQueriesOffset] = useState(0);

  const [unreachable, setUnreachable] = useState<UnreachablePeer[]>([]);
  const [loading, setLoading] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);

  // Breakdown UI sub-tabs
  const [clientView, setClientView] = useState<'clients' | 'subnets'>('clients');
  const [topDomainView, setTopDomainView] = useState<'accessed' | 'blocked'>('accessed');

  // WebSocket Live Stream state
  const wsRef = useRef<WebSocket | null>(null);
  const liveSeqRef = useRef(0);
  const [wsStatus, setWsStatus] = useState<'idle' | 'connecting' | 'open' | 'closed' | 'error'>('idle');
  const [wsError, setWsError] = useState<string | null>(null);
  const [wsPaused, setWsPaused] = useState(false);
  const [wsMaxPerSec, setWsMaxPerSec] = useState(50);
  const [wsDropped, setWsDropped] = useState(0);
  const [liveRows, setLiveRows] = useState<LiveEventRow[]>([]);
  const [wsReconnectTick, setWsReconnectTick] = useState(0);

  // Drilldown & Export state
  const [drilldownDomain, setDrilldownDomain] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [quickToast, setQuickToast] = useState<QuickActionResponse | null>(null);

  const nodeOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of peers) {
      map.set(p.node_id, p.name || p.node_id);
    }
    for (const n of overview?.nodes ?? []) {
      map.set(n.node_id, n.name || n.node_id);
    }
    return Array.from(map.entries())
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [overview, peers]);

  const activeTimeRange = useMemo(
    () => computeRangeSeconds(range, customFrom, customTo),
    [customFrom, customTo, range],
  );

  // Load historical telemetry when range !== 'realtime'
  const fetchHistorical = useCallback(async () => {
    if (range === 'realtime') return;

    setLoading(true);
    setDataError(null);
    const { from, to } = computeRangeSeconds(range, customFrom, customTo);
    const unreachableMap = new Map<string, UnreachablePeer>();

    try {
      const sumPromise =
        scopeNode === 'cluster'
          ? api.clusterTelemetrySummary({ from, to, top: 20 })
          : api.nodeTelemetrySummary(scopeNode, { from, to, top: 20 });

      const domPromise =
        scopeNode === 'cluster'
          ? api.clusterTelemetryDomains({
              from,
              to,
              search: appliedFilters.domain || undefined,
              only_blocked: appliedFilters.onlyBlocked || undefined,
              limit: PAGE_SIZE,
              offset: domainsOffset,
            })
          : api.nodeTelemetryDomains(scopeNode, {
              from,
              to,
              search: appliedFilters.domain || undefined,
              only_blocked: appliedFilters.onlyBlocked || undefined,
              limit: PAGE_SIZE,
              offset: domainsOffset,
            });

      const qPromise =
        scopeNode === 'cluster'
          ? api.clusterTelemetryQueries({
              from,
              to,
              domain: appliedFilters.domain || undefined,
              client_ip: appliedFilters.clientIp || undefined,
              subnet_group: appliedFilters.subnetGroup || undefined,
              qtype: appliedFilters.qtype || undefined,
              rcode: appliedFilters.rcode || undefined,
              action: appliedFilters.action || undefined,
              only_blocked: appliedFilters.onlyBlocked || undefined,
              limit: PAGE_SIZE,
              offset: queriesOffset,
            })
          : api.nodeTelemetryQueries(scopeNode, {
              from,
              to,
              domain: appliedFilters.domain || undefined,
              client_ip: appliedFilters.clientIp || undefined,
              subnet_group: appliedFilters.subnetGroup || undefined,
              qtype: appliedFilters.qtype || undefined,
              rcode: appliedFilters.rcode || undefined,
              action: appliedFilters.action || undefined,
              only_blocked: appliedFilters.onlyBlocked || undefined,
              limit: PAGE_SIZE,
              offset: queriesOffset,
            });

      const [sumRes, domRes, qRes] = await Promise.all([sumPromise, domPromise, qPromise]);
      setSummary(sumRes);
      if ('unreachable' in sumRes && Array.isArray(sumRes.unreachable)) {
        for (const u of sumRes.unreachable) unreachableMap.set(u.node_id, u);
      }

      setDomains(domRes.domains);
      if ('total' in domRes && typeof domRes.total === 'number') {
        setDomainsTotal(domRes.total);
      } else {
        setDomainsTotal(domRes.domains.length);
      }
      if ('unreachable' in domRes && Array.isArray(domRes.unreachable)) {
        for (const u of domRes.unreachable) unreachableMap.set(u.node_id, u);
      }

      setQueries(qRes.queries);
      setQueriesTotal(qRes.total);
      if ('unreachable' in qRes && Array.isArray(qRes.unreachable)) {
        for (const u of qRes.unreachable) unreachableMap.set(u.node_id, u);
      }

      setUnreachable(Array.from(unreachableMap.values()));
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Failed to load telemetry');
    } finally {
      setLoading(false);
    }
  }, [
    appliedFilters,
    customFrom,
    customTo,
    domainsOffset,
    queriesOffset,
    range,
    scopeNode,
  ]);

  useEffect(() => {
    void fetchHistorical();
  }, [fetchHistorical]);

  // Build StreamFilter payload for WebSocket
  const currentStreamFilter = useMemo<StreamFilter>(
    () => ({
      domain: appliedFilters.domain || undefined,
      client_ip: appliedFilters.clientIp || undefined,
      subnet_group: appliedFilters.subnetGroup || undefined,
      qtype: appliedFilters.qtype || undefined,
      rcode: appliedFilters.rcode || undefined,
      action: appliedFilters.action || undefined,
      only_blocked: appliedFilters.onlyBlocked || undefined,
      max_per_sec: wsMaxPerSec,
      paused: wsPaused || undefined,
    }),
    [appliedFilters, wsMaxPerSec, wsPaused],
  );

  // Keep latest filter and lang in refs so WS reconnect/open don't tear down on lang toggle
  const initialWsFilterRef = useRef<StreamFilter>(currentStreamFilter);
  initialWsFilterRef.current = currentStreamFilter;
  const langRef = useRef<Lang>(lang);
  langRef.current = lang;

  // WebSocket lifecycle: connect ONLY in realtime mode; ALWAYS ws.close() on cleanup!
  useEffect(() => {
    if (range !== 'realtime') {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      setWsStatus('idle');
      return;
    }

    const initFilter = initialWsFilterRef.current;
    if (initFilter.client_ip && !isValidIpOrCidr(initFilter.client_ip)) {
      setWsStatus('error');
      setWsError(translate(langRef.current, 'explorer.wsInvalidCidr'));
      return;
    }

    setWsStatus('connecting');
    setWsError(null);
    setWsDropped(0);

    const url =
      scopeNode === 'cluster'
        ? api.localWsQueriesUrl(initFilter)
        : api.nodeWsQueriesUrl(scopeNode, initFilter);

    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => {
      if (wsRef.current !== ws) return;
      setWsStatus('open');
      setWsError(null);
      const latest = initialWsFilterRef.current;
      if (!latest.client_ip || isValidIpOrCidr(latest.client_ip)) {
        ws.send(
          JSON.stringify({
            domain: latest.domain ?? '',
            client_ip: latest.client_ip ?? '',
            subnet_group: latest.subnet_group ?? '',
            qtype: latest.qtype ?? '',
            rcode: latest.rcode ?? '',
            action: latest.action ?? '',
            only_blocked: Boolean(latest.only_blocked),
            max_per_sec: latest.max_per_sec ?? 50,
            paused: Boolean(latest.paused),
          }),
        );
      }
    };

    ws.onmessage = (ev) => {
      if (wsRef.current !== ws) return;
      try {
        const msg = JSON.parse(String(ev.data)) as StreamMessage;
        if (typeof msg.dropped === 'number') {
          setWsDropped(msg.dropped);
        }
        if (msg.event) {
          liveSeqRef.current += 1;
          const row: LiveEventRow = {
            ...msg.event,
            _key: `${msg.event.ts}-${liveSeqRef.current}`,
          };
          setLiveRows((prev) => [row, ...prev].slice(0, MAX_LIVE_ROWS));
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onerror = () => {
      if (wsRef.current !== ws) return;
      setWsStatus('error');
      setWsError(translate(langRef.current, 'explorer.wsConnError'));
    };

    ws.onclose = (ev) => {
      if (wsRef.current !== ws) return;
      if (ev.code !== 1000) {
        setWsStatus('closed');
        if (!ev.wasClean) {
          setWsError(
            `${translate(langRef.current, 'explorer.wsClosedPrefix')} (code ${ev.code}${ev.reason ? `: ${ev.reason}` : ''})`,
          );
        }
      } else {
        setWsStatus('closed');
      }
    };

    return () => {
      if (wsRef.current === ws) {
        wsRef.current = null;
      }
      ws.close(1000, 'unmount or scope change');
    };
  }, [range, scopeNode, wsReconnectTick]);

  // Send live StreamFilter patch over open WebSocket on pause/resume or filter changes
  useEffect(() => {
    if (range !== 'realtime') return;
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;

    if (appliedFilters.clientIp && !isValidIpOrCidr(appliedFilters.clientIp)) {
      setWsError(translate(langRef.current, 'explorer.wsInvalidCidr'));
      return;
    }
    setWsError(null);

    const patch: StreamFilter = {
      domain: appliedFilters.domain,
      client_ip: appliedFilters.clientIp,
      subnet_group: appliedFilters.subnetGroup,
      qtype: appliedFilters.qtype,
      rcode: appliedFilters.rcode,
      action: appliedFilters.action,
      only_blocked: appliedFilters.onlyBlocked,
      max_per_sec: wsMaxPerSec,
      paused: wsPaused,
    };
    ws.send(JSON.stringify(patch));
  }, [appliedFilters, range, wsMaxPerSec, wsPaused]);

  const handleRangeSelect = (next: RangePreset) => {
    setRange(next);
    setDomainsOffset(0);
    setQueriesOffset(0);
    setWsError(null);
    setDataError(null);
    if (next === 'realtime') {
      setTab('live');
    } else if (tab === 'live') {
      setTab('grouped');
    }
  };

  const handleTabSelect = (nextTab: ExplorerTab) => {
    setTab(nextTab);
    setWsError(null);
    setDataError(null);
    if (nextTab === 'live' && range !== 'realtime') {
      setRange('realtime');
    } else if (nextTab !== 'live' && range === 'realtime') {
      setRange('1h');
    }
  };

  const handleApplyFilters = (e?: FormEvent) => {
    e?.preventDefault();
    if (range === 'realtime' && draftFilters.clientIp && !isValidIpOrCidr(draftFilters.clientIp)) {
      setWsError(translate(lang, 'explorer.wsInvalidCidr'));
      return;
    }
    setWsError(null);
    setDataError(null);
    setDomainsOffset(0);
    setQueriesOffset(0);
    setAppliedFilters({ ...draftFilters });
  };

  const handleResetFilters = () => {
    setDraftFilters(EMPTY_FILTERS);
    setAppliedFilters(EMPTY_FILTERS);
    setDomainsOffset(0);
    setQueriesOffset(0);
    setWsError(null);
    setDataError(null);
  };

  const applyQuickFilter = (patch: Partial<FilterState>) => {
    const next = { ...draftFilters, ...patch };
    setDraftFilters(next);
    setAppliedFilters(next);
    setDomainsOffset(0);
    setQueriesOffset(0);
    if (range === 'realtime') {
      return;
    }
    setTab('raw');
  };

  const handleExport = async (format: 'csv' | 'json') => {
    setExportBusy(true);
    setExportError(null);
    try {
      const exportScope: 'domains' | 'queries' = tab === 'grouped' ? 'domains' : 'queries';
      const { from, to } = range === 'realtime' ? {} : activeTimeRange;
      const params = {
        format,
        scope: exportScope,
        from,
        to,
        domain: appliedFilters.domain || undefined,
        client_ip: appliedFilters.clientIp || undefined,
        subnet_group: appliedFilters.subnetGroup || undefined,
        qtype: appliedFilters.qtype || undefined,
        rcode: appliedFilters.rcode || undefined,
        action: appliedFilters.action || undefined,
        only_blocked: appliedFilters.onlyBlocked || undefined,
      };
      const url =
        scopeNode === 'cluster'
          ? api.clusterTelemetryExportUrl(params)
          : api.nodeTelemetryExportUrl(scopeNode, params);

      const res = await fetch(url, { credentials: 'same-origin' });
      if (!res.ok) {
        const txt = await res.text();
        throw new Error(txt || `Export failed (${res.status})`);
      }

      const blob = await res.blob();
      const cd = res.headers.get('Content-Disposition') || '';
      const match = /filename="?([^";]+)"?/i.exec(cd);
      const fallbackName = `deka-dns-${scopeNode}-${exportScope}.${format}`;
      const filename = match?.[1] || fallbackName;

      const blobUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = blobUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(blobUrl);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExportBusy(false);
    }
  };

  const hourlyChartSeries = useMemo(() => {
    if (!summary || summary.hourly_series.length === 0) return [];
    return [
      {
        name: translate(lang, 'explorer.colTotal'),
        color: '#06b6d4',
        area: true,
        data: summary.hourly_series.map((p) => [p.hour_ts, p.total_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colBlocked'),
        color: '#ef4444',
        data: summary.hourly_series.map((p) => [p.hour_ts, p.blocked_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colCacheHit'),
        color: '#10b981',
        data: summary.hourly_series.map((p) => [p.hour_ts, p.cache_hit_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colErrors'),
        color: '#f59e0b',
        dashed: true,
        data: summary.hourly_series.map((p) => [p.hour_ts, p.error_count] as [number, number]),
      },
    ];
  }, [lang, summary]);

  const wsBadgeVariant: BadgeVariant =
    wsStatus === 'open'
      ? wsPaused
        ? 'warn'
        : 'ok'
      : wsStatus === 'connecting'
        ? 'info'
        : 'danger';

  const wsStatusLabel =
    wsStatus === 'open'
      ? wsPaused
        ? translate(lang, 'explorer.wsPaused')
        : translate(lang, 'explorer.wsConnected')
      : wsStatus === 'connecting'
        ? translate(lang, 'explorer.wsConnecting')
        : translate(lang, 'explorer.wsDisconnected');

  return (
    <div className="space-y-3">
      {/* Header & Controls */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          <h1 className="m-0 text-sm font-bold">{translate(lang, 'explorer.title')}</h1>
          <HelpTip lang={lang} text={translate(lang, 'help.accessedRealtime')} />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Scope Selector */}
          <select
            aria-label={translate(lang, 'common.node')}
            value={scopeNode}
            onChange={(e) => {
              setScopeNode(e.target.value);
              setDomainsOffset(0);
              setQueriesOffset(0);
            }}
            className="rounded border px-2 py-1 text-xs font-mono-tabular outline-none cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-primary)',
            }}
          >
            <option value="cluster">{translate(lang, 'explorer.scopeCluster')}</option>
            {nodeOptions.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.id})
              </option>
            ))}
          </select>

          {/* Range Presets */}
          <div
            className="inline-flex flex-wrap items-center rounded border p-0.5 text-[11px] font-mono-tabular"
            style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
          >
            {(
              [
                ['realtime', 'explorer.rangeRealtime'],
                ['15m', 'explorer.range15m'],
                ['1h', 'explorer.range1h'],
                ['24h', 'explorer.range24h'],
                ['7d', 'explorer.range7d'],
                ['30d', 'explorer.range30d'],
                ['custom', 'explorer.rangeCustom'],
              ] as const
            ).map(([key, labelKey]) => {
              const active = range === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => handleRangeSelect(key)}
                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 cursor-pointer"
                  style={{
                    backgroundColor: active ? 'var(--accent)' : 'transparent',
                    color: active ? '#04111a' : 'var(--text-secondary)',
                    fontWeight: active ? 700 : 500,
                  }}
                >
                  {key === 'realtime' && <Radio className="h-3 w-3" />}
                  <span>{translate(lang, labelKey)}</span>
                </button>
              );
            })}
          </div>

          {/* Export Buttons */}
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={exportBusy}
              onClick={() => void handleExport('csv')}
              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-xs font-medium hover:opacity-85 disabled:opacity-50 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface-2)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              <Download className="h-3 w-3" />
              <span>{translate(lang, 'explorer.exportCsv')}</span>
            </button>
            <button
              type="button"
              disabled={exportBusy}
              onClick={() => void handleExport('json')}
              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-xs font-medium hover:opacity-85 disabled:opacity-50 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface-2)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              <Download className="h-3 w-3" />
              <span>{translate(lang, 'explorer.exportJson')}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Custom Time Range Picker */}
      {range === 'custom' && (
        <div
          className="flex flex-wrap items-center gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <span style={{ color: 'var(--text-muted)' }}>From:</span>
          <input
            type="datetime-local"
            value={customFrom}
            onChange={(e) => setCustomFrom(e.target.value)}
            className="rounded border px-2 py-1"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          />
          <span style={{ color: 'var(--text-muted)' }}>To:</span>
          <input
            type="datetime-local"
            value={customTo}
            onChange={(e) => setCustomTo(e.target.value)}
            className="rounded border px-2 py-1"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          />
          <button
            type="button"
            onClick={() => void fetchHistorical()}
            className="inline-flex items-center gap-1 rounded px-2.5 py-1 font-semibold cursor-pointer"
            style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
          >
            <RefreshCw className="h-3 w-3" />
            <span>{translate(lang, 'explorer.applyFilters')}</span>
          </button>
        </div>
      )}

      {/* Unreachable Peers Warning Pills */}
      {unreachable.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {unreachable.map((u) => (
            <span
              key={u.node_id}
              title={u.error}
              className="inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--warn-soft)',
                borderColor: 'color-mix(in srgb, var(--warn) 35%, transparent)',
                color: 'var(--warn)',
              }}
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span>
                {u.name || u.node_id}: {translate(lang, 'shell.unreachable')} ({u.error})
              </span>
            </span>
          ))}
        </div>
      )}

      {/* Quick Action Pending Sync Toast */}
      {quickToast && (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs"
          style={{
            backgroundColor: 'var(--warn-soft)',
            borderColor: 'color-mix(in srgb, var(--warn) 40%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <span className="font-mono-tabular">
            {translate(lang, 'drilldown.pendingNotice')}: <strong>{quickToast.domain}</strong> →{' '}
            {quickToast.policy_key} (v{quickToast.target_policy_version})
          </span>
          <button
            type="button"
            onClick={() => onNavigate('cluster-overview')}
            className="rounded px-2.5 py-0.5 text-[11px] font-semibold cursor-pointer"
            style={{ backgroundColor: 'var(--warn)', color: '#04111a' }}
          >
            {translate(lang, 'drilldown.goSyncNow')}
          </button>
        </div>
      )}

      {(dataError || exportError) && (
        <div
          className="flex items-center gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{dataError || exportError}</span>
        </div>
      )}

      {/* Historical Summary & Breakdowns */}
      {range !== 'realtime' && summary && (
        <div className="space-y-3">
          {/* KPI Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-2">
            {[
              { label: translate(lang, 'explorer.kpiTotal'), value: summary.total_queries.toLocaleString() },
              {
                label: translate(lang, 'explorer.kpiBlocked'),
                value: summary.blocked_queries.toLocaleString(),
                color: summary.blocked_queries > 0 ? 'var(--danger)' : undefined,
              },
              {
                label: translate(lang, 'explorer.kpiCacheHit'),
                value: `${
                  summary.total_queries > 0
                    ? ((summary.cache_hit_queries / summary.total_queries) * 100).toFixed(1)
                    : '0.0'
                }%`,
                color: 'var(--ok)',
              },
              {
                label: translate(lang, 'explorer.kpiErrors'),
                value: summary.error_queries.toLocaleString(),
                color: summary.error_queries > 0 ? 'var(--warn)' : undefined,
              },
              { label: translate(lang, 'explorer.kpiUniqueDomains'), value: summary.unique_domains.toLocaleString() },
              { label: translate(lang, 'explorer.kpiUniqueClients'), value: summary.unique_clients.toLocaleString() },
              { label: translate(lang, 'explorer.kpiAvgLatency'), value: `${summary.avg_latency_ms.toFixed(2)} ms` },
            ].map((k) => (
              <div
                key={k.label}
                className="rounded border px-2.5 py-2"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
              >
                <div className="truncate text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                  {k.label}
                </div>
                <div
                  className="mt-0.5 text-sm font-bold font-mono-tabular"
                  style={{ color: k.color ?? 'var(--text-primary)' }}
                >
                  {k.value}
                </div>
              </div>
            ))}
          </div>

          {/* Chart + Top Panels */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
            <div className="xl:col-span-3">
              <MetricsChart
                lang={lang}
                theme={theme}
                title={translate(lang, 'explorer.chartTitle')}
                series={hourlyChartSeries}
                height={185}
                loading={loading}
              />
            </div>

            {/* Top Domains (Accessed / Blocked) */}
            <div
              className="rounded border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div
                className="flex items-center justify-between border-b px-3 py-1.5"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
              >
                <span className="text-xs font-semibold">
                  {translate(lang, topDomainView === 'accessed' ? 'explorer.topAccessed' : 'explorer.topBlocked')}
                </span>
                <div className="inline-flex rounded border p-0.5 text-[10.5px]" style={{ borderColor: 'var(--border)' }}>
                  <button
                    type="button"
                    onClick={() => setTopDomainView('accessed')}
                    className="rounded px-1.5 py-0.5 cursor-pointer"
                    style={{
                      backgroundColor: topDomainView === 'accessed' ? 'var(--accent-soft)' : 'transparent',
                      color: topDomainView === 'accessed' ? 'var(--accent)' : 'var(--text-secondary)',
                    }}
                  >
                    {translate(lang, 'explorer.topAll')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setTopDomainView('blocked')}
                    className="rounded px-1.5 py-0.5 cursor-pointer"
                    style={{
                      backgroundColor: topDomainView === 'blocked' ? 'var(--danger-soft)' : 'transparent',
                      color: topDomainView === 'blocked' ? 'var(--danger)' : 'var(--text-secondary)',
                    }}
                  >
                    {translate(lang, 'explorer.topBlockedTab')}
                  </button>
                </div>
              </div>
              <div className="max-h-56 overflow-y-auto divide-y text-[11.5px] font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                {(topDomainView === 'accessed' ? summary.top_domains : summary.top_blocked_domains).length === 0 ? (
                  <div className="py-5 text-center" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'common.noData')}
                  </div>
                ) : (
                  (topDomainView === 'accessed' ? summary.top_domains : summary.top_blocked_domains).map((d) => (
                    <button
                      key={d.domain}
                      type="button"
                      onClick={() => setDrilldownDomain(d.domain)}
                      className="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <span className="truncate font-medium" style={{ color: 'var(--accent)' }}>
                        {d.domain}
                      </span>
                      <span className="shrink-0 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        {topDomainView === 'blocked'
                          ? d.blocked_count.toLocaleString()
                          : d.total_count.toLocaleString()}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>

            {/* Top Clients & PPPoE Subnets */}
            <div
              className="rounded border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div
                className="flex items-center justify-between border-b px-3 py-1.5"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
              >
                <span className="text-xs font-semibold">
                  {translate(lang, clientView === 'clients' ? 'explorer.topClients' : 'explorer.topSubnets')}
                </span>
                <div className="inline-flex rounded border p-0.5 text-[10.5px]" style={{ borderColor: 'var(--border)' }}>
                  <button
                    type="button"
                    onClick={() => setClientView('clients')}
                    className="rounded px-1.5 py-0.5 cursor-pointer"
                    style={{
                      backgroundColor: clientView === 'clients' ? 'var(--accent-soft)' : 'transparent',
                      color: clientView === 'clients' ? 'var(--accent)' : 'var(--text-secondary)',
                    }}
                  >
                    IP
                  </button>
                  <button
                    type="button"
                    onClick={() => setClientView('subnets')}
                    className="rounded px-1.5 py-0.5 cursor-pointer"
                    style={{
                      backgroundColor: clientView === 'subnets' ? 'var(--accent-soft)' : 'transparent',
                      color: clientView === 'subnets' ? 'var(--accent)' : 'var(--text-secondary)',
                    }}
                  >
                    PPPoE
                  </button>
                </div>
              </div>
              <div className="max-h-56 overflow-y-auto divide-y text-[11.5px] font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                {clientView === 'clients' ? (
                  summary.top_clients.length === 0 ? (
                    <div className="py-5 text-center" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'common.noData')}
                    </div>
                  ) : (
                    summary.top_clients.map((c) => (
                      <button
                        key={`${c.client_ip}-${c.subnet_group}`}
                        type="button"
                        onClick={() => applyQuickFilter({ clientIp: c.client_ip })}
                        className="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium">{c.client_ip}</div>
                          {c.subnet_group && (
                            <div className="text-[10px]" style={{ color: 'var(--text-muted)' }}>
                              {c.subnet_group}
                            </div>
                          )}
                        </div>
                        <span className="shrink-0 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                          {c.total_count.toLocaleString()}
                        </span>
                      </button>
                    ))
                  )
                ) : summary.top_subnets.length === 0 ? (
                  <div className="py-5 text-center" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'common.noData')}
                  </div>
                ) : (
                  summary.top_subnets.map((s) => (
                    <button
                      key={s.subnet_group}
                      type="button"
                      onClick={() => applyQuickFilter({ subnetGroup: s.subnet_group })}
                      className="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <span className="truncate font-medium">{s.subnet_group || '-'}</span>
                      <span className="shrink-0 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        {s.total_count.toLocaleString()}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>

            {/* QType / RCODE Breakdown */}
            <div
              className="rounded border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div
                className="border-b px-3 py-1.5 text-xs font-semibold"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
              >
                {translate(lang, 'explorer.qtypeBreakdown')}
              </div>
              <div className="max-h-56 overflow-y-auto divide-y text-[11.5px] font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                {summary.qtype_breakdown.length === 0 ? (
                  <div className="py-5 text-center" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'common.noData')}
                  </div>
                ) : (
                  summary.qtype_breakdown.map((q) => (
                    <button
                      key={`${q.qtype}-${q.rcode}`}
                      type="button"
                      onClick={() => applyQuickFilter({ qtype: q.qtype, rcode: q.rcode })}
                      className="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{q.qtype}</span>
                        <StatusBadge variant={rcodeVariant(q.rcode)}>{q.rcode}</StatusBadge>
                      </div>
                      <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        {q.total_count.toLocaleString()}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <form
        onSubmit={handleApplyFilters}
        className="rounded border p-2.5 space-y-2"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2 text-xs">
          <input
            type="text"
            value={draftFilters.domain}
            onChange={(e) => setDraftFilters({ ...draftFilters, domain: e.target.value })}
            placeholder={translate(lang, 'explorer.filterDomain')}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          />
          <input
            type="text"
            value={draftFilters.clientIp}
            onChange={(e) => setDraftFilters({ ...draftFilters, clientIp: e.target.value })}
            placeholder={translate(
              lang,
              range === 'realtime' ? 'explorer.filterClient' : 'explorer.filterClientHist',
            )}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          />
          <input
            type="text"
            value={draftFilters.subnetGroup}
            onChange={(e) => setDraftFilters({ ...draftFilters, subnetGroup: e.target.value })}
            placeholder={translate(lang, 'explorer.filterSubnet')}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          />
          <select
            aria-label="QType"
            value={draftFilters.qtype}
            onChange={(e) => setDraftFilters({ ...draftFilters, qtype: e.target.value })}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none cursor-pointer"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          >
            <option value="">{translate(lang, 'explorer.filterQtype')}</option>
            {QTYPE_OPTIONS.filter(Boolean).map((qt) => (
              <option key={qt} value={qt}>
                {qt}
              </option>
            ))}
          </select>
          <select
            aria-label="RCODE"
            value={draftFilters.rcode}
            onChange={(e) => setDraftFilters({ ...draftFilters, rcode: e.target.value })}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none cursor-pointer"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          >
            <option value="">{translate(lang, 'explorer.filterRcode')}</option>
            {RCODE_OPTIONS.filter(Boolean).map((rc) => (
              <option key={rc} value={rc}>
                {rc}
              </option>
            ))}
          </select>
          <select
            aria-label="Action"
            value={draftFilters.action}
            onChange={(e) => setDraftFilters({ ...draftFilters, action: e.target.value })}
            className="rounded border px-2 py-1.5 font-mono-tabular outline-none cursor-pointer"
            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
          >
            <option value="">{translate(lang, 'explorer.filterAction')}</option>
            {ACTION_OPTIONS.filter(Boolean).map((act) => (
              <option key={act} value={act}>
                {act}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={draftFilters.onlyBlocked}
              onChange={(e) => setDraftFilters({ ...draftFilters, onlyBlocked: e.target.checked })}
              className="accent-cyan-500"
            />
            <span>{translate(lang, 'explorer.onlyBlocked')}</span>
          </label>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleResetFilters}
              className="inline-flex items-center gap-1 rounded border px-2.5 py-1 text-xs cursor-pointer"
              style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
            >
              <RotateCcw className="h-3 w-3" />
              <span>{translate(lang, 'explorer.clearFilters')}</span>
            </button>
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded px-3 py-1 text-xs font-semibold cursor-pointer"
              style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
            >
              <Filter className="h-3 w-3" />
              <span>{translate(lang, 'explorer.applyFilters')}</span>
            </button>
          </div>
        </div>
      </form>

      {/* Main Explorer Table Tabs */}
      <div
        className="rounded border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-2 pt-1.5"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-1">
            {(
              [
                ['live', 'explorer.tabLive'],
                ['grouped', 'explorer.tabGrouped'],
                ['raw', 'explorer.tabRaw'],
              ] as const
            ).map(([tKey, labelKey]) => {
              const active = tab === tKey;
              return (
                <button
                  key={tKey}
                  type="button"
                  onClick={() => handleTabSelect(tKey)}
                  className="inline-flex items-center gap-1.5 border-b-2 px-3 py-1.5 text-xs font-semibold cursor-pointer"
                  style={{
                    borderColor: active ? 'var(--accent)' : 'transparent',
                    color: active ? 'var(--accent)' : 'var(--text-secondary)',
                  }}
                >
                  {tKey === 'live' && <Radio className="h-3 w-3" />}
                  <span>{translate(lang, labelKey)}</span>
                </button>
              );
            })}
          </div>

          {tab === 'live' && (
            <div className="flex flex-wrap items-center gap-2 pb-1.5 text-[11px] font-mono-tabular">
              <StatusBadge variant={wsBadgeVariant} dot pulse={wsStatus === 'open' && !wsPaused}>
                {wsStatusLabel}
              </StatusBadge>
              <span style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'explorer.wsNodeNotice')}{' '}
                <strong style={{ color: 'var(--text-secondary)' }}>
                  {scopeNode === 'cluster' ? 'local' : scopeNode}
                </strong>
              </span>
              <span style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'explorer.wsDropped')}: {wsDropped}
              </span>
              <select
                aria-label={translate(lang, 'explorer.wsMaxPerSec')}
                value={wsMaxPerSec}
                onChange={(e) => setWsMaxPerSec(Number(e.target.value))}
                className="rounded border px-1.5 py-0.5 cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              >
                {[25, 50, 100].map((v) => (
                  <option key={v} value={v}>
                    {v}/s
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => setWsPaused((p) => !p)}
                className="inline-flex items-center gap-1 rounded border px-2 py-0.5 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: wsPaused ? 'var(--ok)' : 'var(--warn)',
                }}
              >
                {wsPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                <span>{translate(lang, wsPaused ? 'explorer.wsResume' : 'explorer.wsPause')}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setLiveRows([]);
                  setWsDropped(0);
                }}
                className="inline-flex items-center gap-1 rounded border px-2 py-0.5 cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                <Trash2 className="h-3 w-3" />
                <span>{translate(lang, 'explorer.wsClear')}</span>
              </button>
              {(wsStatus === 'closed' || wsStatus === 'error') && (
                <button
                  type="button"
                  onClick={() => {
                    setWsDropped(0);
                    setWsReconnectTick((t) => t + 1);
                  }}
                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 font-semibold cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
                >
                  <RefreshCw className="h-3 w-3" />
                  <span>{translate(lang, 'explorer.wsReconnect')}</span>
                </button>
              )}
            </div>
          )}
        </div>

        {/* Live WebSocket Error Banner */}
        {tab === 'live' && wsError && (
          <div
            className="flex items-center gap-2 border-b px-3 py-2 text-xs font-mono-tabular"
            style={{
              backgroundColor: 'var(--danger-soft)',
              borderColor: 'var(--border)',
              color: 'var(--danger)',
            }}
          >
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>{wsError}</span>
          </div>
        )}

        {/* Tab Content: Live Stream */}
        {tab === 'live' && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[11.5px] font-mono-tabular">
              <thead>
                <tr
                  className="border-b text-[10.5px] uppercase"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                >
                  <th className="px-3 py-2">{translate(lang, 'explorer.colTime')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colClient')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colSubnet')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colDomain')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colQtype')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colRcode')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colAction')}</th>
                  <th className="px-3 py-2">{translate(lang, 'explorer.colRuleSource')}</th>
                  <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colLatency')}</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                {liveRows.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="px-3 py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                      {wsStatus === 'open'
                        ? translate(lang, 'explorer.wsWaiting')
                        : translate(lang, 'common.noData')}
                    </td>
                  </tr>
                ) : (
                  liveRows.map((ev) => (
                    <tr
                      key={ev._key}
                      className="hover:bg-[var(--bg-surface-hover)]"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <td className="px-3 py-1.5 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                        {formatTs(ev.ts)}
                      </td>
                      <td className="px-3 py-1.5">{ev.client_ip}</td>
                      <td className="px-3 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                        {ev.subnet_group || '-'}
                      </td>
                      <td className="px-3 py-1.5">
                        <button
                          type="button"
                          onClick={() => setDrilldownDomain(ev.domain)}
                          className="font-semibold hover:underline cursor-pointer text-left"
                          style={{ color: 'var(--accent)' }}
                        >
                          {ev.domain}
                        </button>
                      </td>
                      <td className="px-3 py-1.5">{ev.qtype}</td>
                      <td className="px-3 py-1.5">
                        <StatusBadge variant={rcodeVariant(ev.rcode)}>{ev.rcode}</StatusBadge>
                      </td>
                      <td className="px-3 py-1.5">
                        <StatusBadge variant={actionVariant(ev.action, ev.rule_source)}>
                          {ev.action}
                        </StatusBadge>
                      </td>
                      <td className="px-3 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                        {ev.rule_source || '-'}
                      </td>
                      <td className="px-3 py-1.5 text-right">{(ev.latency_us / 1000).toFixed(2)} ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Tab Content: Grouped Domains */}
        {tab === 'grouped' && (
          <div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs font-mono-tabular">
                <thead>
                  <tr
                    className="border-b text-[10.5px] uppercase"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-3 py-2">{translate(lang, 'explorer.colDomain')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colTotal')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colBlocked')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colCacheHit')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colErrors')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colLatency')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                  {domains.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                        {loading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    domains.map((d) => (
                      <tr
                        key={d.domain}
                        onClick={() => setDrilldownDomain(d.domain)}
                        className="cursor-pointer hover:bg-[var(--bg-surface-hover)]"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <td className="px-3 py-2 font-semibold" style={{ color: 'var(--accent)' }}>
                          {d.domain}
                        </td>
                        <td className="px-3 py-2 text-right">{d.total_count.toLocaleString()}</td>
                        <td className="px-3 py-2 text-right" style={{ color: d.blocked_count > 0 ? 'var(--danger)' : 'var(--text-muted)' }}>
                          {d.blocked_count.toLocaleString()}
                        </td>
                        <td className="px-3 py-2 text-right" style={{ color: 'var(--ok)' }}>
                          {d.cache_hit_count.toLocaleString()}
                        </td>
                        <td className="px-3 py-2 text-right" style={{ color: d.error_count > 0 ? 'var(--warn)' : 'var(--text-muted)' }}>
                          {d.error_count.toLocaleString()}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {d.total_count > 0 ? (d.latency_sum_us / d.total_count / 1000).toFixed(2) : '0.00'} ms
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div
              className="flex items-center justify-between border-t px-3 py-2 text-xs font-mono-tabular"
              style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
            >
              <span>
                {translate(lang, 'explorer.showing')} {domains.length} / {domainsTotal}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={domainsOffset === 0 || loading}
                  onClick={() => setDomainsOffset((o) => Math.max(0, o - PAGE_SIZE))}
                  className="rounded border px-2.5 py-1 disabled:opacity-45 cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  {translate(lang, 'explorer.prevPage')}
                </button>
                <button
                  type="button"
                  disabled={domains.length < PAGE_SIZE || loading}
                  onClick={() => setDomainsOffset((o) => o + PAGE_SIZE)}
                  className="rounded border px-2.5 py-1 disabled:opacity-45 cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  {translate(lang, 'explorer.nextPage')}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Tab Content: Raw Query Log */}
        {tab === 'raw' && (
          <div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[11.5px] font-mono-tabular">
                <thead>
                  <tr
                    className="border-b text-[10.5px] uppercase"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-3 py-2">{translate(lang, 'explorer.colTime')}</th>
                    <th className="px-3 py-2">{translate(lang, 'common.node')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colClient')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colSubnet')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colDomain')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colQtype')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colRcode')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colAction')}</th>
                    <th className="px-3 py-2">{translate(lang, 'explorer.colRuleSource')}</th>
                    <th className="px-3 py-2 text-right">{translate(lang, 'explorer.colLatency')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                  {queries.length === 0 ? (
                    <tr>
                      <td colSpan={10} className="px-3 py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                        {loading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    queries.map((q) => (
                      <tr
                        key={`${q.node_id}-${q.id}-${q.ts}`}
                        className="hover:bg-[var(--bg-surface-hover)]"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <td className="px-3 py-1.5 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                          {formatTs(q.ts)}
                        </td>
                        <td className="px-3 py-1.5">{q.node_id}</td>
                        <td className="px-3 py-1.5">{q.client_ip}</td>
                        <td className="px-3 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                          {q.subnet_group || '-'}
                        </td>
                        <td className="px-3 py-1.5">
                          <button
                            type="button"
                            onClick={() => setDrilldownDomain(q.domain)}
                            className="font-semibold hover:underline cursor-pointer text-left"
                            style={{ color: 'var(--accent)' }}
                          >
                            {q.domain}
                          </button>
                        </td>
                        <td className="px-3 py-1.5">{q.qtype}</td>
                        <td className="px-3 py-1.5">
                          <StatusBadge variant={rcodeVariant(q.rcode)}>{q.rcode}</StatusBadge>
                        </td>
                        <td className="px-3 py-1.5">
                          <StatusBadge variant={actionVariant(q.action, q.rule_source)}>
                            {q.action}
                          </StatusBadge>
                        </td>
                        <td className="px-3 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                          {q.rule_source || '-'}
                        </td>
                        <td className="px-3 py-1.5 text-right">{(q.latency_us / 1000).toFixed(2)} ms</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div
              className="flex items-center justify-between border-t px-3 py-2 text-xs font-mono-tabular"
              style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
            >
              <span>
                {translate(lang, 'explorer.showing')} {queries.length} / {queriesTotal}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={queriesOffset === 0 || loading}
                  onClick={() => setQueriesOffset((o) => Math.max(0, o - PAGE_SIZE))}
                  className="rounded border px-2.5 py-1 disabled:opacity-45 cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  {translate(lang, 'explorer.prevPage')}
                </button>
                <button
                  type="button"
                  disabled={queriesOffset + queries.length >= queriesTotal || loading}
                  onClick={() => setQueriesOffset((o) => o + PAGE_SIZE)}
                  className="rounded border px-2.5 py-1 disabled:opacity-45 cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  {translate(lang, 'explorer.nextPage')}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Domain Drilldown Slide-Over */}
      <DomainDrilldown
        lang={lang}
        theme={theme}
        userRole={user.role}
        domain={drilldownDomain}
        nodeId={scopeNode === 'cluster' ? null : scopeNode}
        onlineNodes={overview?.nodes ?? []}
        fromTs={range === 'realtime' ? undefined : activeTimeRange.from}
        toTs={range === 'realtime' ? undefined : activeTimeRange.to}
        onClose={() => setDrilldownDomain(null)}
        onQuickActionDone={(res) => {
          setQuickToast(res);
          void onRefreshCluster();
        }}
        onNavigateToSync={() => onNavigate('cluster-overview')}
      />
    </div>
  );
}
