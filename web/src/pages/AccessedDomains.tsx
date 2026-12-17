import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Download, Filter, Pause, Play, RefreshCw, RotateCcw, Trash2 } from 'lucide-react';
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
import { DonutChart, HeatmapChart, HorizontalBarChart } from '../components/AnalyticsCharts';
import { DomainDrilldown } from '../components/DomainDrilldown';
import { HelpTip } from '../components/HelpTip';
import { MetricsChart } from '../components/MetricsChart';
import type { Theme } from '../components/Shell';
import { StatusBadge, type BadgeVariant } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { EmptyState } from '../components/ui/EmptyState';
import { CheckboxField, Select, TextInput } from '../components/ui/Field';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';
import { ruleSourceLabel } from '../lib/ruleLabels';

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

interface RankRow {
  key: string;
  label: ReactNode;
  count: number;
  tone?: 'accent' | 'danger';
  onPick: () => void;
}

/** A ranked list where each row carries a faint bar proportional to the largest count. */
function RankList({ rows, emptyLabel }: { rows: ReadonlyArray<RankRow>; emptyLabel: string }) {
  if (rows.length === 0) return <EmptyState title={emptyLabel} />;
  const max = Math.max(...rows.map((r) => r.count), 1);
  return (
    <ul className="m-0 max-h-72 list-none divide-y overflow-y-auto p-0" style={{ borderColor: 'var(--divider-soft)' }}>
      {rows.map((r) => (
        <li key={r.key} style={{ borderColor: 'var(--divider-soft)' }}>
          <button
            type="button"
            onClick={r.onPick}
            className="apple-pressable relative flex w-full cursor-pointer items-center justify-between gap-3 px-5 py-2.5 text-left hover:bg-[var(--bg-surface-hover)]"
          >
            <span
              aria-hidden="true"
              className="absolute inset-y-0 left-0"
              style={{
                width: `${(r.count / max) * 100}%`,
                backgroundColor: `color-mix(in srgb, ${r.tone === 'danger' ? 'var(--danger)' : 'var(--accent)'} 9%, transparent)`,
              }}
            />
            <span className="relative min-w-0 flex-1 truncate font-mono-tabular text-label">{r.label}</span>
            <span className="relative shrink-0 text-label tabular-nums" style={{ color: 'var(--text-secondary)' }}>
              {r.count.toLocaleString()}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

interface PaginationBarProps {
  lang: Lang;
  offset: number;
  shown: number;
  total: number;
  canNext: boolean;
  busy: boolean;
  onPrev: () => void;
  onNext: () => void;
}

function PaginationBar({ lang, offset, shown, total, canNext, busy, onPrev, onNext }: PaginationBarProps) {
  const range = shown > 0 ? `${(offset + 1).toLocaleString()}–${(offset + shown).toLocaleString()}` : '0';
  return (
    <div
      className="flex items-center justify-between gap-3 border-t px-4 py-3 text-label tabular-nums"
      style={{ borderColor: 'var(--divider-soft)', color: 'var(--text-secondary)' }}
    >
      <span>
        {translate(lang, 'explorer.showing')} {range} / {total.toLocaleString()}
      </span>
      <div className="flex items-center gap-2">
        <Button variant="quiet" size="sm" disabled={offset === 0 || busy} onClick={onPrev}>
          {translate(lang, 'explorer.prevPage')}
        </Button>
        <Button variant="quiet" size="sm" disabled={!canNext || busy} onClick={onNext}>
          {translate(lang, 'explorer.nextPage')}
        </Button>
      </div>
    </div>
  );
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
  // Per-query rows carry subscriber IPs, so the server serves them (and the live stream) to
  // operators and admins only. Viewers keep the aggregated views.
  const canViewRaw = user.role !== 'viewer';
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

  const nodeNameById = useMemo(() => new Map(nodeOptions.map((n) => [n.id, n.name])), [nodeOptions]);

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

      const qPromise = !canViewRaw
        ? null
        : scopeNode === 'cluster'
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

      if (qRes) {
        setQueries(qRes.queries);
        setQueriesTotal(qRes.total);
        if ('unreachable' in qRes && Array.isArray(qRes.unreachable)) {
          for (const u of qRes.unreachable) unreachableMap.set(u.node_id, u);
        }
      } else {
        setQueries([]);
        setQueriesTotal(0);
      }

      setUnreachable(Array.from(unreachableMap.values()));
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Failed to load telemetry');
    } finally {
      setLoading(false);
    }
  }, [
    appliedFilters,
    canViewRaw,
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
    if (range === 'realtime' || !canViewRaw) {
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
        color: theme === 'dark' ? '#2997ff' : '#0066cc',
        area: true,
        data: summary.hourly_series.map((p) => [p.hour_ts, p.total_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colBlocked'),
        color: '#c92a2a',
        data: summary.hourly_series.map((p) => [p.hour_ts, p.blocked_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colCacheHit'),
        color: '#1b7f4b',
        data: summary.hourly_series.map((p) => [p.hour_ts, p.cache_hit_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colErrors'),
        color: '#a66200',
        dashed: true,
        data: summary.hourly_series.map((p) => [p.hour_ts, p.error_count] as [number, number]),
      },
    ];
  }, [lang, summary, theme]);

  const latencyBlockSeries = useMemo(() => {
    if (!summary || summary.hourly_series.length === 0) return [];
    return [
      {
        name: `${translate(lang, 'explorer.colLatency')} (ms)`,
        color: theme === 'dark' ? '#2997ff' : '#0066cc',
        area: true,
        yAxisIndex: 0,
        data: summary.hourly_series.map((p) => [
          p.hour_ts,
          p.total_count > 0 ? p.latency_sum_us / p.total_count / 1000 : 0,
        ] as [number, number]),
      },
      {
        name: 'Block %',
        color: '#c92a2a',
        yAxisIndex: 1,
        data: summary.hourly_series.map((p) => [
          p.hour_ts,
          p.total_count > 0 ? (p.blocked_count / p.total_count) * 100 : 0,
        ] as [number, number]),
      },
    ];
  }, [lang, summary, theme]);

  const { rcodeSlices, qtypeSlices } = useMemo(() => {
    if (!summary || summary.qtype_breakdown.length === 0) {
      return { rcodeSlices: [], qtypeSlices: [] };
    }
    const rcodeMap = new Map<string, number>();
    const qtypeMap = new Map<string, number>();
    for (const row of summary.qtype_breakdown) {
      const rcode = (row.rcode || 'OTHER').toUpperCase();
      const qtype = (row.qtype || 'OTHER').toUpperCase();
      rcodeMap.set(rcode, (rcodeMap.get(rcode) ?? 0) + row.total_count);
      qtypeMap.set(qtype, (qtypeMap.get(qtype) ?? 0) + row.total_count);
    }
    const rcodeColor = (rc: string) => {
      switch (rc) {
        case 'NOERROR':
          return '#1b7f4b';
        case 'NXDOMAIN':
          return '#a66200';
        case 'REFUSED':
          return '#e8590c';
        case 'SERVFAIL':
          return '#c92a2a';
        default:
          return '#64748b';
      }
    };
    const rcodeSlicesOut = Array.from(rcodeMap.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([name, value]) => ({ name, value, color: rcodeColor(name) }));

    const qPalette = ['#0066cc', '#1b7f4b', '#7950f2', '#0ca678', '#a66200', '#e8590c', '#c92a2a', '#64748b'];
    const sortedQ = Array.from(qtypeMap.entries()).sort((a, b) => b[1] - a[1]);
    const headQ = sortedQ.slice(0, 7);
    const tailSum = sortedQ.slice(7).reduce((sum, [, val]) => sum + val, 0);
    if (tailSum > 0) headQ.push(['OTHER', tailSum]);
    const qtypeSlicesOut = headQ.map(([name, value], idx) => ({
      name,
      value,
      color: qPalette[idx % qPalette.length],
    }));

    return { rcodeSlices: rcodeSlicesOut, qtypeSlices: qtypeSlicesOut };
  }, [summary]);

  const topClientBar = useMemo(() => {
    const items = (summary?.top_clients ?? []).slice(0, 10);
    return {
      categories: items.map((c) => c.client_ip),
      series: [
        {
          name: 'Allowed',
          color: '#1b7f4b',
          stack: 'total',
          data: items.map((c) => Math.max(0, c.total_count - c.blocked_count - c.error_count)),
        },
        {
          name: translate(lang, 'explorer.colBlocked'),
          color: '#c92a2a',
          stack: 'total',
          data: items.map((c) => c.blocked_count),
        },
        {
          name: translate(lang, 'explorer.colErrors'),
          color: '#a66200',
          stack: 'total',
          data: items.map((c) => c.error_count),
        },
      ],
    };
  }, [lang, summary]);

  const topSubnetBar = useMemo(() => {
    const items = (summary?.top_subnets ?? []).slice(0, 10);
    return {
      categories: items.map((s) => s.subnet_group || '(none)'),
      series: [
        {
          name: 'Allowed',
          color: '#0066cc',
          stack: 'total',
          data: items.map((s) => Math.max(0, s.total_count - s.blocked_count - s.error_count)),
        },
        {
          name: translate(lang, 'explorer.colBlocked'),
          color: '#c92a2a',
          stack: 'total',
          data: items.map((s) => s.blocked_count),
        },
        {
          name: translate(lang, 'explorer.colErrors'),
          color: '#a66200',
          stack: 'total',
          data: items.map((s) => s.error_count),
        },
      ],
    };
  }, [lang, summary]);

  const heatmapMatrix = useMemo(() => {
    const dayLabels = [
      translate(lang, 'explorer.dayMon'),
      translate(lang, 'explorer.dayTue'),
      translate(lang, 'explorer.dayWed'),
      translate(lang, 'explorer.dayThu'),
      translate(lang, 'explorer.dayFri'),
      translate(lang, 'explorer.daySat'),
      translate(lang, 'explorer.daySun'),
    ];
    if (!summary || summary.hourly_series.length === 0) {
      return { dayLabels, cells: [] as Array<[number, number, number]> };
    }
    const grid = Array.from({ length: 7 }, () => Array<number>(24).fill(0));
    for (const p of summary.hourly_series) {
      const dt = new Date(p.hour_ts * 1000);
      const monDay = (dt.getDay() + 6) % 7; // 0 = Mon .. 6 = Sun
      const hr = dt.getHours();
      grid[monDay][hr] += p.total_count;
    }
    const cells: Array<[number, number, number]> = [];
    for (let d = 0; d < 7; d++) {
      for (let h = 0; h < 24; h++) {
        cells.push([h, d, grid[d][h]]);
      }
    }
    return { dayLabels, cells };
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

  const emptyState = { title: translate(lang, 'explorer.emptyTitle'), hint: translate(lang, 'explorer.emptyHint') };
  const pct = (part: number, whole: number) => (whole > 0 ? ((part / whole) * 100).toFixed(2) : '0.00');

  const rangeOptions = (
    [
      ['realtime', 'explorer.rangeRealtime'],
      ['15m', 'explorer.range15m'],
      ['1h', 'explorer.range1h'],
      ['24h', 'explorer.range24h'],
      ['7d', 'explorer.range7d'],
      ['30d', 'explorer.range30d'],
      ['custom', 'explorer.rangeCustom'],
    ] as const
  )
    .filter(([key]) => canViewRaw || key !== 'realtime')
    .map(([value, labelKey]) => ({ value, label: translate(lang, labelKey) }));

  const tabOptions = (
    [
      ['grouped', 'explorer.tabGrouped'],
      ['raw', 'explorer.tabRaw'],
      ['live', 'explorer.tabLive'],
    ] as const
  )
    .filter(([key]) => canViewRaw || key === 'grouped')
    .map(([value, labelKey]) => ({ value, label: translate(lang, labelKey) }));

  const domainButton = (domain: string) => (
    <button
      type="button"
      onClick={() => setDrilldownDomain(domain)}
      className="apple-pressable cursor-pointer text-left font-semibold hover:underline"
      style={{ color: 'var(--accent-text)' }}
    >
      {domain}
    </button>
  );

  const clientCell = (ip: string, subnet: string) => (
    <div>
      <div>{ip}</div>
      {subnet && (
        <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
          {subnet}
        </div>
      )}
    </div>
  );

  const actionCell = (action: string, ruleSource: string) => (
    <div className="space-y-0.5">
      <StatusBadge variant={actionVariant(action, ruleSource)}>{action}</StatusBadge>
      {ruleSource && (
        <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
          {ruleSourceLabel(ruleSource)}
        </div>
      )}
    </div>
  );

  const domainColumns: Column<DomainHourlyStat>[] = [
    { key: 'domain', header: translate(lang, 'explorer.colDomain'), mono: true, render: (d) => domainButton(d.domain) },
    { key: 'total', header: translate(lang, 'explorer.colTotal'), align: 'right', render: (d) => d.total_count.toLocaleString() },
    {
      key: 'blocked',
      header: translate(lang, 'explorer.colBlocked'),
      align: 'right',
      render: (d) => (
        <span style={{ color: d.blocked_count > 0 ? 'var(--danger)' : 'var(--text-muted)' }}>
          {d.blocked_count.toLocaleString()}
        </span>
      ),
    },
    {
      key: 'cache',
      header: translate(lang, 'explorer.colCacheHit'),
      align: 'right',
      render: (d) => d.cache_hit_count.toLocaleString(),
    },
    {
      key: 'errors',
      header: translate(lang, 'explorer.colErrors'),
      align: 'right',
      render: (d) => (
        <span style={{ color: d.error_count > 0 ? 'var(--warn)' : 'var(--text-muted)' }}>
          {d.error_count.toLocaleString()}
        </span>
      ),
    },
    {
      key: 'latency',
      header: translate(lang, 'explorer.colLatency'),
      align: 'right',
      render: (d) => `${d.total_count > 0 ? (d.latency_sum_us / d.total_count / 1000).toFixed(2) : '0.00'} ms`,
    },
  ];

  const queryColumns: Column<NodeQueryEventRow>[] = [
    {
      key: 'ts',
      header: translate(lang, 'explorer.colTime'),
      mono: true,
      render: (q) => <span style={{ color: 'var(--text-secondary)' }}>{formatTs(q.ts)}</span>,
    },
    {
      key: 'node',
      header: translate(lang, 'common.node'),
      mono: true,
      render: (q) => <span title={q.node_id}>{nodeNameById.get(q.node_id) ?? q.node_id}</span>,
    },
    { key: 'client', header: translate(lang, 'explorer.colClient'), mono: true, render: (q) => clientCell(q.client_ip, q.subnet_group) },
    { key: 'domain', header: translate(lang, 'explorer.colDomain'), mono: true, render: (q) => domainButton(q.domain) },
    { key: 'qtype', header: translate(lang, 'explorer.colQtype'), mono: true, render: (q) => q.qtype },
    { key: 'rcode', header: translate(lang, 'explorer.colRcode'), render: (q) => <StatusBadge variant={rcodeVariant(q.rcode)}>{q.rcode}</StatusBadge> },
    { key: 'action', header: translate(lang, 'explorer.colAction'), render: (q) => actionCell(q.action, q.rule_source) },
    {
      key: 'latency',
      header: translate(lang, 'explorer.colLatency'),
      align: 'right',
      render: (q) => `${(q.latency_us / 1000).toFixed(2)} ms`,
    },
  ];

  const liveColumns: Column<LiveEventRow>[] = [
    {
      key: 'ts',
      header: translate(lang, 'explorer.colTime'),
      mono: true,
      render: (ev) => <span style={{ color: 'var(--text-secondary)' }}>{formatTs(ev.ts)}</span>,
    },
    { key: 'client', header: translate(lang, 'explorer.colClient'), mono: true, render: (ev) => clientCell(ev.client_ip, ev.subnet_group) },
    { key: 'domain', header: translate(lang, 'explorer.colDomain'), mono: true, render: (ev) => domainButton(ev.domain) },
    { key: 'qtype', header: translate(lang, 'explorer.colQtype'), mono: true, render: (ev) => ev.qtype },
    { key: 'rcode', header: translate(lang, 'explorer.colRcode'), render: (ev) => <StatusBadge variant={rcodeVariant(ev.rcode)}>{ev.rcode}</StatusBadge> },
    { key: 'action', header: translate(lang, 'explorer.colAction'), render: (ev) => actionCell(ev.action, ev.rule_source) },
    {
      key: 'latency',
      header: translate(lang, 'explorer.colLatency'),
      align: 'right',
      render: (ev) => `${(ev.latency_us / 1000).toFixed(2)} ms`,
    },
  ];

  const topDomainRows: RankRow[] = (summary ? (topDomainView === 'accessed' ? summary.top_domains : summary.top_blocked_domains) : []).map(
    (d) => ({
      key: d.domain,
      label: <span style={{ color: 'var(--accent-text)' }}>{d.domain}</span>,
      count: topDomainView === 'blocked' ? d.blocked_count : d.total_count,
      tone: topDomainView === 'blocked' ? 'danger' : 'accent',
      onPick: () => setDrilldownDomain(d.domain),
    }),
  );

  const clientRows: RankRow[] = summary
    ? clientView === 'clients'
      ? summary.top_clients.map((c) => ({
          key: `${c.client_ip}-${c.subnet_group}`,
          label: (
            <span>
              {c.client_ip}
              {c.subnet_group && (
                <span className="ml-2 text-caption" style={{ color: 'var(--text-muted)' }}>
                  {c.subnet_group}
                </span>
              )}
            </span>
          ),
          count: c.total_count,
          onPick: () => applyQuickFilter({ clientIp: c.client_ip }),
        }))
      : summary.top_subnets.map((sn) => ({
          key: sn.subnet_group,
          label: sn.subnet_group || '-',
          count: sn.total_count,
          onPick: () => applyQuickFilter({ subnetGroup: sn.subnet_group }),
        }))
    : [];

  const qtypeRows: RankRow[] = (summary?.qtype_breakdown ?? []).map((q) => ({
    key: `${q.qtype}-${q.rcode}`,
    label: (
      <span className="inline-flex items-center gap-2">
        <span className="font-semibold">{q.qtype}</span>
        <StatusBadge variant={rcodeVariant(q.rcode)}>{q.rcode}</StatusBadge>
      </span>
    ),
    count: q.total_count,
    onPick: () => applyQuickFilter({ qtype: q.qtype, rcode: q.rcode }),
  }));

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'explorer.pageDesc')}
        actions={
          <>
            <div className="w-[220px]">
              <Select
                aria-label={translate(lang, 'common.node')}
                value={scopeNode}
                onChange={(e) => {
                  setScopeNode(e.target.value);
                  setDomainsOffset(0);
                  setQueriesOffset(0);
                }}
              >
                <option value="cluster">{translate(lang, 'explorer.scopeCluster')}</option>
                {nodeOptions.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.id})
                  </option>
                ))}
              </Select>
            </div>
            <Button variant="secondary" icon={Download} disabled={exportBusy} onClick={() => void handleExport('csv')}>
              {translate(lang, 'explorer.exportCsv')}
            </Button>
            <Button variant="secondary" icon={Download} disabled={exportBusy} onClick={() => void handleExport('json')}>
              {translate(lang, 'explorer.exportJson')}
            </Button>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <Segmented ariaLabel={translate(lang, 'explorer.rangeAria')} options={rangeOptions} value={range} onChange={handleRangeSelect} />
        {range === 'custom' && (
          <div className="flex flex-wrap items-center gap-2 text-label">
            <label className="flex items-center gap-2" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'explorer.rangeFrom')}
              <div className="w-[210px]">
                <TextInput uiSize="sm" type="datetime-local" value={customFrom} onChange={(e) => setCustomFrom(e.target.value)} />
              </div>
            </label>
            <label className="flex items-center gap-2" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'explorer.rangeTo')}
              <div className="w-[210px]">
                <TextInput uiSize="sm" type="datetime-local" value={customTo} onChange={(e) => setCustomTo(e.target.value)} />
              </div>
            </label>
            <Button size="sm" icon={RefreshCw} loading={loading} onClick={() => void fetchHistorical()}>
              {translate(lang, 'explorer.applyFilters')}
            </Button>
          </div>
        )}
      </div>

      {!canViewRaw && <Notice tone="info">{translate(lang, 'explorer.viewerNote')}</Notice>}

      {unreachable.length > 0 && (
        <Notice tone="warn" title={translate(lang, 'explorer.partialData')}>
          <ul className="m-0 list-none p-0 font-mono-tabular text-label">
            {unreachable.map((u) => (
              <li key={u.node_id} title={u.error}>
                {u.name || u.node_id}: {translate(lang, 'shell.unreachable')} ({u.error})
              </li>
            ))}
          </ul>
        </Notice>
      )}

      {quickToast && (
        <Notice
          tone="warn"
          onDismiss={() => setQuickToast(null)}
          dismissLabel={translate(lang, 'common.close')}
          action={
            <Button size="sm" onClick={() => onNavigate('cluster-overview')}>
              {translate(lang, 'drilldown.goSyncNow')}
            </Button>
          }
        >
          <span className="font-mono-tabular">
            {translate(lang, 'drilldown.pendingNotice')}: <strong>{quickToast.domain}</strong> → {quickToast.policy_key} (v
            {quickToast.target_policy_version})
          </span>
        </Notice>
      )}

      {(dataError || exportError) && (
        <Notice tone="danger">
          <span className="font-mono-tabular">{dataError || exportError}</span>
        </Notice>
      )}

      {range !== 'realtime' && summary && (
        <>
          <StatStrip
            lang={lang}
            items={[
              {
                label: translate(lang, 'explorer.kpiTotal'),
                value: summary.total_queries.toLocaleString(),
                sub: `${translate(lang, 'explorer.kpiUniqueDomains')}: ${summary.unique_domains.toLocaleString()} · ${translate(lang, 'explorer.kpiUniqueClients')}: ${summary.unique_clients.toLocaleString()}`,
                help: translate(lang, 'help.explorerStatTotal'),
              },
              {
                label: translate(lang, 'explorer.kpiBlocked'),
                value: summary.blocked_queries.toLocaleString(),
                tone: summary.blocked_queries > 0 ? 'danger' : 'default',
                sub: `${pct(summary.blocked_queries, summary.total_queries)}% ${translate(lang, 'explorer.ofQueries')}`,
                help: translate(lang, 'help.explorerStatBlocked'),
              },
              {
                label: translate(lang, 'explorer.kpiCacheHit'),
                value: `${pct(summary.cache_hit_queries, summary.total_queries).replace(/\.00$/, '')}%`,
                tone: 'ok',
                sub: `${translate(lang, 'explorer.kpiAvgLatency')}: ${summary.avg_latency_ms.toFixed(2)} ms`,
                help: translate(lang, 'help.explorerStatCacheHit'),
              },
              {
                label: translate(lang, 'explorer.kpiErrors'),
                value: summary.error_queries.toLocaleString(),
                tone: summary.error_queries > 0 ? 'warn' : 'default',
                sub: `${pct(summary.error_queries, summary.total_queries)}% ${translate(lang, 'explorer.ofQueries')}`,
                help: translate(lang, 'help.explorerStatLatency'),
              },
            ]}
          />

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartTitle')}
              series={(summary.hourly_series.length ?? 0) < 2 ? [] : hourlyChartSeries}
              emptyText={translate(lang, 'explorer.chartNeedsMore')}
              height={210}
              loading={loading}
            />
            <MetricsChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartLatencyBlock')}
              helpTip={translate(lang, 'explorer.chartLatencyBlockHelp')}
              series={(summary.hourly_series.length ?? 0) < 2 ? [] : latencyBlockSeries}
              yAxes={[{ min: 0, unit: 'ms' }, { min: 0, max: 100, unit: '%' }]}
              emptyText={translate(lang, 'explorer.chartNeedsMore')}
              height={210}
              loading={loading}
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <DonutChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartRcode')}
              helpTip={translate(lang, 'explorer.chartRcodeHelp')}
              slices={rcodeSlices}
              centerLabel="RCODE"
              height={230}
              loading={loading}
            />
            <DonutChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartQtype')}
              helpTip={translate(lang, 'explorer.chartQtypeHelp')}
              slices={qtypeSlices}
              centerLabel="QType"
              height={230}
              loading={loading}
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <HorizontalBarChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartTopClients')}
              helpTip={translate(lang, 'explorer.chartTopClientsHelp')}
              categories={topClientBar.categories}
              series={topClientBar.series}
              height={280}
              loading={loading}
            />
            <HorizontalBarChart
              lang={lang}
              theme={theme}
              title={translate(lang, 'explorer.chartTopSubnets')}
              helpTip={translate(lang, 'explorer.chartTopSubnetsHelp')}
              categories={topSubnetBar.categories}
              series={topSubnetBar.series}
              height={280}
              loading={loading}
            />
          </div>

          <HeatmapChart
            lang={lang}
            theme={theme}
            title={translate(lang, 'explorer.chartHeatmap')}
            helpTip={translate(lang, 'explorer.chartHeatmapHelp')}
            dayLabels={heatmapMatrix.dayLabels}
            cells={heatmapMatrix.cells}
            height={235}
            loading={loading}
          />

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
            <Panel
              flush
              title={translate(lang, topDomainView === 'accessed' ? 'explorer.topAccessed' : 'explorer.topBlocked')}
              actions={
                <Segmented
                  ariaLabel={translate(lang, 'explorer.topAccessed')}
                  options={[
                    { value: 'accessed', label: translate(lang, 'explorer.topAll') },
                    { value: 'blocked', label: translate(lang, 'explorer.topBlockedTab') },
                  ]}
                  value={topDomainView}
                  onChange={setTopDomainView}
                />
              }
            >
              <RankList rows={topDomainRows} emptyLabel={translate(lang, 'common.noData')} />
            </Panel>

            <Panel
              flush
              title={translate(lang, clientView === 'clients' ? 'explorer.topClients' : 'explorer.topSubnets')}
              actions={
                <Segmented
                  ariaLabel={translate(lang, 'explorer.topClients')}
                  options={[
                    { value: 'clients', label: 'IP' },
                    { value: 'subnets', label: 'Subnet' },
                  ]}
                  value={clientView}
                  onChange={setClientView}
                />
              }
            >
              <RankList rows={clientRows} emptyLabel={translate(lang, 'common.noData')} />
            </Panel>

            <Panel flush title={translate(lang, 'explorer.qtypeBreakdown')}>
              <RankList rows={qtypeRows} emptyLabel={translate(lang, 'common.noData')} />
            </Panel>
          </div>
        </>
      )}

      <Panel
        title={translate(lang, 'explorer.filtersTitle')}
        actions={
          <>
            <Button variant="quiet" size="sm" icon={RotateCcw} onClick={handleResetFilters}>
              {translate(lang, 'explorer.clearFilters')}
            </Button>
            <Button size="sm" icon={Filter} type="submit" form="explorer-filters">
              {translate(lang, 'explorer.applyFilters')}
            </Button>
          </>
        }
      >
        <form id="explorer-filters" onSubmit={handleApplyFilters} className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div className="sm:col-span-2 flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, 'explorer.filterDomain')}
                placeholder={translate(lang, 'explorer.filterDomain')}
                value={draftFilters.domain}
                onChange={(e) => setDraftFilters({ ...draftFilters, domain: e.target.value })}
              />
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterDomain')} size="sm" />
          </div>
          <div className="flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, range === 'realtime' ? 'explorer.filterClient' : 'explorer.filterClientHist')}
                placeholder={translate(lang, range === 'realtime' ? 'explorer.filterClient' : 'explorer.filterClientHist')}
                value={draftFilters.clientIp}
                onChange={(e) => setDraftFilters({ ...draftFilters, clientIp: e.target.value })}
              />
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterClient')} size="sm" />
          </div>
          <div className="flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, 'explorer.filterSubnet')}
                placeholder={translate(lang, 'explorer.filterSubnet')}
                value={draftFilters.subnetGroup}
                onChange={(e) => setDraftFilters({ ...draftFilters, subnetGroup: e.target.value })}
              />
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterSubnet')} size="sm" />
          </div>
          <div className="flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <Select aria-label="QType" value={draftFilters.qtype} onChange={(e) => setDraftFilters({ ...draftFilters, qtype: e.target.value })}>
                <option value="">{translate(lang, 'explorer.filterQtype')}</option>
                {QTYPE_OPTIONS.filter(Boolean).map((qt) => (
                  <option key={qt} value={qt}>
                    {qt}
                  </option>
                ))}
              </Select>
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterQtype')} size="sm" />
          </div>
          <div className="flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <Select aria-label="RCODE" value={draftFilters.rcode} onChange={(e) => setDraftFilters({ ...draftFilters, rcode: e.target.value })}>
                <option value="">{translate(lang, 'explorer.filterRcode')}</option>
                {RCODE_OPTIONS.filter(Boolean).map((rc) => (
                  <option key={rc} value={rc}>
                    {rc}
                  </option>
                ))}
              </Select>
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterRcode')} size="sm" />
          </div>
          <div className="flex items-center gap-1.5">
            <div className="min-w-0 flex-1">
              <Select aria-label="Action" value={draftFilters.action} onChange={(e) => setDraftFilters({ ...draftFilters, action: e.target.value })}>
                <option value="">{translate(lang, 'explorer.filterAction')}</option>
                {ACTION_OPTIONS.filter(Boolean).map((act) => (
                  <option key={act} value={act}>
                    {act}
                  </option>
                ))}
              </Select>
            </div>
            <HelpTip lang={lang} text={translate(lang, 'help.explorerFilterAction')} size="sm" />
          </div>
          <div className="flex h-10 items-center">
            <CheckboxField
              label={translate(lang, 'explorer.onlyBlocked')}
              checked={draftFilters.onlyBlocked}
              onChange={(checked) => setDraftFilters({ ...draftFilters, onlyBlocked: checked })}
              lang={lang}
              help={translate(lang, 'help.explorerOnlyBlocked')}
            />
          </div>
        </form>
      </Panel>

      {canViewRaw && (
        <Segmented ariaLabel={translate(lang, 'explorer.viewAria')} options={tabOptions} value={tab} onChange={handleTabSelect} />
      )}

      {tab === 'live' && (
        <div
          data-theme="dark"
          className="overflow-hidden rounded-card border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-label">
              <StatusBadge variant={wsBadgeVariant} dot pulse={wsStatus === 'open' && !wsPaused}>
                {wsStatusLabel}
              </StatusBadge>
              <span style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'explorer.wsNodeNotice')}{' '}
                <strong className="font-mono-tabular" style={{ color: 'var(--text-primary)' }}>
                  {scopeNode === 'cluster' ? 'local' : scopeNode}
                </strong>
              </span>
              <span style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'explorer.wsDropped')}:{' '}
                <strong className="tabular-nums" style={{ color: 'var(--text-primary)' }}>
                  {wsDropped}
                </strong>
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Segmented
                ariaLabel={translate(lang, 'explorer.wsMaxPerSec')}
                options={[25, 50, 100].map((v) => ({ value: String(v), label: `${v}/s` }))}
                value={String(wsMaxPerSec)}
                onChange={(v) => setWsMaxPerSec(Number(v))}
              />
              <Button variant="quiet" size="sm" icon={wsPaused ? Play : Pause} onClick={() => setWsPaused((p) => !p)}>
                {translate(lang, wsPaused ? 'explorer.wsResume' : 'explorer.wsPause')}
              </Button>
              <Button
                variant="quiet"
                size="sm"
                icon={Trash2}
                onClick={() => {
                  setLiveRows([]);
                  setWsDropped(0);
                }}
              >
                {translate(lang, 'explorer.wsClear')}
              </Button>
              {(wsStatus === 'closed' || wsStatus === 'error') && (
                <Button
                  size="sm"
                  icon={RefreshCw}
                  onClick={() => {
                    setWsDropped(0);
                    setWsReconnectTick((t) => t + 1);
                  }}
                >
                  {translate(lang, 'explorer.wsReconnect')}
                </Button>
              )}
            </div>
          </div>

          {wsError && (
            <div className="px-4 pt-3">
              <Notice tone="danger">
                <span className="font-mono-tabular">{wsError}</span>
              </Notice>
            </div>
          )}

          <DataTable
            caption={translate(lang, 'explorer.tabLive')}
            columns={liveColumns}
            rows={liveRows}
            rowKey={(ev) => ev._key}
            empty={{
              title: wsStatus === 'open' ? translate(lang, 'explorer.wsWaiting') : translate(lang, 'common.noData'),
            }}
          />
        </div>
      )}

      {tab === 'grouped' && (
        <Panel flush>
          <DataTable
            caption={translate(lang, 'explorer.tabGrouped')}
            columns={domainColumns}
            rows={domains}
            rowKey={(d) => d.domain}
            loading={loading}
            loadingLabel={translate(lang, 'common.loading')}
            empty={emptyState}
          />
          {domains.length > 0 && (
            <PaginationBar
              lang={lang}
              offset={domainsOffset}
              shown={domains.length}
              total={domainsTotal}
              canNext={domains.length >= PAGE_SIZE}
              busy={loading}
              onPrev={() => setDomainsOffset((o) => Math.max(0, o - PAGE_SIZE))}
              onNext={() => setDomainsOffset((o) => o + PAGE_SIZE)}
            />
          )}
        </Panel>
      )}

      {tab === 'raw' && (
        <Panel flush>
          <DataTable
            caption={translate(lang, 'explorer.tabRaw')}
            columns={queryColumns}
            rows={queries}
            rowKey={(q) => `${q.node_id}-${q.id}-${q.ts}`}
            loading={loading}
            loadingLabel={translate(lang, 'common.loading')}
            empty={emptyState}
          />
          {queries.length > 0 && (
            <PaginationBar
              lang={lang}
              offset={queriesOffset}
              shown={queries.length}
              total={queriesTotal}
              canNext={queriesOffset + queries.length < queriesTotal}
              busy={loading}
              onPrev={() => setQueriesOffset((o) => Math.max(0, o - PAGE_SIZE))}
              onNext={() => setQueriesOffset((o) => o + PAGE_SIZE)}
            />
          )}
        </Panel>
      )}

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
