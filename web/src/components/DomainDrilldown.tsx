import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  CheckCircle2,
  ChevronDown,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type {
  ClientHourlyStat,
  DomainDrilldown as DomainDrilldownData,
  DomainHourlyStat,
  LocalInfo,
  QTypeHourlyStat,
  QueryEventRow,
  QuickActionResponse,
  Role,
} from '../lib/types';
import { DigPanel } from './DigPanel';
import { HelpTip } from './HelpTip';
import { MetricsChart } from './MetricsChart';
import type { Theme } from './Shell';
import { StatusBadge } from './StatusBadge';
import { ruleSourceLabel } from '../lib/ruleLabels';

interface DomainDrilldownProps {
  lang: Lang;
  theme: Theme;
  userRole: Role;
  domain: string | null;
  nodeId?: string | null;
  onlineNodes: LocalInfo[];
  fromTs?: number;
  toTs?: number;
  onClose: () => void;
  onQuickActionDone?: (res: QuickActionResponse) => void;
  onNavigateToSync?: () => void;
}

type DrilldownTab = 'summary' | 'recent' | 'dig';

function mergeDrilldowns(domain: string, parts: DomainDrilldownData[]): DomainDrilldownData {
  if (parts.length === 1) return parts[0];

  const hourlyMap = new Map<number, DomainHourlyStat>();
  const clientMap = new Map<string, ClientHourlyStat>();
  const qtypeMap = new Map<string, QTypeHourlyStat>();
  const events: QueryEventRow[] = [];

  let totalCount = 0;
  let blockedCount = 0;
  let cacheHitCount = 0;
  let errorCount = 0;
  let weightedLatencySum = 0;

  for (const p of parts) {
    totalCount += p.total_count;
    blockedCount += p.blocked_count;
    cacheHitCount += p.cache_hit_count;
    errorCount += p.error_count;
    weightedLatencySum += p.avg_latency_ms * p.total_count;

    for (const h of p.hourly) {
      const prev = hourlyMap.get(h.hour_ts);
      if (prev) {
        prev.total_count += h.total_count;
        prev.blocked_count += h.blocked_count;
        prev.cache_hit_count += h.cache_hit_count;
        prev.error_count += h.error_count;
        prev.latency_sum_us += h.latency_sum_us;
      } else {
        hourlyMap.set(h.hour_ts, { ...h });
      }
    }

    for (const c of p.top_clients) {
      const key = `${c.client_ip}|${c.subnet_group}`;
      const prev = clientMap.get(key);
      if (prev) {
        prev.total_count += c.total_count;
        prev.blocked_count += c.blocked_count;
        prev.error_count += c.error_count;
      } else {
        clientMap.set(key, { ...c });
      }
    }

    for (const q of p.qtypes) {
      const key = `${q.qtype}|${q.rcode}`;
      const prev = qtypeMap.get(key);
      if (prev) {
        prev.total_count += q.total_count;
      } else {
        qtypeMap.set(key, { ...q });
      }
    }

    events.push(...p.recent_events);
  }

  return {
    domain,
    total_count: totalCount,
    blocked_count: blockedCount,
    cache_hit_count: cacheHitCount,
    error_count: errorCount,
    avg_latency_ms: totalCount > 0 ? weightedLatencySum / totalCount : 0,
    hourly: Array.from(hourlyMap.values()).sort((a, b) => a.hour_ts - b.hour_ts),
    top_clients: Array.from(clientMap.values())
      .sort((a, b) => b.total_count - a.total_count)
      .slice(0, 20),
    qtypes: Array.from(qtypeMap.values()).sort((a, b) => b.total_count - a.total_count),
    recent_events: events.sort((a, b) => b.ts - a.ts || b.id - a.id).slice(0, 100),
  };
}

function formatTs(tsSec: number): string {
  if (!tsSec) return '-';
  const d = new Date(tsSec * 1000);
  return d.toLocaleString(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function DomainDrilldown({
  lang,
  theme,
  userRole,
  domain,
  nodeId,
  onlineNodes,
  fromTs,
  toTs,
  onClose,
  onQuickActionDone,
  onNavigateToSync,
}: DomainDrilldownProps) {
  const [tab, setTab] = useState<DrilldownTab>('summary');
  const [scopeNode, setScopeNode] = useState<string>(nodeId || 'all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [partialErrors, setPartialErrors] = useState<string[]>([]);
  const [data, setData] = useState<DomainDrilldownData | null>(null);

  const [actionBusy, setActionBusy] = useState<'block' | 'whitelist' | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [quickResult, setQuickResult] = useState<QuickActionResponse | null>(null);

  const canMutate = userRole !== 'viewer';
  const langRef = useRef<Lang>(lang);
  langRef.current = lang;
  const fetchSeqRef = useRef(0);

  const onlineNodeIdsKey = useMemo(
    () => onlineNodes.map((n) => n.node_id).sort().join(','),
    [onlineNodes],
  );

  useEffect(() => {
    setScopeNode(nodeId || 'all');
    setQuickResult(null);
    setActionErr(null);
  }, [domain, nodeId]);

  const fetchDetail = useCallback(async () => {
    if (!domain) return;
    const seq = ++fetchSeqRef.current;
    setLoading(true);
    setError(null);
    setPartialErrors([]);

    try {
      if (scopeNode !== 'all') {
        const res = await api.nodeTelemetryDomainDetail(scopeNode, domain, {
          from: fromTs,
          to: toTs,
          limit: 100,
        });
        if (fetchSeqRef.current !== seq) return;
        setData(res);
      } else {
        const targets = onlineNodeIdsKey ? onlineNodeIdsKey.split(',') : [];
        if (targets.length === 0) {
          setData(null);
          setError(translate(langRef.current, 'common.noData'));
          return;
        }
        const settled = await Promise.allSettled(
          targets.map((nid) =>
            api.nodeTelemetryDomainDetail(nid, domain, {
              from: fromTs,
              to: toTs,
              limit: 100,
            }),
          ),
        );
        if (fetchSeqRef.current !== seq) return;
        const okParts: DomainDrilldownData[] = [];
        const errs: string[] = [];
        settled.forEach((item, idx) => {
          if (item.status === 'fulfilled') {
            okParts.push(item.value);
          } else {
            errs.push(`${targets[idx]}: ${item.reason instanceof Error ? item.reason.message : 'error'}`);
          }
        });
        setPartialErrors(errs);
        if (okParts.length > 0) {
          setData(mergeDrilldowns(domain, okParts));
        } else {
          setData(null);
          setError(errs.join('; ') || 'Failed to load domain details');
        }
      }
    } catch (err) {
      if (fetchSeqRef.current !== seq) return;
      setError(err instanceof Error ? err.message : 'Failed to load domain details');
      setData(null);
    } finally {
      if (fetchSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [domain, fromTs, onlineNodeIdsKey, scopeNode, toTs]);

  useEffect(() => {
    if (!domain) return;
    void fetchDetail();
  }, [domain, fetchDetail]);

  useEffect(() => {
    if (!domain) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [domain, onClose]);

  const hourlySeries = useMemo(() => {
    if (!data || data.hourly.length === 0) return [];
    return [
      {
        name: translate(lang, 'explorer.colTotal'),
        color: '#0066cc',
        area: true,
        data: data.hourly.map((h) => [h.hour_ts, h.total_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colBlocked'),
        color: '#c92a2a',
        data: data.hourly.map((h) => [h.hour_ts, h.blocked_count] as [number, number]),
      },
      {
        name: translate(lang, 'explorer.colCacheHit'),
        color: '#1b7f4b',
        data: data.hourly.map((h) => [h.hour_ts, h.cache_hit_count] as [number, number]),
      },
    ];
  }, [data, lang]);

  if (!domain) return null;

  const handleQuickAction = async (action: 'block' | 'whitelist') => {
    if (!canMutate || actionBusy) return;
    setActionBusy(action);
    setActionErr(null);
    try {
      const res = await api.clusterQuickAction(domain, action);
      setQuickResult(res);
      onQuickActionDone?.(res);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : 'Quick action failed');
    } finally {
      setActionBusy(null);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/40 backdrop-blur-sm" onClick={onClose} />
      <aside
        role="dialog"
        aria-label={`${translate(lang, 'drilldown.title')}: ${domain}`}
        className="relative z-10 flex h-full w-full max-w-3xl flex-col overflow-hidden rounded-l-[18px] border-l"
        style={{ backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border)' }}
      >
        {/* Top Bar */}
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="min-w-0">
            <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'drilldown.title')}
            </div>
            <h2 className="font-display m-0 truncate text-[21px] font-semibold tracking-[-0.015em] font-mono-tabular" style={{ color: 'var(--accent)' }}>
              {domain}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative inline-flex items-center">
              <select
                aria-label={translate(lang, 'common.node')}
                value={scopeNode}
                onChange={(e) => setScopeNode(e.target.value)}
                className="h-9 appearance-none rounded-full border pl-3.5 pr-9 py-0 leading-[34px] text-[12.5px] outline-none cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <option value="all">{translate(lang, 'explorer.scopeCluster')}</option>
                {onlineNodes.map((n) => (
                  <option key={n.node_id} value={n.node_id}>
                    {n.name || n.node_id}
                  </option>
                ))}
              </select>
              <ChevronDown
                className="pointer-events-none absolute top-1/2 right-3.5 h-3.5 w-3.5 -translate-y-1/2"
                style={{ color: 'var(--text-muted)' }}
                aria-hidden="true"
              />
            </div>

            {canMutate ? (
              <>
                <button
                  type="button"
                  disabled={actionBusy !== null}
                  onClick={() => void handleQuickAction('block')}
                  className="apple-pressable inline-flex h-9 items-center gap-1.5 rounded-full border px-3.5 text-[12.5px] font-semibold disabled:opacity-50 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  <Ban className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'drilldown.blockDomain')}</span>
                </button>
                <button
                  type="button"
                  disabled={actionBusy !== null}
                  onClick={() => void handleQuickAction('whitelist')}
                  className="apple-pressable inline-flex h-9 items-center gap-1.5 rounded-full border px-3.5 text-[12.5px] font-semibold disabled:opacity-50 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--ok-soft)',
                    borderColor: 'color-mix(in srgb, var(--ok) 30%, transparent)',
                    color: 'var(--ok)',
                  }}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'drilldown.whitelistDomain')}</span>
                </button>
                <HelpTip lang={lang} text={translate(lang, 'help.quickActionPending')} align="right" />
              </>
            ) : (
              <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
            )}

            <button
              type="button"
              onClick={onClose}
              aria-label={translate(lang, 'common.close')}
              className="apple-pressable inline-flex h-9 w-9 items-center justify-center rounded-full border p-0 hover:opacity-80 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface-2)',
                borderColor: 'var(--border)',
                color: 'var(--text-secondary)',
              }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {/* Quick Action Pending Sync Banner */}
          {quickResult && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2 text-xs"
              style={{
                backgroundColor: 'var(--warn-soft)',
                borderColor: 'color-mix(in srgb, var(--warn) 40%, transparent)',
                color: 'var(--warn)',
              }}
            >
              <div className="flex items-start gap-2">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">{translate(lang, 'drilldown.pendingNotice')}</div>
                  <div className="text-[12px]" style={{ color: 'var(--text-primary)' }}>
                    {quickResult.added
                      ? `${translate(lang, 'drilldown.pendingDetail')} v${quickResult.target_policy_version} (${quickResult.policy_key}).`
                      : `${translate(lang, 'drilldown.alreadyPresent')} v${quickResult.target_policy_version}.`}
                  </div>
                </div>
              </div>
              {onNavigateToSync && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigateToSync();
                  }}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-[12px] font-normal cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <span>{translate(lang, 'drilldown.goSyncNow')}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          )}

          {actionErr && (
            <div
              className="flex items-center gap-2 rounded-[11px] border px-3.5 py-2.5 text-[13px]"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                color: 'var(--danger)',
              }}
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span>{actionErr}</span>
            </div>
          )}

          {partialErrors.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {partialErrors.map((msg) => (
                <span
                  key={msg}
                  className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--warn-soft)',
                    borderColor: 'color-mix(in srgb, var(--warn) 35%, transparent)',
                    color: 'var(--warn)',
                  }}
                >
                  <AlertTriangle className="h-3 w-3" />
                  {msg}
                </span>
              ))}
            </div>
          )}

          {error && (
            <div
              className="flex items-center justify-between rounded-[11px] border px-3.5 py-2.5 text-[13px]"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                color: 'var(--danger)',
              }}
            >
              <span>{error}</span>
              <button
                type="button"
                onClick={() => void fetchDetail()}
                className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                style={{ borderColor: 'currentColor' }}
              >
                <RefreshCw className="h-3 w-3" />
                {translate(lang, 'common.retry')}
              </button>
            </div>
          )}

          {/* KPI Strip */}
          {data && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {[
                { label: translate(lang, 'explorer.kpiTotal'), value: data.total_count.toLocaleString() },
                {
                  label: translate(lang, 'explorer.kpiBlocked'),
                  value: data.blocked_count.toLocaleString(),
                  color: data.blocked_count > 0 ? 'var(--danger)' : undefined,
                },
                {
                  label: translate(lang, 'explorer.kpiCacheHit'),
                  value: `${
                    data.total_count > 0
                      ? ((data.cache_hit_count / data.total_count) * 100).toFixed(1)
                      : '0.0'
                  }%`,
                  color: 'var(--ok)',
                },
                {
                  label: translate(lang, 'explorer.colErrors'),
                  value: data.error_count.toLocaleString(),
                  color: data.error_count > 0 ? 'var(--warn)' : undefined,
                },
                {
                  label: translate(lang, 'explorer.kpiAvgLatency'),
                  value: `${data.avg_latency_ms.toFixed(2)} ms`,
                },
              ].map((kpi) => (
                <div
                  key={kpi.label}
                  className="rounded-[11px] border px-3.5 py-3"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                >
                  <div className="text-[11px] truncate" style={{ color: 'var(--text-muted)' }}>
                    {kpi.label}
                  </div>
                  <div
                    className="font-display mt-1 text-[20px] font-semibold tracking-[-0.02em] tabular-nums"
                    style={{ color: kpi.color ?? 'var(--text-primary)' }}
                  >
                    {kpi.value}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Hourly Chart */}
          <MetricsChart
            lang={lang}
            theme={theme}
            title={translate(lang, 'drilldown.hourlyChart')}
            series={hourlySeries}
            height={175}
            loading={loading}
          />

          {/* Sub-tabs */}
          <div className="flex items-center gap-1 border-b" style={{ borderColor: 'var(--border)' }}>
            {(
              [
                ['summary', translate(lang, 'drilldown.tabSummary')],
                ['recent', translate(lang, 'drilldown.tabRecent')],
                ['dig', translate(lang, 'drilldown.tabDig')],
              ] as const
            ).map(([key, label]) => {
              const active = tab === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setTab(key)}
                  className="border-b-2 px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer"
                  style={{
                    borderColor: active ? 'var(--accent)' : 'transparent',
                    color: active ? 'var(--accent)' : 'var(--text-secondary)',
                  }}
                >
                  {label}
                </button>
              );
            })}
          </div>

          {tab === 'summary' && data && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {/* Top Clients */}
              <div
                className="rounded border"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
              >
                <div
                  className="border-b px-3 py-1.5 text-xs font-semibold"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  {translate(lang, 'explorer.topClients')}
                </div>
                <div className="max-h-64 overflow-y-auto">
                  <table className="w-full border-collapse text-left text-[11.5px] font-mono-tabular">
                    <thead>
                      <tr className="border-b text-[10px] uppercase" style={{ borderColor: 'var(--border)', color: 'var(--text-muted)' }}>
                        <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colClient')}</th>
                        <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colSubnet')}</th>
                        <th className="px-2.5 py-1.5 text-right">{translate(lang, 'explorer.colTotal')}</th>
                        <th className="px-2.5 py-1.5 text-right">{translate(lang, 'explorer.colBlocked')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                      {data.top_clients.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-2.5 py-3 text-center" style={{ color: 'var(--text-muted)' }}>
                            {translate(lang, 'common.noData')}
                          </td>
                        </tr>
                      ) : (
                        data.top_clients.map((c) => (
                          <tr key={`${c.client_ip}-${c.subnet_group}`} style={{ borderColor: 'var(--border)' }}>
                            <td className="px-2.5 py-1.5">{c.client_ip}</td>
                            <td className="px-2.5 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                              {c.subnet_group || '-'}
                            </td>
                            <td className="px-2.5 py-1.5 text-right">{c.total_count}</td>
                            <td className="px-2.5 py-1.5 text-right" style={{ color: c.blocked_count > 0 ? 'var(--danger)' : 'var(--text-muted)' }}>
                              {c.blocked_count}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* QTypes */}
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
                <div className="max-h-64 overflow-y-auto">
                  <table className="w-full border-collapse text-left text-[11.5px] font-mono-tabular">
                    <thead>
                      <tr className="border-b text-[10px] uppercase" style={{ borderColor: 'var(--border)', color: 'var(--text-muted)' }}>
                        <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colQtype')}</th>
                        <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colRcode')}</th>
                        <th className="px-2.5 py-1.5 text-right">{translate(lang, 'explorer.colTotal')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                      {data.qtypes.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-2.5 py-3 text-center" style={{ color: 'var(--text-muted)' }}>
                            {translate(lang, 'common.noData')}
                          </td>
                        </tr>
                      ) : (
                        data.qtypes.map((q) => (
                          <tr key={`${q.qtype}-${q.rcode}`} style={{ borderColor: 'var(--border)' }}>
                            <td className="px-2.5 py-1.5 font-semibold">{q.qtype}</td>
                            <td className="px-2.5 py-1.5">{q.rcode}</td>
                            <td className="px-2.5 py-1.5 text-right">{q.total_count}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {tab === 'recent' && data && (
            <div
              className="overflow-x-auto rounded border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <table className="w-full border-collapse text-left text-[11.5px] font-mono-tabular">
                <thead>
                  <tr
                    className="border-b text-[10px] uppercase"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colTime')}</th>
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colClient')}</th>
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colQtype')}</th>
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colRcode')}</th>
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colAction')}</th>
                    <th className="px-2.5 py-1.5">{translate(lang, 'explorer.colRuleSource')}</th>
                    <th className="px-2.5 py-1.5 text-right">{translate(lang, 'explorer.colLatency')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--border)' }}>
                  {data.recent_events.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-4 text-center" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    data.recent_events.map((ev, i) => (
                      <tr key={`${ev.id}-${ev.ts}-${i}`} style={{ borderColor: 'var(--border)' }}>
                        <td className="px-2.5 py-1.5 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                          {formatTs(ev.ts)}
                        </td>
                        <td className="px-2.5 py-1.5">{ev.client_ip}</td>
                        <td className="px-2.5 py-1.5">{ev.qtype}</td>
                        <td className="px-2.5 py-1.5">{ev.rcode}</td>
                        <td className="px-2.5 py-1.5">{ev.action}</td>
                        <td className="px-2.5 py-1.5" style={{ color: 'var(--text-secondary)' }}>
                          {ev.rule_source ? ruleSourceLabel(ev.rule_source) : '-'}
                        </td>
                        <td className="px-2.5 py-1.5 text-right">{(ev.latency_us / 1000).toFixed(2)} ms</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'dig' && (
            <DigPanel
              lang={lang}
              mode="cluster"
              nodes={onlineNodes}
              initialDomain={domain}
              autoRun
              compact
            />
          )}
        </div>
      </aside>
    </div>
  );
}
