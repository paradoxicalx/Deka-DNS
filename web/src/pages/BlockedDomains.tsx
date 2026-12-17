import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, Download, Play, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import type {
  AuthMeResponse,
  ClusterDomainRollupsResponse,
  ClusterOverview,
  DomainHourlyStat,
  Peer,
  TelemetrySummary,
  UnreachablePeer,
} from '../lib/types';
import { HorizontalBarChart } from '../components/AnalyticsCharts';
import { DomainDrilldown } from '../components/DomainDrilldown';
import { MetricsChart } from '../components/MetricsChart';
import type { Theme } from '../components/Shell';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Select, TextInput } from '../components/ui/Field';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

type BlockedRange = '24h' | '7d' | '30d';

const MAX_RETENTION_SECONDS = 30 * 86400;
const PAGE_SIZE = 50;

interface BlockedDomainsProps {
  lang: Lang;
  theme: Theme;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onRefreshCluster: () => Promise<void>;
}

function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

function computeWindow(range: BlockedRange): { from: number; to: number } {
  const now = Math.floor(Date.now() / 1000);
  const seconds = range === '24h' ? 86400 : range === '7d' ? 7 * 86400 : MAX_RETENTION_SECONDS;
  return { from: now - Math.min(seconds, MAX_RETENTION_SECONDS), to: now };
}

export function BlockedDomains({
  lang,
  theme,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: BlockedDomainsProps) {
  const canMutate = user.role === 'admin' || user.role === 'operator';
  const closeLabel = translate(lang, 'common.close');

  const [range, setRange] = useState<BlockedRange>('30d');
  const [scopeNode, setScopeNode] = useState<'cluster' | string>('cluster');
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);

  const [domains, setDomains] = useState<DomainHourlyStat[]>([]);
  const [summary, setSummary] = useState<TelemetrySummary | null>(null);
  const [total, setTotal] = useState(0);
  const [unreachable, setUnreachable] = useState<UnreachablePeer[]>([]);
  const [whitelist, setWhitelist] = useState<string[]>([]);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busyDomain, setBusyDomain] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string; showSync?: boolean } | null>(null);
  const [drilldownDomain, setDrilldownDomain] = useState<string | null>(null);
  const [windowBounds, setWindowBounds] = useState<{ from: number; to: number }>(() => computeWindow('30d'));

  const nodeOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of peers) map.set(p.node_id, p.name || p.node_id);
    for (const n of overview?.nodes ?? []) map.set(n.node_id, n.name || n.node_id);
    return Array.from(map.entries())
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [overview, peers]);

  const whitelistSet = useMemo(() => new Set(whitelist.map(normalizeDomain)), [whitelist]);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    const bounds = computeWindow(range);
    setWindowBounds(bounds);
    try {
      const params = {
        from: bounds.from,
        to: bounds.to,
        search: search || undefined,
        only_blocked: true,
        limit: PAGE_SIZE,
        offset,
      };
      const [domRes, policies, summaryRes] = await Promise.all([
        scopeNode === 'cluster'
          ? api.clusterTelemetryDomains(params)
          : api.nodeTelemetryDomains(scopeNode, params),
        api.listPolicies().catch(() => []),
        (scopeNode === 'cluster'
          ? api.clusterTelemetrySummary({ from: bounds.from, to: bounds.to, top: 10 })
          : api.nodeTelemetrySummary(scopeNode, { from: bounds.from, to: bounds.to, top: 10 })
        ).catch(() => null),
      ]);
      setSummary(summaryRes);

      if ('unreachable' in domRes) {
        const cl = domRes as ClusterDomainRollupsResponse;
        setDomains(cl.domains ?? []);
        setTotal(cl.total ?? cl.domains?.length ?? 0);
        setUnreachable(cl.unreachable ?? []);
      } else {
        const list = domRes.domains ?? [];
        setDomains(list);
        setTotal(list.length);
        setUnreachable([]);
      }

      const wlPolicy = policies.find((p) => p.key === 'whitelist');
      if (wlPolicy?.payload_json) {
        try {
          const parsed = JSON.parse(wlPolicy.payload_json) as unknown;
          setWhitelist(Array.isArray(parsed) ? parsed.map((d) => String(d)) : []);
        } catch {
          setWhitelist([]);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [offset, range, scopeNode, search]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleWhitelist = async (domain: string) => {
    const norm = normalizeDomain(domain);
    setBusyDomain(norm);
    setFeedback(null);
    try {
      await api.clusterQuickAction(norm, 'whitelist');
      setWhitelist((prev) => (prev.some((d) => normalizeDomain(d) === norm) ? prev : [...prev, norm]));
      setFeedback({
        kind: 'ok',
        text: `${norm}: ${translate(lang, 'blocked.whitelistSuccess')}`,
        showSync: true,
      });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyDomain(null);
    }
  };

  const handleRemoveWhitelist = async (domain: string) => {
    const norm = normalizeDomain(domain);
    setBusyDomain(norm);
    setFeedback(null);
    try {
      const next = whitelist.filter((d) => normalizeDomain(d) !== norm);
      await api.putPolicy('whitelist', next);
      setWhitelist(next);
      setFeedback({
        kind: 'ok',
        text: `${norm}: ${translate(lang, 'blocked.whitelistRemoved')}`,
        showSync: true,
      });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyDomain(null);
    }
  };

  const handleSyncNow = async () => {
    setSyncing(true);
    try {
      const res = await api.clusterSyncAllPending();
      await onRefreshCluster();
      const failedCount = res.synced.filter((s) => s.status === 'failed').length;
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'overview.syncAllSuccess')} (v${res.target_version}: ${res.synced.length - failedCount} ok, ${failedCount} failed)`,
      });
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSyncing(false);
    }
  };

  const exportUrl = (format: 'csv' | 'json') => {
    const params = {
      scope: 'domains' as const,
      format,
      from: windowBounds.from,
      to: windowBounds.to,
      search: search || undefined,
      only_blocked: true,
      limit: 5000,
    };
    return scopeNode === 'cluster'
      ? api.clusterTelemetryExportUrl(params)
      : api.nodeTelemetryExportUrl(scopeNode, params);
  };

  const blockedHitsSum = useMemo(
    () => domains.reduce((acc, d) => acc + (d.blocked_count || 0), 0),
    [domains],
  );
  const whitelistedInPage = useMemo(
    () => domains.filter((d) => whitelistSet.has(normalizeDomain(d.domain))).length,
    [domains, whitelistSet],
  );

  const blockedTrendSeries = useMemo(() => {
    if (!summary || summary.hourly_series.length === 0) return [];
    if (range === '24h') {
      return [
        {
          name: translate(lang, 'explorer.colBlocked'),
          color: '#c92a2a',
          type: 'bar' as const,
          data: summary.hourly_series.map((p) => [p.hour_ts, p.blocked_count] as [number, number]),
        },
      ];
    }
    const dayMap = new Map<number, number>();
    for (const p of summary.hourly_series) {
      const dt = new Date(p.hour_ts * 1000);
      const dayStart = Math.floor(new Date(dt.getFullYear(), dt.getMonth(), dt.getDate()).getTime() / 1000);
      dayMap.set(dayStart, (dayMap.get(dayStart) ?? 0) + p.blocked_count);
    }
    const points = Array.from(dayMap.entries()).sort((a, b) => a[0] - b[0]);
    return [
      {
        name: translate(lang, 'explorer.colBlocked'),
        color: '#c92a2a',
        type: 'bar' as const,
        data: points,
      },
    ];
  }, [lang, range, summary]);

  const topBlockedList = useMemo(() => {
    const src = summary?.top_blocked_domains?.length ? summary.top_blocked_domains : domains;
    return src.slice(0, 10);
  }, [domains, summary]);

  const columns: Column<DomainHourlyStat>[] = [
    {
      key: 'domain',
      header: translate(lang, 'blocked.colDomain'),
      help: translate(lang, 'help.blockedColDomain'),
      mono: true,
      render: (d) => (
        <button
          type="button"
          onClick={() => setDrilldownDomain(d.domain)}
          className="cursor-pointer font-mono-tabular text-left underline decoration-dotted hover:opacity-80"
          style={{ color: 'var(--accent)' }}
        >
          {d.domain}
        </button>
      ),
    },
    {
      key: 'blocked',
      header: translate(lang, 'blocked.colBlockedHits'),
      help: translate(lang, 'help.blockedColHits'),
      align: 'right',
      mono: true,
      render: (d) => d.blocked_count.toLocaleString(),
    },
    {
      key: 'total',
      header: translate(lang, 'blocked.colTotalHits'),
      help: translate(lang, 'help.blockedColTotal'),
      align: 'right',
      mono: true,
      render: (d) => d.total_count.toLocaleString(),
    },
    {
      key: 'rate',
      header: translate(lang, 'blocked.colRate'),
      help: translate(lang, 'help.blockedColRate'),
      align: 'right',
      mono: true,
      render: (d) =>
        d.total_count > 0 ? `${((d.blocked_count / d.total_count) * 100).toFixed(1)}%` : '0%',
    },
    {
      key: 'status',
      header: translate(lang, 'blocked.colStatus'),
      help: translate(lang, 'help.blockedColStatus'),
      render: (d) => {
        const isWl = whitelistSet.has(normalizeDomain(d.domain));
        return (
          <StatusBadge variant={isWl ? 'ok' : 'danger'} dot>
            {translate(lang, isWl ? 'blocked.statusWhitelisted' : 'blocked.statusBlocked')}
          </StatusBadge>
        );
      },
    },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'blocked.colActions'),
            help: translate(lang, 'help.blockedColActions'),
            align: 'right' as const,
            render: (d: DomainHourlyStat) => {
              const norm = normalizeDomain(d.domain);
              const isWl = whitelistSet.has(norm);
              const busy = busyDomain === norm;
              return isWl ? (
                <Button
                  size="sm"
                  variant="quiet"
                  icon={Trash2}
                  loading={busy}
                  disabled={busyDomain !== null}
                  onClick={() => void handleRemoveWhitelist(d.domain)}
                >
                  {translate(lang, 'blocked.removeWhitelistBtn')}
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="secondary"
                  icon={ShieldCheck}
                  loading={busy}
                  disabled={busyDomain !== null}
                  onClick={() => void handleWhitelist(d.domain)}
                >
                  {translate(lang, 'blocked.whitelistBtn')}
                </Button>
              );
            },
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'blocked.desc')}
        actions={
          <>
            <Segmented
              ariaLabel={translate(lang, 'blocked.statWindow')}
              options={[
                { value: '24h', label: translate(lang, 'blocked.range24h') },
                { value: '7d', label: translate(lang, 'blocked.range7d') },
                { value: '30d', label: translate(lang, 'blocked.range30d') },
              ]}
              value={range}
              onChange={(next) => {
                setRange(next as BlockedRange);
                setOffset(0);
              }}
            />
            <div className="w-44">
              <Select
                uiSize="sm"
                aria-label={translate(lang, 'explorer.scopeCluster')}
                value={scopeNode}
                onChange={(e) => {
                  setScopeNode(e.target.value);
                  setOffset(0);
                }}
              >
                <option value="cluster">{translate(lang, 'explorer.scopeCluster')}</option>
                {nodeOptions.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </Select>
            </div>
            <a href={exportUrl('csv')} download>
              <Button variant="quiet" size="sm" icon={Download}>
                CSV
              </Button>
            </a>
            <a href={exportUrl('json')} download>
              <Button variant="quiet" size="sm" icon={Download}>
                JSON
              </Button>
            </a>
            <Button variant="secondary" size="sm" icon={RefreshCw} loading={loading} onClick={() => void loadData()}>
              {translate(lang, 'shell.refresh')}
            </Button>
          </>
        }
      />

      {unreachable.length > 0 && (
        <Notice tone="warn" title={translate(lang, 'shell.unreachable')}>
          <span className="font-mono-tabular">
            {unreachable.map((u) => `${u.name || u.node_id}: ${u.error}`).join(' · ')}
          </span>
        </Notice>
      )}

      {error && (
        <Notice tone="danger">
          <span className="font-mono-tabular">{error}</span>
        </Notice>
      )}

      {feedback && (
        <Notice
          tone={feedback.kind === 'ok' ? 'ok' : 'danger'}
          onDismiss={() => setFeedback(null)}
          dismissLabel={closeLabel}
          action={
            feedback.showSync && canMutate ? (
              <Button size="sm" icon={Play} loading={syncing} onClick={() => void handleSyncNow()}>
                {translate(lang, 'shell.syncNow')}
              </Button>
            ) : undefined
          }
        >
          <span className="inline-flex items-center gap-1.5 font-mono-tabular">
            {feedback.kind === 'ok' && <CheckCircle2 className="h-4 w-4 shrink-0" />}
            {feedback.text}
          </span>
        </Notice>
      )}

      <StatStrip
        lang={lang}
        items={[
          {
            label: translate(lang, 'blocked.statDomains'),
            value: total.toLocaleString(),
            help: translate(lang, 'help.blockedStatDomains'),
          },
          {
            label: translate(lang, 'blocked.statHits'),
            value: blockedHitsSum.toLocaleString(),
            tone: blockedHitsSum > 0 ? 'warn' : 'default',
            help: translate(lang, 'help.blockedStatHits'),
          },
          {
            label: translate(lang, 'blocked.statWhitelisted'),
            value: whitelistedInPage.toLocaleString(),
            unit: `/ ${domains.length}`,
            tone: whitelistedInPage > 0 ? 'ok' : 'default',
            help: translate(lang, 'help.blockedStatWhitelisted'),
          },
          {
            label: translate(lang, 'blocked.statWindow'),
            value: range === '24h' ? '24h' : range === '7d' ? '7d' : '30d',
            unit: 'max 30d',
            help: translate(lang, 'help.blockedStatWindow'),
          },
        ]}
      />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <MetricsChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'blocked.chartTrend')}
          helpTip={translate(lang, 'blocked.chartTrendHelp')}
          series={blockedTrendSeries}
          yAxes={[{ min: 0 }]}
          height={255}
          loading={loading}
        />
        <HorizontalBarChart
          lang={lang}
          theme={theme}
          title={translate(lang, 'blocked.chartTopBlocked')}
          helpTip={translate(lang, 'blocked.chartTopBlockedHelp')}
          categories={topBlockedList.map((d) => d.domain)}
          series={[
            {
              name: translate(lang, 'explorer.colBlocked'),
              color: '#c92a2a',
              data: topBlockedList.map((d) => d.blocked_count || d.total_count),
            },
          ]}
          height={255}
          loading={loading}
          onBarClick={(dom) => setDrilldownDomain(dom)}
        />
      </div>

      <Panel
        flush
        title={`${translate(lang, 'blocked.title')} (${domains.length})`}
        actions={
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setOffset(0);
              setSearch(searchInput.trim());
            }}
            className="flex items-center gap-2"
          >
            <div className="w-60">
              <TextInput
                uiSize="sm"
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder={translate(lang, 'blocked.searchPlaceholder')}
                aria-label={translate(lang, 'blocked.searchPlaceholder')}
              />
            </div>
            <Button type="submit" size="sm" variant="secondary">
              {translate(lang, 'explorer.applyFilters')}
            </Button>
          </form>
        }
      >
        <DataTable
          lang={lang}
          caption={translate(lang, 'blocked.title')}
          columns={columns}
          rows={domains}
          rowKey={(d) => d.domain}
          loading={loading}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{ title: translate(lang, 'blocked.empty'), hint: translate(lang, 'blocked.emptyHint') }}
        />

        {domains.length > 0 && (
          <div className="flex items-center justify-between border-t px-5 py-3 text-label" style={{ borderColor: 'var(--divider-soft)', color: 'var(--text-muted)' }}>
            <span className="font-mono-tabular">
              {offset + 1}–{offset + domains.length} / {total}
            </span>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="quiet" disabled={loading || offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}>
                {translate(lang, 'explorer.prevPage')}
              </Button>
              <Button size="sm" variant="quiet" disabled={loading || domains.length < PAGE_SIZE} onClick={() => setOffset((o) => o + PAGE_SIZE)}>
                {translate(lang, 'explorer.nextPage')}
              </Button>
            </div>
          </div>
        )}
      </Panel>

      <DomainDrilldown
        lang={lang}
        theme={theme}
        userRole={user.role}
        domain={drilldownDomain}
        nodeId={scopeNode === 'cluster' ? null : scopeNode}
        onlineNodes={overview?.nodes ?? []}
        fromTs={windowBounds.from}
        toTs={windowBounds.to}
        onClose={() => setDrilldownDomain(null)}
        onQuickActionDone={(res) => {
          const norm = normalizeDomain(res.domain);
          setWhitelist((prev) => (prev.some((d) => normalizeDomain(d) === norm) ? prev : [...prev, norm]));
          setFeedback({
            kind: 'ok',
            text: `${norm}: ${translate(lang, 'blocked.whitelistSuccess')}`,
            showSync: true,
          });
          void onRefreshCluster();
        }}
        onNavigateToSync={() => onNavigate('cluster-overview')}
      />
    </div>
  );
}
