import { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, RefreshCw, Server } from 'lucide-react';
import { api, ApiError, setUnauthorizedHandler } from './lib/api';
import {
  getInitialLang,
  persistLang,
  translate,
  type I18nKey,
  type Lang,
  type RouteId,
} from './lib/i18n';
import type {
  AuthMeResponse,
  ClusterOverview,
  Peer,
} from './lib/types';
import { Shell, type Theme } from './components/Shell';
import { StatusBadge, variantForStatus } from './components/StatusBadge';
import { HelpTip } from './components/HelpTip';
import { AuthPage } from './pages/AuthPage';
import { ClusterOverview as ClusterOverviewPage } from './pages/ClusterOverview';
import { NodeDetail } from './pages/NodeDetail';
import { AccessedDomains } from './pages/AccessedDomains';
import { KomdigiBlocklist } from './pages/KomdigiBlocklist';
import { ClientSubnets } from './pages/ClientSubnets';
import { ReverseDNS } from './pages/ReverseDNS';
import { BlockPageEditor } from './pages/BlockPageEditor';

function getInitialTheme(): Theme {
  try {
    const saved = window.localStorage.getItem('deka_dns_theme');
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'dark';
}

function persistTheme(theme: Theme): void {
  try {
    window.localStorage.setItem('deka_dns_theme', theme);
  } catch {
    // ignore storage errors
  }
  document.documentElement.setAttribute('data-theme', theme);
}

const ROUTE_LABEL_MAP: Record<Exclude<RouteId, 'node-detail'>, I18nKey> = {
  'cluster-overview': 'nav.clusterOverview',
  'accessed-domains': 'nav.accessedDomains',
  'komdigi-rpz': 'nav.komdigiRpz',
  'client-subnets': 'nav.clientSubnets',
  'reverse-dns': 'nav.reverseDns',
  'block-page': 'nav.blockPage',
  'provision-node': 'nav.provisionNode',
  'users-audit': 'nav.usersAudit',
  'alert-rules': 'nav.alertRules',
};

export function App() {
  const [lang, setLang] = useState<Lang>(getInitialLang);
  const [theme, setTheme] = useState<Theme>(getInitialTheme);

  const [authPhase, setAuthPhase] = useState<'loading' | 'auth' | 'ready'>('loading');
  const [needsSetup, setNeedsSetup] = useState(false);
  const [authBootErrorKey, setAuthBootErrorKey] = useState<I18nKey | null>(null);
  const [authBootErrorDetail, setAuthBootErrorDetail] = useState<string | null>(null);
  const [user, setUser] = useState<AuthMeResponse | null>(null);

  const [route, setRoute] = useState<RouteId>('cluster-overview');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const [overview, setOverview] = useState<ClusterOverview | null>(null);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [nodeQpsMap, setNodeQpsMap] = useState<Record<string, number>>({});
  const [firingAlertsCount, setFiringAlertsCount] = useState(0);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    persistLang(lang);
  }, [lang]);

  useLayoutEffect(() => {
    persistTheme(theme);
  }, [theme]);

  const handleLangChange = (next: Lang) => {
    setLang(next);
  };

  const handleThemeToggle = () => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      persistTheme(next);
      return next;
    });
  };

  const checkSession = useCallback(async () => {
    setAuthBootErrorKey(null);
    setAuthBootErrorDetail(null);
    try {
      const status = await api.authStatus();
      if (status.needs_setup) {
        setNeedsSetup(true);
        setUser(null);
        setAuthPhase('auth');
        return;
      }
      setNeedsSetup(false);
      try {
        const me = await api.authMe();
        setUser(me);
        setAuthPhase('ready');
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setUser(null);
          setAuthPhase('auth');
          return;
        }
        throw err;
      }
    } catch (err) {
      if (err instanceof Error && err.message) {
        setAuthBootErrorDetail(err.message);
      } else {
        setAuthBootErrorKey('auth.errStatusFailed');
      }
      setAuthPhase('loading');
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setNeedsSetup(false);
      setAuthPhase('auth');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    void checkSession();
  }, [checkSession]);

  const refreshClusterState = useCallback(async () => {
    setRefreshing(true);
    try {
      const [ovRes, peersRes, alertsRes] = await Promise.allSettled([
        api.clusterOverview(),
        api.listPeers(),
        api.clusterAlerts({ status: 'firing', limit: 200 }),
      ]);

      let nextOverview: ClusterOverview | null = null;
      if (ovRes.status === 'fulfilled') {
        nextOverview = ovRes.value;
        setOverview(ovRes.value);
      }
      if (peersRes.status === 'fulfilled') {
        setPeers(peersRes.value);
      }
      if (alertsRes.status === 'fulfilled') {
        setFiringAlertsCount(alertsRes.value.alerts.length);
      }

      if (nextOverview && nextOverview.nodes.length > 0) {
        const qpsEntries = await Promise.allSettled(
          nextOverview.nodes.map(async (n) => {
            const metrics = await api.nodeMetrics(n.node_id, { resolution: 'raw', limit: 1 });
            const qps =
              metrics.latest?.metrics.qps ??
              (metrics.raw.length > 0 ? metrics.raw[metrics.raw.length - 1].qps : undefined);
            return [n.node_id, qps] as const;
          }),
        );
        const nextMap: Record<string, number> = {};
        for (const item of qpsEntries) {
          if (item.status === 'fulfilled' && item.value[1] !== undefined) {
            nextMap[item.value[0]] = item.value[1];
          }
        }
        setNodeQpsMap(nextMap);
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (authPhase !== 'ready') return;
    void refreshClusterState();
    const timer = window.setInterval(() => {
      void refreshClusterState();
    }, 15000);
    return () => window.clearInterval(timer);
  }, [authPhase, refreshClusterState]);

  const handleLogout = async () => {
    try {
      await api.authLogout();
    } catch {
      // clear client session state regardless
    }
    setUser(null);
    setOverview(null);
    setPeers([]);
    setNodeQpsMap({});
    setFiringAlertsCount(0);
    setRoute('cluster-overview');
    setSelectedNodeId(null);
    setNeedsSetup(false);
    setAuthPhase('auth');
  };

  const handleNavigate = (nextRoute: RouteId, nodeId?: string) => {
    setRoute(nextRoute);
    if (nextRoute === 'node-detail' && nodeId) {
      setSelectedNodeId(nodeId);
    }
  };

  const authBootError =
    authBootErrorDetail ?? (authBootErrorKey ? translate(lang, authBootErrorKey) : null);

  if (authPhase === 'loading') {
    return (
      <div
        className="flex min-h-screen flex-col items-center justify-center gap-3 p-4"
        style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
      >
        {authBootError ? (
          <div
            className="max-w-md rounded border p-4 text-center"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <AlertTriangle className="mx-auto mb-2 h-6 w-6" style={{ color: 'var(--danger)' }} />
            <div className="mb-2 text-xs font-mono-tabular" style={{ color: 'var(--danger)' }}>
              {authBootError}
            </div>
            <button
              type="button"
              onClick={() => void checkSession()}
              className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold cursor-pointer"
              style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {translate(lang, 'common.retry')}
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-2 text-xs font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
            <RefreshCw className="h-4 w-4 animate-spin" style={{ color: 'var(--accent)' }} />
            <span>{translate(lang, 'auth.checking')}</span>
          </div>
        )}
      </div>
    );
  }

  if (authPhase === 'auth' || !user) {
    return (
      <AuthPage
        needsSetup={needsSetup}
        lang={lang}
        theme={theme}
        onLangChange={handleLangChange}
        onThemeToggle={handleThemeToggle}
        onSetupComplete={() => setNeedsSetup(false)}
        onAuthenticated={(me) => {
          setUser(me);
          setNeedsSetup(false);
          setAuthPhase('ready');
        }}
      />
    );
  }

  const activeNodeId =
    selectedNodeId ?? overview?.nodes[0]?.node_id ?? peers[0]?.node_id ?? null;

  const activeTitle =
    route === 'node-detail'
      ? `${translate(lang, 'common.node')}: ${activeNodeId ?? '-'}`
      : translate(lang, ROUTE_LABEL_MAP[route]);

  const renderMainContent = () => {
    if (route === 'cluster-overview') {
      return (
        <ClusterOverviewPage
          lang={lang}
          theme={theme}
          user={user}
          overview={overview}
          peers={peers}
          firingAlertsCount={firingAlertsCount}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'node-detail' && activeNodeId) {
      return (
        <NodeDetail
          lang={lang}
          theme={theme}
          user={user}
          nodeId={activeNodeId}
          overview={overview}
          peers={peers}
          onBackToCluster={() => handleNavigate('cluster-overview')}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'accessed-domains') {
      return (
        <AccessedDomains
          lang={lang}
          theme={theme}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'komdigi-rpz') {
      return (
        <KomdigiBlocklist
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'client-subnets') {
      return (
        <ClientSubnets
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'reverse-dns') {
      return (
        <ReverseDNS
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'block-page') {
      return (
        <BlockPageEditor
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    return (
      <div className="space-y-3">
        {/* Route Header */}
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <h1 className="m-0 text-sm font-bold">{activeTitle}</h1>
            <StatusBadge variant="info">{translate(lang, 'common.comingSoonBadge')}</StatusBadge>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
            <span>
              {translate(lang, 'common.cluster')}: {overview?.cluster_id ?? '-'}
            </span>
            <HelpTip lang={lang} align="right" text={translate(lang, 'help.clusterIdentity')} />
          </div>
        </div>

        {/* Live Cluster Summary Table in Scaffold */}
        <div
          className="rounded border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex items-center justify-between border-b px-3.5 py-2"
            style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
          >
            <span className="text-xs font-semibold">
              {translate(lang, 'common.placeholderTitle')} — {activeTitle}
            </span>
            <span className="text-[11px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
              {overview ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'shell.online')}` : translate(lang, 'common.loading')}
            </span>
          </div>

          <div className="p-3.5">
            <p className="mt-0 mb-3 text-xs" style={{ color: 'var(--text-secondary)' }}>
              {translate(lang, 'common.placeholderDesc')}
            </p>

            {overview && (
              <div className="overflow-x-auto rounded border" style={{ borderColor: 'var(--border)' }}>
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr
                      className="border-b text-[11px] uppercase"
                      style={{
                        backgroundColor: 'var(--bg-surface-2)',
                        borderColor: 'var(--border)',
                        color: 'var(--text-muted)',
                      }}
                    >
                      <th className="px-3 py-2 font-semibold">Node</th>
                      <th className="px-3 py-2 font-semibold">Role</th>
                      <th className="px-3 py-2 font-semibold">Advertise Addr</th>
                      <th className="px-3 py-2 font-semibold">Status</th>
                      <th className="px-3 py-2 font-semibold">Policy Version</th>
                      <th className="px-3 py-2 font-semibold">Sync Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                    {overview.nodes.map((node) => (
                      <tr
                        key={node.node_id}
                        onClick={() => handleNavigate('node-detail', node.node_id)}
                        className="cursor-pointer transition-colors hover:opacity-90"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <td className="px-3 py-2 font-semibold">
                          <span className="inline-flex items-center gap-1.5">
                            <Server className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                            {node.name}
                          </span>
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
                        <td className="px-3 py-2">
                          {node.applied_policy_version} / {node.target_policy_version}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge variant={variantForStatus(node.policy_sync_status)} dot>
                            {node.policy_sync_status === 'pending_sync' ? (
                              'Pending Sync'
                            ) : (
                              <span className="inline-flex items-center gap-1">
                                <CheckCircle2 className="h-3 w-3" />
                                In Sync
                              </span>
                            )}
                          </StatusBadge>
                        </td>
                      </tr>
                    ))}
                    {overview.unreachable.map((u) => (
                      <tr key={u.node_id} style={{ borderColor: 'var(--border)' }}>
                        <td className="px-3 py-2 font-semibold">{u.name || u.node_id}</td>
                        <td className="px-3 py-2">-</td>
                        <td className="px-3 py-2" style={{ color: 'var(--text-secondary)' }}>
                          {u.advertise_addr}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge variant="danger" dot>
                            {translate(lang, 'status.offline')}
                          </StatusBadge>
                        </td>
                        <td className="px-3 py-2">-</td>
                        <td className="px-3 py-2 text-[11px]" style={{ color: 'var(--danger)' }}>
                          {u.error}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  };

  return (
    <Shell
      user={user}
      lang={lang}
      theme={theme}
      route={route}
      selectedNodeId={selectedNodeId}
      overview={overview}
      peers={peers}
      nodeQpsMap={nodeQpsMap}
      firingAlertsCount={firingAlertsCount}
      refreshing={refreshing}
      onNavigate={handleNavigate}
      onLangChange={handleLangChange}
      onThemeToggle={handleThemeToggle}
      onRefresh={() => void refreshClusterState()}
      onLogout={() => void handleLogout()}
    >
      {renderMainContent()}
    </Shell>
  );
}

export default App;
