import { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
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
  ClusterUpdateStatusResponse,
  Peer,
} from './lib/types';
import { Shell, type Theme } from './components/Shell';
import { AuthPage } from './pages/AuthPage';
import { ClusterOverview as ClusterOverviewPage } from './pages/ClusterOverview';
import { NodeDetail } from './pages/NodeDetail';
import { AccessedDomains } from './pages/AccessedDomains';
import { BlockedDomains } from './pages/BlockedDomains';
import { RpzBlocklist } from './pages/RpzBlocklist';
import { ClientSubnets } from './pages/ClientSubnets';
import { ReverseDNS } from './pages/ReverseDNS';
import { BlockPageEditor } from './pages/BlockPageEditor';
import { ProvisionNode } from './pages/ProvisionNode';
import { UsersAudit } from './pages/UsersAudit';
import { AlertsWebhooks } from './pages/AlertsWebhooks';
import { SystemUpdates } from './pages/SystemUpdates';
import { SettingsTools } from './pages/SettingsTools';
import { TerminalPage } from './pages/TerminalPage';

function getInitialTheme(): Theme {
  try {
    const saved = window.localStorage.getItem('deka_dns_theme');
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'light';
}

function persistTheme(theme: Theme): void {
  try {
    window.localStorage.setItem('deka_dns_theme', theme);
  } catch {
    // ignore storage errors
  }
  document.documentElement.setAttribute('data-theme', theme);
}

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
  const [updateStatus, setUpdateStatus] = useState<ClusterUpdateStatusResponse | null>(null);
  const [updatePromptNonce, setUpdatePromptNonce] = useState(0);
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
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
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

  const refreshUpdateStatus = useCallback(async (force = false): Promise<ClusterUpdateStatusResponse | null> => {
    try {
      const res = await api.clusterUpdateStatus(force);
      setUpdateStatus(res);
      return res;
    } catch (err) {
      if (force) {
        throw err;
      }
      return null;
    }
  }, []);

  useEffect(() => {
    if (authPhase !== 'ready') return;
    void refreshClusterState();
    void refreshUpdateStatus(false);
    const timer = window.setInterval(() => {
      void refreshClusterState();
    }, 15000);
    const updateTimer = window.setInterval(() => {
      void refreshUpdateStatus(false);
    }, 5 * 60 * 1000);
    return () => {
      window.clearInterval(timer);
      window.clearInterval(updateTimer);
    };
  }, [authPhase, refreshClusterState, refreshUpdateStatus]);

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
    setUpdateStatus(null);
    setRoute('cluster-overview');
    setSelectedNodeId(null);
    setNeedsSetup(false);
    setAuthPhase('auth');
  };

  const handleNavigate = (nextRoute: RouteId, nodeId?: string) => {
    setRoute(nextRoute);
    if ((nextRoute === 'node-detail' || nextRoute === 'terminal') && nodeId) {
      setSelectedNodeId(nodeId);
    }
  };

  const handleTriggerUpdatePrompt = () => {
    setRoute('system-updates');
    setUpdatePromptNonce((n) => n + 1);
  };

  const authBootError =
    authBootErrorDetail ?? (authBootErrorKey ? translate(lang, authBootErrorKey) : null);

  if (authPhase === 'loading') {
    return (
      <div
        className="flex min-h-screen flex-col items-center justify-center p-6"
        style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
      >
        {authBootError ? (
          <div
            className="w-full max-w-md rounded-[18px] border p-8 text-center"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <AlertTriangle className="mx-auto mb-3 h-7 w-7" style={{ color: 'var(--danger)' }} />
            <div className="mb-4 text-[14px] font-mono-tabular" style={{ color: 'var(--danger)' }}>
              {authBootError}
            </div>
            <button
              type="button"
              onClick={() => void checkSession()}
              className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2.5 text-[14px] font-normal cursor-pointer"
              style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
            >
              <RefreshCw className="h-4 w-4" />
              {translate(lang, 'common.retry')}
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-2.5 text-[14px]" style={{ color: 'var(--text-secondary)' }}>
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

  const renderMainContent = () => {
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
          onOpenTerminal={(id) => handleNavigate('terminal', id)}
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

    if (route === 'blocked-domains') {
      return (
        <BlockedDomains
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

    if (route === 'rpz') {
      return (
        <RpzBlocklist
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
          theme={theme}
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

    if (route === 'provision-node') {
      return (
        <ProvisionNode
          lang={lang}
          user={user}
          overview={overview}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'users-audit') {
      return (
        <UsersAudit
          lang={lang}
          user={user}
        />
      );
    }

    if (route === 'alert-rules') {
      return (
        <AlertsWebhooks
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'system-updates') {
      return (
        <SystemUpdates
          lang={lang}
          user={user}
          updateStatus={updateStatus}
          openUpdatePromptNonce={updatePromptNonce}
          onRefreshUpdateStatus={refreshUpdateStatus}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'settings') {
      return (
        <SettingsTools
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          onNavigate={handleNavigate}
          onRefreshCluster={refreshClusterState}
        />
      );
    }

    if (route === 'terminal') {
      return (
        <TerminalPage
          lang={lang}
          user={user}
          overview={overview}
          peers={peers}
          selectedNodeId={selectedNodeId}
          onSelectNode={(id) => setSelectedNodeId(id)}
        />
      );
    }

    return (
      <ClusterOverviewPage
        lang={lang}
        theme={theme}
        user={user}
        overview={overview}
        peers={peers}
        firingAlertsCount={firingAlertsCount}
        outdatedNodesCount={updateStatus?.outdated_nodes ?? 0}
        latestVersion={updateStatus?.latest_version}
        onNavigate={handleNavigate}
        onRefreshCluster={refreshClusterState}
      />
    );
  };

  const appVersion =
    updateStatus?.nodes.find((n) => n.is_self)?.current_version ||
    overview?.nodes.find((n) => n.version)?.version ||
    undefined;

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
      outdatedNodesCount={updateStatus?.outdated_nodes ?? 0}
      latestVersion={updateStatus?.latest_version}
      appVersion={appVersion}
      refreshing={refreshing}
      onNavigate={handleNavigate}
      onTriggerUpdate={handleTriggerUpdatePrompt}
      onLangChange={handleLangChange}
      onThemeToggle={handleThemeToggle}
      onRefresh={() => {
        void refreshClusterState();
        void refreshUpdateStatus(false);
      }}
      onLogout={() => void handleLogout()}
      onUserRefresh={() => {
        void api.authMe().then((me) => setUser(me)).catch(() => undefined);
      }}
    >
      {renderMainContent()}
    </Shell>
  );
}

export default App;
