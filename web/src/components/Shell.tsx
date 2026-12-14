import { useState, type ReactNode } from 'react';
import {
  Activity,
  Bell,
  ChevronRight,
  Globe,
  HardDriveUpload,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { translate, type I18nKey, type Lang, type RouteId } from '../lib/i18n';
import type { AuthMeResponse, ClusterOverview, Peer } from '../lib/types';
import { HelpTip } from './HelpTip';
import { StatusBadge } from './StatusBadge';

export type Theme = 'dark' | 'light';

interface NavItem {
  id: RouteId;
  labelKey: I18nKey;
  icon: typeof LayoutDashboard;
}

const CLUSTER_NAV_ITEMS: NavItem[] = [
  { id: 'cluster-overview', labelKey: 'nav.clusterOverview', icon: LayoutDashboard },
  { id: 'accessed-domains', labelKey: 'nav.accessedDomains', icon: Activity },
  { id: 'komdigi-rpz', labelKey: 'nav.komdigiRpz', icon: ShieldAlert },
  { id: 'client-subnets', labelKey: 'nav.clientSubnets', icon: Network },
  { id: 'reverse-dns', labelKey: 'nav.reverseDns', icon: Globe },
  { id: 'block-page', labelKey: 'nav.blockPage', icon: ShieldCheck },
  { id: 'provision-node', labelKey: 'nav.provisionNode', icon: HardDriveUpload },
  { id: 'users-audit', labelKey: 'nav.usersAudit', icon: Users },
  { id: 'alert-rules', labelKey: 'nav.alertRules', icon: Bell },
];

export interface SidebarNodeItem {
  nodeId: string;
  name: string;
  role: string;
  status: 'online' | 'offline';
  policySyncStatus: 'in_sync' | 'pending_sync' | 'unknown';
  appliedVersion?: number;
  targetVersion?: number;
  qps?: number;
}

export function buildSidebarNodes(
  overview: ClusterOverview | null,
  peers: Peer[],
  nodeQpsMap: Record<string, number>,
): SidebarNodeItem[] {
  const byId = new Map<string, SidebarNodeItem>();

  for (const p of peers) {
    const syncStatus =
      p.applied_policy_version < p.target_policy_version ? 'pending_sync' : 'in_sync';
    byId.set(p.node_id, {
      nodeId: p.node_id,
      name: p.name || p.node_id,
      role: p.role || 'resolver',
      status: p.status === 'online' ? 'online' : 'offline',
      policySyncStatus: syncStatus,
      appliedVersion: p.applied_policy_version,
      targetVersion: p.target_policy_version,
      qps: nodeQpsMap[p.node_id],
    });
  }

  if (overview) {
    for (const n of overview.nodes) {
      byId.set(n.node_id, {
        nodeId: n.node_id,
        name: n.name || n.node_id,
        role: n.role || 'resolver',
        status: 'online',
        policySyncStatus: n.policy_sync_status,
        appliedVersion: n.applied_policy_version,
        targetVersion: n.target_policy_version,
        qps: nodeQpsMap[n.node_id],
      });
    }
    for (const u of overview.unreachable) {
      const existing = byId.get(u.node_id);
      byId.set(u.node_id, {
        nodeId: u.node_id,
        name: u.name || existing?.name || u.node_id,
        role: existing?.role || 'resolver',
        status: 'offline',
        policySyncStatus: existing?.policySyncStatus ?? 'unknown',
        appliedVersion: existing?.appliedVersion,
        targetVersion: existing?.targetVersion,
        qps: undefined,
      });
    }
  }

  return Array.from(byId.values()).sort((a, b) => a.name.localeCompare(b.name));
}

interface ShellProps {
  user: AuthMeResponse;
  lang: Lang;
  theme: Theme;
  route: RouteId;
  selectedNodeId: string | null;
  overview: ClusterOverview | null;
  peers: Peer[];
  nodeQpsMap: Record<string, number>;
  firingAlertsCount: number;
  refreshing?: boolean;
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onLangChange: (lang: Lang) => void;
  onThemeToggle: () => void;
  onRefresh: () => void;
  onLogout: () => void;
  children: ReactNode;
}

export function Shell({
  user,
  lang,
  theme,
  route,
  selectedNodeId,
  overview,
  peers,
  nodeQpsMap,
  firingAlertsCount,
  refreshing = false,
  onNavigate,
  onLangChange,
  onThemeToggle,
  onRefresh,
  onLogout,
  children,
}: ShellProps) {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const sidebarNodes = buildSidebarNodes(overview, peers, nodeQpsMap);
  const onlineCount = overview?.online_nodes ?? sidebarNodes.filter((n) => n.status === 'online').length;
  const totalCount = overview?.total_nodes ?? sidebarNodes.length;
  const pendingSyncCount = sidebarNodes.filter((n) => n.policySyncStatus === 'pending_sync').length;

  const activeNavItem = CLUSTER_NAV_ITEMS.find((i) => i.id === route);
  const activeNodeItem =
    route === 'node-detail'
      ? sidebarNodes.find((n) => n.nodeId === selectedNodeId) ?? sidebarNodes[0]
      : undefined;

  const topBarTitle =
    route === 'node-detail' && activeNodeItem
      ? activeNodeItem.name
      : activeNavItem
        ? translate(lang, activeNavItem.labelKey)
        : translate(lang, 'nav.clusterOverview');

  const handleNavClick = (nextRoute: RouteId, nodeId?: string) => {
    onNavigate(nextRoute, nodeId);
    setMobileMenuOpen(false);
  };

  const renderSidebarBody = (isMobileDrawer: boolean) => (
    <div className="flex h-full flex-col select-none">
      {/* Sidebar Brand Header (aligned h-[52px]) */}
      <div
        className="flex h-[52px] shrink-0 items-center justify-between border-b px-4"
        style={{ borderColor: 'var(--divider-soft)' }}
      >
        <button
          type="button"
          onClick={() => handleNavClick('cluster-overview')}
          className="apple-pressable flex items-center gap-2 text-left cursor-pointer"
        >
          <span
            className="font-display text-[17px] font-semibold tracking-[-0.025em]"
            style={{ color: 'var(--text-primary)' }}
          >
            Deka-DNS
          </span>
        </button>

        {isMobileDrawer ? (
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label={translate(lang, 'common.close')}
            className="apple-pressable rounded-full p-1.5 hover:bg-[var(--bg-surface-hover)] cursor-pointer"
            style={{ color: 'var(--text-secondary)' }}
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setSidebarCollapsed(true)}
            title={translate(lang, 'shell.collapseSidebar')}
            aria-label={translate(lang, 'shell.collapseSidebar')}
            className="apple-pressable rounded-[8px] p-1.5 hover:bg-[var(--bg-surface-hover)] cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <PanelLeftClose className="h-4 w-4" />
          </button>
        )}
      </div>

      {/* Scrollable Menu & Node Tree */}
      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {/* Cluster Section */}
        <div>
          <div
            className="mb-2 px-2.5 text-[11px] font-semibold uppercase tracking-[0.04em]"
            style={{ color: 'var(--text-muted)' }}
          >
            {translate(lang, 'shell.datacenter')}
          </div>
          <nav aria-label="Cluster navigation" className="space-y-0.5">
            {CLUSTER_NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = route === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavClick(item.id)}
                  className="apple-pressable flex w-full items-center gap-2.5 rounded-[10px] px-2.5 py-2 text-left text-[13.5px] transition-colors cursor-pointer"
                  style={{
                    backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                    color: active
                      ? theme === 'dark'
                        ? 'var(--link-on-dark)'
                        : 'var(--accent)'
                      : 'var(--text-primary)',
                    fontWeight: active ? 600 : 400,
                  }}
                >
                  <Icon
                    className="h-4 w-4 shrink-0"
                    style={{
                      color: active
                        ? theme === 'dark'
                          ? 'var(--link-on-dark)'
                          : 'var(--accent)'
                        : 'var(--text-muted)',
                    }}
                  />
                  <span className="flex-1 truncate">{translate(lang, item.labelKey)}</span>
                  {item.id === 'alert-rules' && firingAlertsCount > 0 && (
                    <span
                      className="rounded-full px-1.5 py-0.5 text-[10.5px] font-semibold leading-none tabular-nums"
                      style={{ backgroundColor: 'var(--danger)', color: '#ffffff' }}
                    >
                      {firingAlertsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="mx-2 border-t" style={{ borderColor: 'var(--divider-soft)' }} />

        {/* Cluster Nodes Tree */}
        <div>
          <div className="mb-2 flex items-center justify-between px-2.5">
            <span
              className="text-[11px] font-semibold uppercase tracking-[0.04em]"
              style={{ color: 'var(--text-muted)' }}
            >
              {translate(lang, 'shell.nodes')} ({sidebarNodes.length})
            </span>
            <HelpTip lang={lang} text={translate(lang, 'help.nodeTree')} align="left" />
          </div>

          {sidebarNodes.length === 0 ? (
            <div className="px-2.5 py-2 text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'shell.noNodes')}
            </div>
          ) : (
            <div className="space-y-1">
              {sidebarNodes.map((node) => {
                const active = route === 'node-detail' && selectedNodeId === node.nodeId;
                const isOnline = node.status === 'online';
                return (
                  <button
                    key={node.nodeId}
                    type="button"
                    onClick={() => handleNavClick('node-detail', node.nodeId)}
                    className="apple-pressable w-full rounded-[10px] px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-surface-hover)] cursor-pointer"
                    style={{
                      backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="h-2 w-2 rounded-full shrink-0"
                          style={{ backgroundColor: isOnline ? 'var(--ok)' : 'var(--danger)' }}
                        />
                        <Server
                          className="h-3.5 w-3.5 shrink-0"
                          style={{
                            color: active
                              ? theme === 'dark'
                                ? 'var(--link-on-dark)'
                                : 'var(--accent)'
                              : 'var(--text-muted)',
                          }}
                        />
                        <span
                          className="truncate text-[13.5px]"
                          style={{
                            color: active
                              ? theme === 'dark'
                                ? 'var(--link-on-dark)'
                                : 'var(--accent)'
                              : 'var(--text-primary)',
                            fontWeight: active ? 600 : 600,
                          }}
                        >
                          {node.name}
                        </span>
                      </div>
                      <ChevronRight className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--text-muted)' }} />
                    </div>

                    <div className="mt-1 flex items-center justify-between gap-1.5 pl-4 text-[11.5px]">
                      <span className="truncate font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                        {node.role}
                        {node.qps !== undefined ? ` · ${node.qps.toFixed(0)} qps` : ''}
                      </span>
                      {node.policySyncStatus === 'pending_sync' ? (
                        <span
                          className="shrink-0 text-[11px] font-semibold"
                          style={{ color: 'var(--warn)' }}
                        >
                          Pending
                        </span>
                      ) : node.policySyncStatus === 'in_sync' ? (
                        <span
                          className="shrink-0 text-[11px] font-semibold"
                          style={{ color: 'var(--ok)' }}
                        >
                          Sync
                        </span>
                      ) : null}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Sidebar Footer: Account & Logout */}
      <div
        className="shrink-0 border-t px-3.5 py-3 flex items-center justify-between gap-2"
        style={{ borderColor: 'var(--divider-soft)' }}
      >
        <div className="min-w-0">
          <div className="truncate text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            {user.username}
          </div>
          <div className="truncate text-[11px]" style={{ color: 'var(--text-muted)' }}>
            {user.role}
          </div>
        </div>
        <button
          type="button"
          onClick={onLogout}
          title={translate(lang, 'shell.logout')}
          className="apple-pressable inline-flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] font-normal cursor-pointer"
          style={{
            backgroundColor: 'var(--bg-surface-2)',
            borderColor: 'var(--border)',
            color: 'var(--text-secondary)',
          }}
        >
          <LogOut className="h-3.5 w-3.5" />
          <span>{translate(lang, 'shell.logout')}</span>
        </button>
      </div>
    </div>
  );

  return (
    <div
      className="flex h-screen overflow-hidden"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Left Desktop Sidebar (Collapsible macOS-style) */}
      {!sidebarCollapsed && (
        <aside
          className="hidden lg:flex w-64 shrink-0 flex-col border-r"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          {renderSidebarBody(false)}
        </aside>
      )}

      {/* Mobile Drawer Overlay (< lg) */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside
            className="relative z-10 flex h-full w-72 max-w-[85vw] flex-col border-r"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            {renderSidebarBody(true)}
          </aside>
        </div>
      )}

      {/* Right Workspace Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Minimal Frosted Top Bar (NO horizontal nav links!) */}
        <header
          className="apple-subnav sticky top-0 z-30 flex h-[52px] shrink-0 items-center justify-between gap-3 border-b px-4 sm:px-6"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="apple-pressable inline-flex lg:hidden items-center justify-center rounded-[8px] border p-1.5 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              <Menu className="h-4 w-4" />
            </button>

            {sidebarCollapsed && (
              <button
                type="button"
                onClick={() => setSidebarCollapsed(false)}
                title={translate(lang, 'shell.expandSidebar')}
                aria-label={translate(lang, 'shell.expandSidebar')}
                className="apple-pressable hidden lg:inline-flex items-center justify-center rounded-[8px] border p-1.5 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <PanelLeftOpen className="h-4 w-4" />
              </button>
            )}

            <span className="font-display truncate text-[19px] sm:text-[21px] font-semibold tracking-[-0.02em]">
              {topBarTitle}
            </span>

            <span className="hidden sm:inline-flex">
              <StatusBadge
                variant={onlineCount === totalCount && totalCount > 0 ? 'ok' : totalCount > 0 ? 'warn' : 'neutral'}
                dot
              >
                {onlineCount}/{totalCount} {translate(lang, 'shell.online')}
              </StatusBadge>
            </span>

            <span className="hidden md:inline-flex">
              <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
            </span>
          </div>

          {/* Right: Quiet Status & Utility Controls */}
          <div className="flex items-center gap-2 shrink-0">
            {pendingSyncCount > 0 ? (
              <button
                type="button"
                onClick={() => handleNavClick('cluster-overview')}
                className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12.5px] font-normal cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <span>
                  {pendingSyncCount} {translate(lang, 'shell.pendingSync')}
                </span>
              </button>
            ) : (
              <span className="hidden sm:inline-flex">
                <StatusBadge variant="ok" dot>
                  {translate(lang, 'shell.inSync')}
                </StatusBadge>
              </span>
            )}

            <button
              type="button"
              onClick={onRefresh}
              title={translate(lang, 'shell.refresh')}
              aria-label={translate(lang, 'shell.refresh')}
              className="apple-pressable inline-flex items-center justify-center rounded-[8px] border p-1.5 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-secondary)',
              }}
            >
              <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            </button>

            <div
              className="inline-flex items-center rounded-[8px] border p-0.5 text-[11.5px]"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
              role="group"
              aria-label="Language switcher"
            >
              {(['id', 'en'] as const).map((code) => {
                const active = lang === code;
                return (
                  <button
                    key={code}
                    type="button"
                    onClick={() => onLangChange(code)}
                    className="apple-pressable rounded-[6px] px-2 py-0.5 uppercase cursor-pointer"
                    style={{
                      backgroundColor: active ? 'var(--accent)' : 'transparent',
                      color: active ? 'var(--on-accent)' : 'var(--text-muted)',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    {code}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={onThemeToggle}
              title={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              aria-label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              className="apple-pressable inline-flex items-center justify-center rounded-[8px] border p-1.5 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-secondary)',
              }}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        {/* Scrollable Workspace Content */}
        <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-[1320px]">{children}</div>
        </main>
      </div>
    </div>
  );
}
