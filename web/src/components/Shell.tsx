import { useState, type ReactNode } from 'react';
import {
  Activity,
  ArrowUpCircle,
  Bell,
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
  ShieldBan,
  ShieldCheck,
  Sun,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { translate, type I18nKey, type Lang, type RouteId } from '../lib/i18n';
import type { AuthMeResponse, ClusterOverview, Peer } from '../lib/types';
import { HelpTip } from './HelpTip';
import { StatusBadge } from './StatusBadge';
import { Button } from './ui/Button';
import { IconButton } from './ui/IconButton';
import { Segmented } from './ui/Segmented';

export type Theme = 'dark' | 'light';

interface NavItem {
  id: RouteId;
  labelKey: I18nKey;
  icon: typeof LayoutDashboard;
}

const CLUSTER_NAV_ITEMS: NavItem[] = [
  { id: 'cluster-overview', labelKey: 'nav.clusterOverview', icon: LayoutDashboard },
  { id: 'accessed-domains', labelKey: 'nav.accessedDomains', icon: Activity },
  { id: 'blocked-domains', labelKey: 'nav.blockedDomains', icon: ShieldBan },
  { id: 'rpz', labelKey: 'nav.rpz', icon: ShieldAlert },
  { id: 'client-subnets', labelKey: 'nav.clientSubnets', icon: Network },
  { id: 'reverse-dns', labelKey: 'nav.reverseDns', icon: Globe },
  { id: 'block-page', labelKey: 'nav.blockPage', icon: ShieldCheck },
  { id: 'provision-node', labelKey: 'nav.provisionNode', icon: HardDriveUpload },
  { id: 'users-audit', labelKey: 'nav.usersAudit', icon: Users },
  { id: 'alert-rules', labelKey: 'nav.alertRules', icon: Bell },
  { id: 'system-updates', labelKey: 'nav.systemUpdates', icon: ArrowUpCircle },
  { id: 'terminal', labelKey: 'nav.terminal', icon: Terminal },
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
  outdatedNodesCount?: number;
  latestVersion?: string;
  appVersion?: string;
  refreshing?: boolean;
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onLangChange: (lang: Lang) => void;
  onThemeToggle: () => void;
  onRefresh: () => void;
  onLogout: () => void;
  children: ReactNode;
}

const LANG_OPTIONS = [
  { value: 'id', label: 'ID' },
  { value: 'en', label: 'EN' },
] as const;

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
  outdatedNodesCount = 0,
  latestVersion,
  appVersion,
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
  const hasUpdate = outdatedNodesCount > 0;
  const versionDisplay = appVersion || '—';

  const activeNavItem = CLUSTER_NAV_ITEMS.find((i) => i.id === route);
  const activeNodeItem =
    route === 'node-detail'
      ? sidebarNodes.find((n) => n.nodeId === selectedNodeId) ?? sidebarNodes[0]
      : undefined;

  const pageTitle =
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
      <div className="flex h-11 shrink-0 items-center justify-between px-4">
        <span className="text-micro font-semibold uppercase tracking-[0.04em]" style={{ color: 'var(--text-muted)' }}>
          {translate(lang, 'shell.datacenter')}
        </span>
        {isMobileDrawer ? (
          <IconButton
            icon={X}
            label={translate(lang, 'common.close')}
            onClick={() => setMobileMenuOpen(false)}
          />
        ) : (
          <IconButton
            icon={PanelLeftClose}
            label={translate(lang, 'shell.collapseSidebar')}
            onClick={() => setSidebarCollapsed(true)}
          />
        )}
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-3 pb-4">
        <nav aria-label={translate(lang, 'shell.navAria')} className="space-y-0.5">
          {CLUSTER_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = route === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => handleNavClick(item.id)}
                className={`apple-pressable flex w-full cursor-pointer items-center gap-2.5 rounded-ctl px-2.5 py-2 text-left text-body ${
                  active
                    ? 'bg-[var(--accent-soft)] font-semibold text-[var(--accent-text)]'
                    : 'text-[var(--text-primary)] hover:bg-[var(--bg-surface-hover)]'
                }`}
              >
                <Icon
                  className="h-4 w-4 shrink-0"
                  style={{ color: active ? 'var(--accent-text)' : 'var(--text-muted)' }}
                  aria-hidden="true"
                />
                <span className="flex-1 truncate">{translate(lang, item.labelKey)}</span>
                {item.id === 'alert-rules' && firingAlertsCount > 0 && (
                  <span
                    className="rounded-full px-1.5 py-0.5 text-micro font-semibold leading-none tabular-nums"
                    style={{ backgroundColor: 'var(--danger)', color: '#ffffff' }}
                  >
                    {firingAlertsCount}
                  </span>
                )}
                {item.id === 'system-updates' && outdatedNodesCount > 0 && (
                  <span
                    className="rounded-full px-1.5 py-0.5 text-micro font-semibold leading-none tabular-nums"
                    style={{ backgroundColor: 'var(--warn)', color: '#ffffff' }}
                  >
                    {outdatedNodesCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t" style={{ borderColor: 'var(--divider-soft)' }} />

        <div>
          <div className="mb-2 flex items-center justify-between px-2.5">
            <span className="text-micro font-semibold uppercase tracking-[0.04em]" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'shell.nodes')} ({sidebarNodes.length})
            </span>
            <HelpTip lang={lang} text={translate(lang, 'help.nodeTree')} align="left" />
          </div>

          {sidebarNodes.length === 0 ? (
            <div className="px-2.5 py-2 text-label" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'shell.noNodes')}
            </div>
          ) : (
            <div className="space-y-0.5">
              {sidebarNodes.map((node) => {
                const active = route === 'node-detail' && selectedNodeId === node.nodeId;
                const isOnline = node.status === 'online';
                return (
                  <button
                    key={node.nodeId}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => handleNavClick('node-detail', node.nodeId)}
                    className={`apple-pressable w-full cursor-pointer rounded-ctl px-2.5 py-2 text-left ${
                      active ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--bg-surface-hover)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ backgroundColor: isOnline ? 'var(--ok)' : 'var(--danger)' }}
                          role="img"
                          aria-label={translate(lang, isOnline ? 'shell.online' : 'shell.offline')}
                        />
                        <Server
                          className="h-3.5 w-3.5 shrink-0"
                          style={{ color: active ? 'var(--accent-text)' : 'var(--text-muted)' }}
                          aria-hidden="true"
                        />
                        <span
                          className="truncate text-body font-semibold"
                          style={{ color: active ? 'var(--accent-text)' : 'var(--text-primary)' }}
                        >
                          {node.name}
                        </span>
                      </div>
                      {node.policySyncStatus === 'pending_sync' ? (
                        <span className="shrink-0 text-caption font-semibold" style={{ color: 'var(--warn)' }}>
                          {translate(lang, 'shell.pendingSync')}
                        </span>
                      ) : node.policySyncStatus === 'in_sync' ? (
                        <span className="shrink-0 text-caption font-semibold" style={{ color: 'var(--ok)' }}>
                          {translate(lang, 'shell.inSync')}
                        </span>
                      ) : null}
                    </div>

                    <div
                      className="mt-0.5 truncate pl-[18px] font-mono-tabular text-caption"
                      style={{ color: 'var(--text-muted)' }}
                    >
                      {node.role}
                      {node.qps !== undefined ? ` · ${node.qps.toFixed(0)} qps` : ''}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="shrink-0 border-t px-3 py-2.5" style={{ borderColor: 'var(--divider-soft)' }}>
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-caption" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'shell.appVersion')}
            </span>
            <span
              className="truncate font-mono-tabular text-caption font-semibold"
              style={{ color: 'var(--text-primary)' }}
              title={versionDisplay}
            >
              {versionDisplay}
            </span>
            <HelpTip lang={lang} text={translate(lang, 'help.appVersionFooter')} align="left" size="sm" />
          </div>
          {hasUpdate ? (
            <Button size="sm" variant="primary" icon={ArrowUpCircle} onClick={() => handleNavClick('system-updates')}>
              {translate(lang, 'shell.updateNow')}
            </Button>
          ) : latestVersion ? (
            <StatusBadge variant="ok" dot>
              {translate(lang, 'shell.upToDate')}
            </StatusBadge>
          ) : null}
        </div>
        {hasUpdate && latestVersion && (
          <div className="mt-1 px-0.5 font-mono-tabular text-micro" style={{ color: 'var(--warn)' }}>
            {translate(lang, 'shell.newVersionAvailable')}: {latestVersion}
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div
      className="flex h-screen flex-col overflow-hidden"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Global nav: the one true-black strip (docs/DESIGN.md), brand on the left, utilities on the right. */}
      <header
        className="flex h-11 shrink-0 items-center justify-between gap-3 px-3 sm:px-5"
        style={{ backgroundColor: 'var(--nav-bg)', color: 'var(--nav-ink)' }}
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="lg:hidden">
            <IconButton
              tone="nav"
              icon={Menu}
              label={translate(lang, 'shell.openMenu')}
              onClick={() => setMobileMenuOpen(true)}
            />
          </span>
          <button
            type="button"
            onClick={() => handleNavClick('cluster-overview')}
            className="apple-pressable cursor-pointer font-display text-lead font-semibold tracking-[-0.025em] text-white"
          >
            Deka-DNS
          </button>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <IconButton
            tone="nav"
            icon={RefreshCw}
            spin={refreshing}
            label={translate(lang, 'shell.refresh')}
            onClick={onRefresh}
          />
          <Segmented
            tone="nav"
            ariaLabel={translate(lang, 'shell.langAria')}
            options={LANG_OPTIONS}
            value={lang}
            onChange={onLangChange}
          />
          <IconButton
            tone="nav"
            icon={theme === 'dark' ? Sun : Moon}
            label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
            onClick={onThemeToggle}
          />
          <span className="mx-1 hidden h-4 w-px sm:block" style={{ backgroundColor: 'var(--nav-chip-hover)' }} aria-hidden="true" />
          <div className="hidden min-w-0 text-right leading-tight sm:block" title={`${translate(lang, 'shell.account')} ${user.username}`}>
            <div className="max-w-[160px] truncate text-caption font-semibold text-white">{user.username}</div>
            <div className="text-micro" style={{ color: 'var(--nav-muted)' }}>
              {user.role}
            </div>
          </div>
          <IconButton tone="nav" icon={LogOut} label={translate(lang, 'shell.logout')} onClick={onLogout} />
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        {!sidebarCollapsed && (
          <aside
            className="hidden w-64 shrink-0 flex-col border-r lg:flex"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            {renderSidebarBody(false)}
          </aside>
        )}

        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden">
            <div className="fixed inset-0 bg-black/40 backdrop-blur-sm" onClick={() => setMobileMenuOpen(false)} />
            <aside
              className="relative z-10 flex h-full w-72 max-w-[85vw] flex-col border-r"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              {renderSidebarBody(true)}
            </aside>
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {/* Frosted sub-bar: where you are, and the cluster's health at a glance. */}
          <div
            className="apple-subnav z-30 flex h-[52px] shrink-0 items-center justify-between gap-3 border-b px-4 sm:px-6"
            style={{ borderColor: 'var(--border)' }}
          >
            <div className="flex min-w-0 items-center gap-2.5">
              {sidebarCollapsed && (
                <span className="hidden lg:inline-flex">
                  <IconButton
                    icon={PanelLeftOpen}
                    label={translate(lang, 'shell.expandSidebar')}
                    onClick={() => setSidebarCollapsed(false)}
                  />
                </span>
              )}
              <h1 className="m-0 truncate font-display text-title font-semibold tracking-[-0.02em]">{pageTitle}</h1>
              <span className="hidden md:inline-flex">
                <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <span className="hidden sm:inline-flex">
                <StatusBadge
                  variant={onlineCount === totalCount && totalCount > 0 ? 'ok' : totalCount > 0 ? 'warn' : 'neutral'}
                  dot
                >
                  {onlineCount}/{totalCount} {translate(lang, 'shell.online')}
                </StatusBadge>
              </span>
              {outdatedNodesCount > 0 && (
                <Button size="sm" variant="secondary" icon={ArrowUpCircle} onClick={() => handleNavClick('system-updates')}>
                  {latestVersion ? `Update ${latestVersion}` : translate(lang, 'shell.updateAvailable')}
                </Button>
              )}
              {pendingSyncCount > 0 ? (
                <Button size="sm" onClick={() => handleNavClick('cluster-overview')}>
                  {pendingSyncCount} {translate(lang, 'shell.pendingSync')}
                </Button>
              ) : (
                <span className="hidden sm:inline-flex">
                  <StatusBadge variant="ok" dot>
                    {translate(lang, 'shell.inSync')}
                  </StatusBadge>
                </span>
              )}
            </div>
          </div>

          <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-6 lg:px-8">
            <div className="mx-auto flex min-h-full max-w-[1320px] flex-col">
              <div className="flex-1">{children}</div>
              <footer
                className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t pt-4 pb-2"
                style={{ borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-caption font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    Deka-DNS
                  </span>
                  <span
                    className="rounded-chip border px-2 py-0.5 font-mono-tabular text-caption font-semibold"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {versionDisplay}
                  </span>
                  <HelpTip lang={lang} text={translate(lang, 'help.appVersionFooter')} align="left" size="sm" />
                  {!hasUpdate && latestVersion && (
                    <StatusBadge variant="ok" dot>
                      {translate(lang, 'shell.upToDate')}
                    </StatusBadge>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  {hasUpdate ? (
                    <>
                      <StatusBadge variant="warn" dot>
                        {latestVersion
                          ? `${translate(lang, 'shell.newVersionAvailable')}: ${latestVersion}`
                          : translate(lang, 'shell.updateAvailable')}
                        {` · ${outdatedNodesCount} ${translate(lang, 'shell.outdatedNodes')}`}
                      </StatusBadge>
                      <Button
                        size="sm"
                        variant="primary"
                        icon={ArrowUpCircle}
                        onClick={() => handleNavClick('system-updates')}
                      >
                        {latestVersion
                          ? `${translate(lang, 'shell.updateTo')} ${latestVersion}`
                          : translate(lang, 'shell.updateNow')}
                      </Button>
                    </>
                  ) : route !== 'system-updates' ? (
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={ArrowUpCircle}
                      onClick={() => handleNavClick('system-updates')}
                    >
                      {translate(lang, 'shell.checkUpdates')}
                    </Button>
                  ) : null}
                </div>
              </footer>
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
