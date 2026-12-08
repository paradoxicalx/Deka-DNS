import { useState, type ReactNode } from 'react';
import {
  Activity,
  Bell,
  Globe,
  HardDriveUpload,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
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
  shortLabel: { id: string; en: string };
  icon: typeof LayoutDashboard;
}

const CLUSTER_NAV_ITEMS: NavItem[] = [
  { id: 'cluster-overview', labelKey: 'nav.clusterOverview', shortLabel: { id: 'Ringkasan', en: 'Overview' }, icon: LayoutDashboard },
  { id: 'accessed-domains', labelKey: 'nav.accessedDomains', shortLabel: { id: 'Domain', en: 'Domains' }, icon: Activity },
  { id: 'komdigi-rpz', labelKey: 'nav.komdigiRpz', shortLabel: { id: 'Komdigi', en: 'Komdigi' }, icon: ShieldAlert },
  { id: 'client-subnets', labelKey: 'nav.clientSubnets', shortLabel: { id: 'Subnet', en: 'Subnets' }, icon: Network },
  { id: 'reverse-dns', labelKey: 'nav.reverseDns', shortLabel: { id: 'Reverse DNS', en: 'Reverse DNS' }, icon: Globe },
  { id: 'block-page', labelKey: 'nav.blockPage', shortLabel: { id: 'Block Page', en: 'Block Page' }, icon: ShieldCheck },
  { id: 'provision-node', labelKey: 'nav.provisionNode', shortLabel: { id: 'Provision', en: 'Provision' }, icon: HardDriveUpload },
  { id: 'users-audit', labelKey: 'nav.usersAudit', shortLabel: { id: 'Pengguna', en: 'Users' }, icon: Users },
  { id: 'alert-rules', labelKey: 'nav.alertRules', shortLabel: { id: 'Alert', en: 'Alerts' }, icon: Bell },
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

  const subnavTitle =
    route === 'node-detail' && activeNodeItem
      ? activeNodeItem.name
      : activeNavItem
        ? translate(lang, activeNavItem.labelKey)
        : translate(lang, 'nav.clusterOverview');

  const handleNavClick = (nextRoute: RouteId, nodeId?: string) => {
    onNavigate(nextRoute, nodeId);
    setMobileMenuOpen(false);
  };

  return (
    <div
      className="flex min-h-screen flex-col"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Row 1: Pure Black Persistent Global Nav (44px) */}
      <header
        className="sticky top-0 z-40 h-11 shrink-0"
        style={{ backgroundColor: 'var(--nav-bg)', color: 'var(--nav-ink)' }}
      >
        <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-3 px-4 sm:px-6">
          {/* Left: Brand & Mobile Drawer Trigger */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation"
              className="apple-pressable inline-flex lg:hidden items-center justify-center rounded-[8px] p-1.5 text-white/85 hover:text-white cursor-pointer"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={() => handleNavClick('cluster-overview')}
              className="apple-pressable flex items-center gap-2 text-left cursor-pointer"
              title={overview?.cluster_id || 'Deka-DNS'}
            >
              <span className="font-display whitespace-nowrap text-[14px] font-semibold tracking-[-0.02em] text-white">
                Deka-DNS
              </span>
            </button>
          </div>

          {/* Center: Single-row quiet global navigation (12px / 400 / -0.12px tracking) */}
          <nav
            aria-label="Cluster navigation"
            className="hidden lg:flex items-center gap-3.5 xl:gap-5"
          >
            {CLUSTER_NAV_ITEMS.map((item) => {
              const active = route === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavClick(item.id)}
                  title={translate(lang, item.labelKey)}
                  className="apple-pressable inline-flex items-center gap-1 whitespace-nowrap py-1 text-[12px] tracking-[-0.01em] transition-opacity cursor-pointer"
                  style={{
                    color: active ? '#ffffff' : 'rgba(255, 255, 255, 0.74)',
                    fontWeight: active ? 600 : 400,
                    borderBottom: active ? '1.5px solid #2997ff' : '1.5px solid transparent',
                  }}
                >
                  <span>{item.shortLabel[lang]}</span>
                  {item.id === 'alert-rules' && firingAlertsCount > 0 && (
                    <span
                      className="rounded-full px-1.5 py-0.5 text-[10px] font-semibold leading-none font-mono-tabular"
                      style={{ backgroundColor: '#ff453a', color: '#ffffff' }}
                    >
                      {firingAlertsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Right: Quiet Utility Cluster */}
          <div className="flex items-center gap-2 shrink-0">
            {/* Refresh */}
            <button
              type="button"
              onClick={onRefresh}
              title={translate(lang, 'shell.refresh')}
              aria-label={translate(lang, 'shell.refresh')}
              className="apple-pressable inline-flex items-center justify-center rounded-[8px] px-2 py-1.5 text-[12px] text-white/80 hover:text-white cursor-pointer"
              style={{ backgroundColor: '#1d1d1f' }}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            </button>

            {/* [ID | EN] Switcher */}
            <div
              className="inline-flex items-center rounded-[8px] p-0.5 text-[11px] font-mono-tabular"
              style={{ backgroundColor: '#1d1d1f' }}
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
                      backgroundColor: active ? '#0066cc' : 'transparent',
                      color: active ? '#ffffff' : 'rgba(255, 255, 255, 0.65)',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    {code}
                  </button>
                );
              })}
            </div>

            {/* Theme Toggle */}
            <button
              type="button"
              onClick={onThemeToggle}
              title={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              aria-label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              className="apple-pressable inline-flex items-center justify-center rounded-[8px] px-2 py-1.5 text-white/85 hover:text-white cursor-pointer"
              style={{ backgroundColor: '#1d1d1f' }}
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>

            {/* User & Logout */}
            <span className="hidden md:inline text-[12px] font-mono-tabular text-white/75">
              {user.username}
              <span className="text-white/45"> ({user.role})</span>
            </span>

            <button
              type="button"
              onClick={onLogout}
              title={translate(lang, 'shell.logout')}
              className="apple-pressable inline-flex items-center gap-1.5 rounded-[8px] px-3 py-1 text-[12px] tracking-[-0.01em] text-white cursor-pointer"
              style={{ backgroundColor: '#1d1d1f' }}
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{translate(lang, 'shell.logout')}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Navigation Drawer (< lg) */}
      {mobileMenuOpen && (
        <div className="fixed inset-x-0 top-11 bottom-0 z-50 lg:hidden">
          <div
            className="fixed inset-x-0 top-11 bottom-0 bg-black/50 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <nav
            aria-label="Mobile cluster navigation"
            className="relative z-10 max-h-[80vh] overflow-y-auto border-b px-4 py-4"
            style={{ backgroundColor: '#000000', borderColor: 'rgba(255,255,255,0.14)' }}
          >
            <div className="mx-auto grid max-w-2xl grid-cols-1 sm:grid-cols-2 gap-1.5">
              {CLUSTER_NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = route === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavClick(item.id)}
                    className="apple-pressable flex items-center justify-between rounded-[11px] px-3.5 py-2.5 text-left text-[14px] cursor-pointer"
                    style={{
                      backgroundColor: active ? '#1d1d1f' : 'transparent',
                      color: active ? '#2997ff' : '#ffffff',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{translate(lang, item.labelKey)}</span>
                    </span>
                    {item.id === 'alert-rules' && firingAlertsCount > 0 && (
                      <span
                        className="rounded-full px-2 py-0.5 text-[11px] font-semibold font-mono-tabular"
                        style={{ backgroundColor: '#ff453a', color: '#ffffff' }}
                      >
                        {firingAlertsCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </nav>
        </div>
      )}

      {/* Row 2: Frosted Glass Sub-Nav (min-h 52px) with Active Context, Cluster Node Switcher Pills & Primary CTA */}
      <div
        className="apple-subnav sticky top-11 z-30 border-b"
        style={{ borderColor: 'var(--border)' }}
      >
        <div className="mx-auto flex min-h-[52px] max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-2 sm:px-6">
          {/* Left: Product/Section Headline (21px / 600) + Cluster Online Pill */}
          <div className="flex items-center gap-3 min-w-0">
            <span className="font-display truncate text-[21px] font-semibold leading-[1.19] tracking-[-0.015em]">
              {subnavTitle}
            </span>
            <StatusBadge
              variant={onlineCount === totalCount && totalCount > 0 ? 'ok' : totalCount > 0 ? 'warn' : 'neutral'}
              dot
            >
              {onlineCount}/{totalCount} {translate(lang, 'shell.online')}
            </StatusBadge>
            <span className="hidden lg:inline-flex">
              <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
            </span>
          </div>

          {/* Right: Node Switcher Pills + Persistent Action Blue Sync / Overview CTA */}
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <div className="flex items-center gap-1.5 overflow-x-auto py-0.5">
              {sidebarNodes.map((node) => {
                const active = route === 'node-detail' && selectedNodeId === node.nodeId;
                const isOnline = node.status === 'online';
                return (
                  <button
                    key={node.nodeId}
                    type="button"
                    onClick={() => handleNavClick('node-detail', node.nodeId)}
                    title={`${node.name} (${node.role})${node.qps !== undefined ? ` · ${node.qps.toFixed(0)} qps` : ''}`}
                    className="apple-pressable appearance-none inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px] font-mono-tabular whitespace-nowrap cursor-pointer"
                    style={{
                      backgroundColor: theme === 'dark' ? '#2a2a2c' : '#ffffff',
                      borderColor: active
                        ? 'var(--accent-focus)'
                        : theme === 'dark'
                          ? 'rgba(255, 255, 255, 0.22)'
                          : '#d2d2d7',
                      borderWidth: active ? '2px' : '1px',
                      color: active
                        ? theme === 'dark'
                          ? '#2997ff'
                          : '#0066cc'
                        : theme === 'dark'
                          ? '#ffffff'
                          : '#1d1d1f',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    <span
                      className="h-2 w-2 rounded-full shrink-0"
                      style={{ backgroundColor: isOnline ? 'var(--ok)' : 'var(--danger)' }}
                    />
                    <Server className="h-3 w-3 shrink-0" style={{ color: 'var(--text-muted)' }} />
                    <span>{node.name}</span>
                    {node.policySyncStatus === 'pending_sync' && (
                      <span
                        className="h-1.5 w-1.5 rounded-full shrink-0"
                        style={{ backgroundColor: 'var(--warn)' }}
                        title={translate(lang, 'shell.pendingSync')}
                      />
                    )}
                  </button>
                );
              })}
            </div>

            {pendingSyncCount > 0 ? (
              <button
                type="button"
                onClick={() => handleNavClick('cluster-overview')}
                className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-[12.5px] font-normal cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <span>
                  {pendingSyncCount} {translate(lang, 'shell.pendingSync')}
                </span>
              </button>
            ) : (
              <StatusBadge variant="ok" dot>
                {translate(lang, 'shell.inSync')}
              </StatusBadge>
            )}
          </div>
        </div>
      </div>

      {/* Main Content Workspace */}
      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 sm:py-8">
        {children}
      </main>

      {/* Restrained Parchment Footer */}
      <footer
        className="border-t px-4 py-5 sm:px-6"
        style={{ backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
      >
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 text-[12px]">
          <div className="font-mono-tabular">
            Deka-DNS · {overview?.cluster_id || 'cluster'} · {onlineCount}/{totalCount} {translate(lang, 'shell.online')}
          </div>
          <div>
            Rust Data Plane + Unbound Recursive + Go Control Plane
          </div>
        </div>
      </footer>
    </div>
  );
}
