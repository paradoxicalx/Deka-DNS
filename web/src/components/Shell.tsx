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
import type { AuthMeResponse, ClusterOverview, LocalInfo, Peer } from '../lib/types';
import { HelpTip } from './HelpTip';
import { StatusBadge, variantForStatus } from './StatusBadge';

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

export function buildSidebarNodes(overview: ClusterOverview | null, peers: Peer[], nodeQpsMap: Record<string, number>): SidebarNodeItem[] {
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
  const pendingSyncCount = (overview?.nodes ?? ([] as LocalInfo[])).filter(
    (n) => n.policy_sync_status === 'pending_sync',
  ).length;

  const handleNavClick = (nextRoute: RouteId, nodeId?: string) => {
    onNavigate(nextRoute, nodeId);
    setMobileMenuOpen(false);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col select-none">
      {/* DATACENTER / CLUSTER Navigation */}
      <div className="px-2.5 pt-2.5 pb-1.5">
        <div className="mb-1.5 flex items-center justify-between px-1.5">
          <span
            className="text-[10px] font-bold tracking-wider uppercase"
            style={{ color: 'var(--text-muted)' }}
          >
            {translate(lang, 'shell.datacenter')}
          </span>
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
                className="flex w-full items-center gap-2 rounded border px-2 py-1.5 text-left text-[12.5px] font-medium transition-colors cursor-pointer"
                style={{
                  backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                  borderColor: active ? 'color-mix(in srgb, var(--accent) 45%, transparent)' : 'transparent',
                  color: active ? 'var(--accent)' : 'var(--text-primary)',
                }}
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate flex-1">{translate(lang, item.labelKey)}</span>
                {item.id === 'alert-rules' && firingAlertsCount > 0 && (
                  <span
                    className="rounded px-1.5 py-0.5 text-[10px] font-bold font-mono-tabular leading-none"
                    style={{
                      backgroundColor: 'var(--danger-soft)',
                      color: 'var(--danger)',
                    }}
                  >
                    {firingAlertsCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Divider */}
      <div className="mx-2.5 my-1.5 border-t" style={{ borderColor: 'var(--border)' }} />

      {/* NODES Tree */}
      <div className="flex-1 overflow-y-auto px-2.5 pb-3">
        <div className="mb-1.5 flex items-center justify-between px-1.5">
          <div className="flex items-center gap-1">
            <span
              className="text-[10px] font-bold tracking-wider uppercase"
              style={{ color: 'var(--text-muted)' }}
            >
              {translate(lang, 'shell.nodes')} ({sidebarNodes.length})
            </span>
            <HelpTip lang={lang} text={translate(lang, 'help.nodeTree')} align="left" />
          </div>
        </div>

        {sidebarNodes.length === 0 ? (
          <div className="px-2 py-2 text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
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
                  className="w-full rounded border px-2 py-1.5 text-left transition-colors cursor-pointer"
                  style={{
                    backgroundColor: active ? 'var(--accent-soft)' : 'var(--bg-surface-2)',
                    borderColor: active
                      ? 'color-mix(in srgb, var(--accent) 45%, transparent)'
                      : 'var(--border)',
                  }}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="h-2 w-2 rounded-full shrink-0"
                        style={{
                          backgroundColor: isOnline ? 'var(--ok)' : 'var(--danger)',
                        }}
                      />
                      <Server className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--text-secondary)' }} />
                      <span
                        className="truncate text-[12px] font-semibold font-mono-tabular"
                        style={{ color: active ? 'var(--accent)' : 'var(--text-primary)' }}
                      >
                        {node.name}
                      </span>
                    </div>
                    <ChevronRight className="h-3 w-3 shrink-0" style={{ color: 'var(--text-muted)' }} />
                  </div>

                  <div className="mt-1 flex items-center justify-between gap-1 pl-3.5 text-[10.5px]">
                    <span className="truncate font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                      {node.role}
                      {node.qps !== undefined ? ` · ${node.qps.toFixed(0)} qps` : ''}
                    </span>
                    {node.policySyncStatus === 'pending_sync' ? (
                      <StatusBadge variant="warn" className="text-[9.5px] px-1 py-0">
                        Pending Sync
                      </StatusBadge>
                    ) : node.policySyncStatus === 'in_sync' ? (
                      <StatusBadge variant="ok" className="text-[9.5px] px-1 py-0">
                        In Sync
                      </StatusBadge>
                    ) : (
                      <StatusBadge variant={variantForStatus(node.status)} className="text-[9.5px] px-1 py-0">
                        {translate(lang, node.status === 'online' ? 'status.online' : 'status.offline')}
                      </StatusBadge>
                    )}
                  </div>
                </button>
              );
            })}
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
      {/* Top Bar */}
      <header
        className="flex h-11 shrink-0 items-center justify-between gap-2 border-b px-3"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        {/* Left: Brand & Cluster Summary */}
        <div className="flex items-center gap-2 min-w-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen((v) => !v)}
            aria-label="Toggle menu"
            className="inline-flex md:hidden items-center justify-center rounded border p-1 cursor-pointer"
            style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>

          <button
            type="button"
            onClick={() => setSidebarCollapsed((v) => !v)}
            title={translate(lang, sidebarCollapsed ? 'shell.expandSidebar' : 'shell.collapseSidebar')}
            className="hidden md:inline-flex items-center justify-center rounded border p-1 transition-colors hover:opacity-80 cursor-pointer"
            style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-3.5 w-3.5" />
            ) : (
              <PanelLeftClose className="h-3.5 w-3.5" />
            )}
          </button>

          <button
            type="button"
            onClick={() => handleNavClick('cluster-overview')}
            className="flex items-center gap-2 rounded px-1.5 py-0.5 text-left cursor-pointer"
          >
            <span
              className="inline-flex items-center rounded px-1.5 py-0.5 text-[11.5px] font-bold tracking-tight font-mono-tabular"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              [Deka-DNS]
            </span>
            <span className="hidden sm:inline truncate text-[12px] font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
              {overview?.cluster_id || 'cluster'}
            </span>
          </button>

          <StatusBadge variant={onlineCount === totalCount && totalCount > 0 ? 'ok' : totalCount > 0 ? 'warn' : 'neutral'} dot>
            {onlineCount}/{totalCount} {translate(lang, 'shell.online')}
          </StatusBadge>
          <span className="hidden lg:inline-flex">
            <HelpTip lang={lang} text={translate(lang, 'help.clusterIdentity')} />
          </span>
        </div>

        {/* Right: Alerts, Pending Sync, Lang, Theme, Refresh, User & Logout */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          {/* Pending Sync Pill */}
          <div className="hidden sm:flex items-center gap-0.5">
            <button
              type="button"
              onClick={() => handleNavClick('cluster-overview')}
              className="cursor-pointer"
              title={translate(lang, 'shell.pendingSync')}
            >
              <StatusBadge variant={pendingSyncCount > 0 ? 'warn' : 'ok'} dot>
                {pendingSyncCount > 0
                  ? `${pendingSyncCount} ${translate(lang, 'shell.pendingSync')}`
                  : translate(lang, 'shell.inSync')}
              </StatusBadge>
            </button>
            <span className="hidden xl:inline-flex">
              <HelpTip lang={lang} text={translate(lang, 'help.pendingSync')} align="right" />
            </span>
          </div>

          {/* Alerts Count Badge */}
          <div className="flex items-center gap-0.5">
            <button
              type="button"
              onClick={() => handleNavClick('alert-rules')}
              className="cursor-pointer"
              title={translate(lang, 'shell.alerts')}
            >
              <StatusBadge variant={firingAlertsCount > 0 ? 'danger' : 'neutral'} dot pulse={firingAlertsCount > 0}>
                <Bell className="h-3 w-3" />
                <span>{firingAlertsCount}</span>
                <span className="hidden md:inline">{translate(lang, 'shell.alerts')}</span>
              </StatusBadge>
            </button>
            <span className="hidden xl:inline-flex">
              <HelpTip lang={lang} text={translate(lang, 'help.alertsBadge')} align="right" />
            </span>
          </div>

          {/* Refresh */}
          <button
            type="button"
            onClick={onRefresh}
            title={translate(lang, 'shell.refresh')}
            className="inline-flex items-center justify-center rounded border p-1.5 transition-colors hover:opacity-80 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          </button>

          {/* [ID | EN] Switcher */}
          <div
            className="inline-flex items-center rounded border p-0.5 text-[11px] font-semibold font-mono-tabular"
            style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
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
                  className="rounded px-1.5 py-0.5 uppercase transition-colors cursor-pointer"
                  style={{
                    backgroundColor: active ? 'var(--accent)' : 'transparent',
                    color: active ? '#04111a' : 'var(--text-muted)',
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
            className="inline-flex items-center justify-center rounded border p-1.5 transition-colors hover:opacity-80 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          </button>

          {/* Active User & Logout */}
          <div
            className="hidden md:flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11.5px] font-mono-tabular"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
              {user.username}
            </span>
            <span style={{ color: 'var(--text-muted)' }}>({user.role})</span>
          </div>

          <button
            type="button"
            onClick={onLogout}
            title={translate(lang, 'shell.logout')}
            className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11.5px] font-medium transition-colors hover:opacity-85 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            <LogOut className="h-3.5 w-3.5" />
            <span className="hidden lg:inline">{translate(lang, 'shell.logout')}</span>
          </button>
        </div>
      </header>

      {/* Body: Left Tree Sidebar + Main Content */}
      <div className="relative flex flex-1 overflow-hidden">
        {/* Desktop Sidebar */}
        {!sidebarCollapsed && (
          <aside
            className="hidden md:block w-64 shrink-0 border-r overflow-hidden"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            {sidebarContent}
          </aside>
        )}

        {/* Mobile Drawer Overlay */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-40 flex md:hidden">
            <div
              className="fixed inset-0 bg-black/50"
              onClick={() => setMobileMenuOpen(false)}
            />
            <aside
              className="relative z-50 w-68 max-w-[85vw] border-r overflow-hidden"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              {sidebarContent}
            </aside>
          </div>
        )}

        {/* Main Workspace */}
        <main className="flex-1 overflow-y-auto p-3 sm:p-4">{children}</main>
      </div>
    </div>
  );
}
