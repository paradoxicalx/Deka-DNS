import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Edit3,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Send,
  Settings2,
  Trash2,
  Webhook,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import { findAndParsePolicy } from '../lib/policyHelpers';
import type {
  AlertRulesConfig,
  AuthMeResponse,
  ClusterAlertEvent,
  ClusterOverview,
  ClusterPolicy,
  Peer,
  UnreachablePeer,
  WebhookTarget,
  WebhookTestErrorEnvelope,
  WebhookTestResult,
  WebhookType,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';

interface AlertsWebhooksProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

type AlertTab = 'events' | 'rules' | 'webhooks';

const DEFAULT_ALERT_RULES: AlertRulesConfig = {
  enabled: true,
  peer_offline_seconds: 30,
  komdigi_stale_seconds: 86400,
  servfail_spike_threshold: 50,
  rrl_drop_spike_threshold: 100,
  disk_high_pct: 85,
  cooldown_seconds: 300,
  notify_on_resolved: true,
};

function formatTs(ts: number): string {
  if (!ts) return '-';
  return new Date(ts * 1000).toLocaleString();
}

function generateWebhookId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `wh-${crypto.randomUUID().slice(0, 8)}`;
  }
  return `wh-${Date.now().toString(36)}`;
}

function parseWebhookPolicy(policies: ClusterPolicy[]): {
  targets: WebhookTarget[];
  version: number;
  updatedBy: string;
} {
  const found = policies.find((p) => p.key === 'webhooks');
  if (!found) return { targets: [], version: 0, updatedBy: '' };
  const raw = (found.payload_json || '').trim();
  if (!raw || raw === 'null') {
    return { targets: [], version: found.version, updatedBy: found.updated_by };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    let arr: unknown[] = [];
    if (Array.isArray(parsed)) {
      arr = parsed;
    } else if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'targets' in parsed &&
      Array.isArray((parsed as { targets: unknown }).targets)
    ) {
      arr = (parsed as { targets: unknown[] }).targets;
    }
    const normalized: WebhookTarget[] = arr
      .filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null)
      .map((item) => {
        const rawType = String(item.type || 'generic_json').toLowerCase();
        const type: WebhookType =
          rawType === 'discord' || rawType === 'telegram' || rawType === 'slack' || rawType === 'generic_json'
            ? rawType
            : 'generic_json';
        const sevRaw = String(item.min_severity || 'warning').toLowerCase();
        const minSeverity =
          sevRaw === 'info' || sevRaw === 'warning' || sevRaw === 'critical' ? sevRaw : 'warning';
        return {
          id: String(item.id || generateWebhookId()),
          name: String(item.name || ''),
          type,
          url: String(item.url || ''),
          telegram_chat_id: item.telegram_chat_id ? String(item.telegram_chat_id) : undefined,
          enabled: item.enabled !== false,
          min_severity: minSeverity,
        };
      });
    return { targets: normalized, version: found.version, updatedBy: found.updated_by };
  } catch {
    return { targets: [], version: found.version, updatedBy: found.updated_by };
  }
}

function isValidHttpUrl(raw: string): boolean {
  try {
    const u = new URL(raw.trim());
    return (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.hostname);
  } catch {
    return false;
  }
}

function isAlertAcked(ev: ClusterAlertEvent): boolean {
  return (
    ev.status.toLowerCase() === 'acked' ||
    ev.acked_at > 0 ||
    ev.acked_by.trim() !== ''
  );
}

export function AlertsWebhooks({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: AlertsWebhooksProps) {
  const canMutate = user.role !== 'viewer';
  const [tab, setTab] = useState<AlertTab>('events');

  // --- Events Tab State ---
  const [events, setEvents] = useState<ClusterAlertEvent[]>([]);
  const [firingCount, setFiringCount] = useState(0);
  const [unreachable, setUnreachable] = useState<UnreachablePeer[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'' | 'firing' | 'resolved' | 'acked'>('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [eventSearch, setEventSearch] = useState('');
  const [eventsLimit, setEventsLimit] = useState(100);
  const [ackingId, setAckingId] = useState<string | null>(null);
  const [ackFeedback, setAckFeedback] = useState<string | null>(null);

  // --- Policies State (alert_rules + webhooks) ---
  const [rules, setRules] = useState<AlertRulesConfig>(DEFAULT_ALERT_RULES);
  const [rulesVersion, setRulesVersion] = useState(0);
  const [rulesUpdatedBy, setRulesUpdatedBy] = useState('');
  const [savingRules, setSavingRules] = useState(false);

  const [webhooks, setWebhooks] = useState<WebhookTarget[]>([]);
  const [webhooksVersion, setWebhooksVersion] = useState(0);
  const [webhooksUpdatedBy, setWebhooksUpdatedBy] = useState('');
  const [savingWebhooks, setSavingWebhooks] = useState(false);

  const [policyFeedback, setPolicyFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);

  // --- Webhook Modal State ---
  const [editingWebhook, setEditingWebhook] = useState<WebhookTarget | null>(null);
  const [whIsNew, setWhIsNew] = useState(false);
  const [whError, setWhError] = useState<string | null>(null);

  // --- Test Webhook State ---
  const [testingTargetId, setTestingTargetId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<WebhookTestResult[] | null>(null);
  const [testResponseOk, setTestResponseOk] = useState<boolean | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const eventsLoadSeqRef = useRef(0);

  const loadEvents = useCallback(async () => {
    const seq = ++eventsLoadSeqRef.current;
    setEventsLoading(true);
    setEventsError(null);
    try {
      const queryStatus = statusFilter === 'acked' ? '' : statusFilter;
      const needsFiringCount = statusFilter === 'resolved' || statusFilter === 'acked';
      const [res, firingRes] = await Promise.all([
        api.clusterAlerts({
          status: queryStatus,
          limit: eventsLimit,
        }),
        needsFiringCount ? api.clusterAlerts({ status: 'firing', limit: 200 }) : Promise.resolve(null),
      ]);
      if (eventsLoadSeqRef.current !== seq) return;
      const list = Array.isArray(res.alerts) ? res.alerts : [];
      setEvents(list);
      setUnreachable(Array.isArray(res.unreachable) ? res.unreachable : []);
      if (firingRes) {
        setFiringCount(Array.isArray(firingRes.alerts) ? firingRes.alerts.length : 0);
      } else {
        setFiringCount(list.filter((e) => e.status.toLowerCase() === 'firing').length);
      }
    } catch (err) {
      if (eventsLoadSeqRef.current !== seq) return;
      setEventsError(err instanceof Error ? err.message : 'Failed to load cluster alerts');
    } finally {
      if (eventsLoadSeqRef.current === seq) {
        setEventsLoading(false);
      }
    }
  }, [eventsLimit, statusFilter]);

  const loadPolicies = useCallback(async () => {
    try {
      const list = await api.listPolicies();

      const parsedRules = findAndParsePolicy<Partial<AlertRulesConfig>>(
        list,
        'alert_rules',
        DEFAULT_ALERT_RULES,
      );
      setRules({
        ...DEFAULT_ALERT_RULES,
        ...parsedRules.value,
      });
      setRulesVersion(parsedRules.version);
      setRulesUpdatedBy(parsedRules.updatedBy);

      const parsedWh = parseWebhookPolicy(list);
      setWebhooks(parsedWh.targets);
      setWebhooksVersion(parsedWh.version);
      setWebhooksUpdatedBy(parsedWh.updatedBy);
    } catch (err) {
      setPolicyFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to load alert policies',
      });
    }
  }, []);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const handleAckAlert = async (alertId: string) => {
    if (!canMutate || ackingId) return;
    setAckingId(alertId);
    setAckFeedback(null);
    setEventsError(null);
    try {
      const res = await api.clusterAlertAck(alertId);
      setAckFeedback(`${translate(lang, 'alerts.ackSuccess')} ${res.acked_nodes.join(', ') || res.id}`);
      await Promise.all([loadEvents(), onRefreshCluster()]);
    } catch (err) {
      setEventsError(
        err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to acknowledge alert',
      );
    } finally {
      setAckingId(null);
    }
  };

  const handleSaveRules = async (e: FormEvent) => {
    e.preventDefault();
    if (!canMutate || savingRules) return;
    if (
      rules.peer_offline_seconds <= 0 ||
      rules.komdigi_stale_seconds <= 0 ||
      rules.servfail_spike_threshold <= 0 ||
      rules.rrl_drop_spike_threshold <= 0 ||
      rules.cooldown_seconds <= 0 ||
      rules.disk_high_pct <= 0 ||
      rules.disk_high_pct > 100
    ) {
      setPolicyFeedback({ kind: 'err', text: translate(lang, 'alerts.errInvalidRules') });
      return;
    }

    setSavingRules(true);
    setPolicyFeedback(null);
    try {
      const pol = await api.putPolicy('alert_rules', rules);
      setRulesVersion(pol.version);
      setRulesUpdatedBy(pol.updated_by);
      setJustSavedKey('alert_rules');
      await onRefreshCluster();
      await loadPolicies();
    } catch (err) {
      setPolicyFeedback({
        kind: 'err',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to save alert_rules',
      });
    } finally {
      setSavingRules(false);
    }
  };

  const handleSaveWebhooks = async () => {
    if (!canMutate || savingWebhooks) return;
    setSavingWebhooks(true);
    setPolicyFeedback(null);
    try {
      const pol = await api.putPolicy('webhooks', webhooks);
      setWebhooksVersion(pol.version);
      setWebhooksUpdatedBy(pol.updated_by);
      setJustSavedKey('webhooks');
      await onRefreshCluster();
      await loadPolicies();
    } catch (err) {
      setPolicyFeedback({
        kind: 'err',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to save webhooks',
      });
    } finally {
      setSavingWebhooks(false);
    }
  };

  const handleTestWebhook = async (target?: WebhookTarget) => {
    if (!canMutate || testingTargetId !== null) return;
    setTestingTargetId(target ? target.id : '__all__');
    setTestResults(null);
    setTestResponseOk(null);
    setTestError(null);
    try {
      const res = await api.clusterTestWebhook(target ? { target } : {});
      setTestResponseOk(Boolean(res.ok));
      setTestResults(Array.isArray(res.results) ? res.results : []);
    } catch (err) {
      if (err instanceof ApiError) {
        const details = err.details as WebhookTestErrorEnvelope | null;
        if (details?.results && Array.isArray(details.results)) {
          setTestResults(details.results);
        }
        setTestResponseOk(false);
        setTestError(`${err.code}: ${err.message}`);
      } else {
        setTestResponseOk(false);
        setTestError(err instanceof Error ? err.message : 'Webhook test failed');
      }
    } finally {
      setTestingTargetId(null);
    }
  };

  const openNewWebhookModal = () => {
    setWhIsNew(true);
    setWhError(null);
    setEditingWebhook({
      id: generateWebhookId(),
      name: '',
      type: 'generic_json',
      url: '',
      telegram_chat_id: '',
      enabled: true,
      min_severity: 'warning',
    });
  };

  const openEditWebhookModal = (t: WebhookTarget) => {
    setWhIsNew(false);
    setWhError(null);
    setEditingWebhook({ ...t });
  };

  const handleApplyWebhookModal = (e: FormEvent) => {
    e.preventDefault();
    if (!editingWebhook) return;
    const cleanName = editingWebhook.name.trim();
    const cleanUrl = editingWebhook.url.trim();
    const cleanChatId = (editingWebhook.telegram_chat_id ?? '').trim();
    if (!cleanName || !isValidHttpUrl(cleanUrl) || (editingWebhook.type === 'telegram' && !cleanChatId)) {
      setWhError(translate(lang, 'alerts.errWebhookFields'));
      return;
    }

    const nextTarget: WebhookTarget = {
      ...editingWebhook,
      id: editingWebhook.id.trim() || generateWebhookId(),
      name: cleanName,
      url: cleanUrl,
      telegram_chat_id: editingWebhook.type === 'telegram' ? cleanChatId : undefined,
    };

    setWebhooks((prev) => {
      if (whIsNew) {
        return [...prev, nextTarget];
      }
      return prev.map((item) => (item.id === nextTarget.id ? nextTarget : item));
    });
    setEditingWebhook(null);
  };

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return events.filter((ev) => {
      if (statusFilter === 'acked' && !isAlertAcked(ev)) {
        return false;
      }
      if (severityFilter !== 'all' && ev.severity.toLowerCase() !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ev.rule_type.toLowerCase().includes(q) ||
        ev.node_id.toLowerCase().includes(q) ||
        ev.source_node_id.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q)
      );
    });
  }, [eventSearch, events, severityFilter, statusFilter]);

  return (
    <div className="space-y-3">
      {/* Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-2">
          <Bell className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          <h1 className="m-0 text-sm font-bold">{translate(lang, 'alerts.title')}</h1>
          <HelpTip lang={lang} text={translate(lang, 'alerts.help')} />
        </div>

        <div className="flex items-center gap-2 text-xs font-mono-tabular">
          <StatusBadge variant={firingCount > 0 ? 'danger' : 'ok'} dot>
            {firingCount} {translate(lang, 'status.firing')}
          </StatusBadge>
        </div>
      </div>

      {!canMutate && (
        <div
          className="rounded border px-3.5 py-2 text-xs"
          style={{
            backgroundColor: 'var(--bg-surface-2)',
            borderColor: 'var(--border)',
            color: 'var(--text-secondary)',
          }}
        >
          {translate(lang, 'policy.viewerBanner')}
        </div>
      )}

      <PendingSyncNotice
        lang={lang}
        canMutate={canMutate}
        overview={overview}
        peers={peers}
        justSavedKey={justSavedKey}
        onSyncSuccess={() => setJustSavedKey(null)}
        onNavigate={onNavigate}
        onRefreshCluster={onRefreshCluster}
      />

      {policyFeedback && (
        <div
          className="flex items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: policyFeedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
            borderColor: policyFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
            color: policyFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <span>{policyFeedback.text}</span>
          <button type="button" onClick={() => setPolicyFeedback(null)} className="cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Tabs */}
      <div
        className="flex flex-wrap items-center gap-1 rounded border p-1"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <button
          type="button"
          onClick={() => setTab('events')}
          className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer"
          style={{
            backgroundColor: tab === 'events' ? 'var(--accent-soft)' : 'transparent',
            color: tab === 'events' ? 'var(--accent)' : 'var(--text-secondary)',
          }}
        >
          <Bell className="h-3.5 w-3.5" />
          <span>{translate(lang, 'alerts.tabEvents')}</span>
        </button>

        <button
          type="button"
          onClick={() => setTab('rules')}
          className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer"
          style={{
            backgroundColor: tab === 'rules' ? 'var(--accent-soft)' : 'transparent',
            color: tab === 'rules' ? 'var(--accent)' : 'var(--text-secondary)',
          }}
        >
          <Settings2 className="h-3.5 w-3.5" />
          <span>{translate(lang, 'alerts.tabRules')}</span>
        </button>

        <button
          type="button"
          onClick={() => setTab('webhooks')}
          className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer"
          style={{
            backgroundColor: tab === 'webhooks' ? 'var(--accent-soft)' : 'transparent',
            color: tab === 'webhooks' ? 'var(--accent)' : 'var(--text-secondary)',
          }}
        >
          <Webhook className="h-3.5 w-3.5" />
          <span>{translate(lang, 'alerts.tabWebhooks')} ({webhooks.length})</span>
        </button>
      </div>

      {/* TAB 1: Alert Events */}
      {tab === 'events' && (
        <div className="space-y-3">
          {unreachable.length > 0 && (
            <div
              className="rounded border px-3.5 py-2 text-xs font-mono-tabular"
              style={{ backgroundColor: 'var(--warn-soft)', borderColor: 'var(--warn)', color: 'var(--warn)' }}
            >
              {translate(lang, 'overview.unreachableTitle')}: {unreachable.map((u) => `${u.name || u.node_id} (${u.error})`).join('; ')}
            </div>
          )}

          {ackFeedback && (
            <div
              className="flex items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
              style={{ backgroundColor: 'var(--ok-soft)', borderColor: 'var(--ok)', color: 'var(--ok)' }}
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                <span>{ackFeedback}</span>
              </div>
              <button type="button" onClick={() => setAckFeedback(null)} className="cursor-pointer">
                ✕
              </button>
            </div>
          )}

          {eventsError && (
            <div
              className="rounded border px-3.5 py-2 text-xs font-mono-tabular"
              style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
            >
              {eventsError}
            </div>
          )}

          <div className="rounded border" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}>
            <div
              className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2" style={{ color: 'var(--text-muted)' }} />
                  <input
                    type="text"
                    value={eventSearch}
                    onChange={(e) => setEventSearch(e.target.value)}
                    placeholder={translate(lang, 'alerts.searchPlaceholder')}
                    className="w-52 rounded border py-1 pr-2 pl-7 text-xs font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </div>

                <select
                  aria-label="Filter alert status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as '' | 'firing' | 'resolved' | 'acked')}
                  className="rounded border px-2 py-1 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <option value="">{translate(lang, 'alerts.filterStatusAll')}</option>
                  <option value="firing">{translate(lang, 'status.firing')}</option>
                  <option value="resolved">{translate(lang, 'status.resolved')}</option>
                  <option value="acked">{translate(lang, 'status.acked')}</option>
                </select>

                <select
                  aria-label="Filter alert severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="rounded border px-2 py-1 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <option value="all">{translate(lang, 'alerts.filterSeverityAll')}</option>
                  <option value="critical">critical</option>
                  <option value="warning">warning</option>
                  <option value="info">info</option>
                </select>

                <select
                  aria-label="Alert events limit"
                  value={eventsLimit}
                  onChange={(e) => setEventsLimit(Number(e.target.value))}
                  className="rounded border px-2 py-1 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                  <option value={250}>250</option>
                  <option value={500}>500</option>
                </select>
              </div>

              <button
                type="button"
                disabled={eventsLoading}
                onClick={() => void loadEvents()}
                className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                <RefreshCw className={`h-3 w-3 ${eventsLoading ? 'animate-spin' : ''}`} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr
                    className="border-b text-[11px] uppercase"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colSeverity')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colStatus')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colRule')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colNode')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colMessage')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colTriggered')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.colAck')}</th>
                    <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                  {filteredEvents.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-3 py-6 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                        {eventsLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    filteredEvents.map((ev) => {
                      const acked = isAlertAcked(ev);
                      const isFiring = ev.status.toLowerCase() === 'firing';
                      return (
                        <tr key={`${ev.source_node_id}-${ev.id}`} style={{ borderColor: 'var(--border)' }}>
                          <td className="px-3 py-2">
                            <StatusBadge variant={variantForStatus(ev.severity)}>{ev.severity}</StatusBadge>
                          </td>
                          <td className="px-3 py-2">
                            <StatusBadge
                              variant={acked && isFiring ? 'info' : variantForStatus(ev.status)}
                              dot
                              pulse={isFiring && !acked}
                            >
                              {acked && isFiring
                                ? `${ev.status} (${translate(lang, 'status.acked')})`
                                : ev.status}
                            </StatusBadge>
                          </td>
                          <td className="px-3 py-2 font-semibold">{ev.rule_type}</td>
                          <td className="px-3 py-2">{ev.source_node_id || ev.node_id || '-'}</td>
                          <td className="px-3 py-2 font-sans text-xs">{ev.message}</td>
                          <td className="px-3 py-2 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                            {formatTs(ev.triggered_at)}
                          </td>
                          <td className="px-3 py-2 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                            {ev.acked_by
                              ? `Ack: ${ev.acked_by} (${formatTs(ev.acked_at)})`
                              : ev.resolved_at
                                ? `Resolved: ${formatTs(ev.resolved_at)}`
                                : '-'}
                          </td>
                          <td className="px-3 py-2 text-right">
                            <button
                              type="button"
                              disabled={!canMutate || acked || ackingId === ev.id}
                              onClick={() => void handleAckAlert(ev.id)}
                              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-40 cursor-pointer"
                              style={{
                                backgroundColor: 'var(--accent-soft)',
                                borderColor: 'color-mix(in srgb, var(--accent) 40%, transparent)',
                                color: 'var(--accent)',
                              }}
                            >
                              <CheckCircle2 className="h-3 w-3" />
                              <span>{translate(lang, ackingId === ev.id ? 'alerts.acking' : 'alerts.ackBtn')}</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Alert Rules */}
      {tab === 'rules' && (
        <form
          onSubmit={(e) => void handleSaveRules(e)}
          className="rounded border p-3.5 space-y-3.5"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5" style={{ borderColor: 'var(--border)' }}>
            <div className="flex items-center gap-2 text-xs">
              <span className="font-semibold">{translate(lang, 'alerts.ruleMatrixTitle')}</span>
              {rulesVersion > 0 && (
                <StatusBadge variant="neutral">
                  {translate(lang, 'policy.policyVersion')} v{rulesVersion}
                  {rulesUpdatedBy ? ` · ${rulesUpdatedBy}` : ''}
                </StatusBadge>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!canMutate}
                onClick={() => setRules({ ...DEFAULT_ALERT_RULES })}
                className="inline-flex items-center gap-1 rounded border px-2.5 py-1 text-xs font-medium disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>{translate(lang, 'alerts.resetDefaults')}</span>
              </button>
              <button
                type="submit"
                disabled={!canMutate || savingRules}
                className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
              >
                {savingRules ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                <span>{translate(lang, savingRules ? 'policy.saving' : 'alerts.saveRules')}</span>
              </button>
            </div>
          </div>

          {/* Global Evaluator Controls */}
          <div
            className="grid grid-cols-1 gap-3 rounded border p-3 md:grid-cols-3"
            style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
          >
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                disabled={!canMutate}
                checked={rules.enabled}
                onChange={(e) => setRules((prev) => ({ ...prev, enabled: e.target.checked }))}
              />
              <span>{translate(lang, 'alerts.rulesEnabled')}</span>
            </label>

            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                disabled={!canMutate}
                checked={rules.notify_on_resolved}
                onChange={(e) => setRules((prev) => ({ ...prev, notify_on_resolved: e.target.checked }))}
              />
              <span>{translate(lang, 'alerts.notifyOnResolved')}</span>
            </label>

            <div>
              <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.cooldownSeconds')}
              </label>
              <input
                type="number"
                min={1}
                disabled={!canMutate}
                value={rules.cooldown_seconds}
                onChange={(e) =>
                  setRules((prev) => ({ ...prev, cooldown_seconds: Number(e.target.value) || 0 }))
                }
                className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
          </div>

          {/* 8 Built-in Rules Grid */}
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {/* 1. peer_offline */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.rulePeerOffline')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>peer_offline</code>
                  <StatusBadge variant="danger">critical</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.rulePeerOfflineDesc')}
              </p>
              <div>
                <label className="mb-1 block text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.rulePeerOfflineThreshold')}
                </label>
                <input
                  type="number"
                  min={1}
                  disabled={!canMutate}
                  value={rules.peer_offline_seconds}
                  onChange={(e) =>
                    setRules((prev) => ({ ...prev, peer_offline_seconds: Number(e.target.value) || 0 }))
                  }
                  className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            {/* 2. edge_down */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleEdgeDown')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>edge_down</code>
                  <StatusBadge variant="danger">critical</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleEdgeDownDesc')}
              </p>
            </div>

            {/* 3. unbound_down */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleUnboundDown')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>unbound_down</code>
                  <StatusBadge variant="danger">critical</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleUnboundDownDesc')}
              </p>
            </div>

            {/* 4. komdigi_sync_failed */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleKomdigiFailed')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>komdigi_sync_failed</code>
                  <StatusBadge variant="danger">critical</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleKomdigiFailedDesc')}
              </p>
            </div>

            {/* 5. komdigi_stale */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleKomdigiStale')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>komdigi_stale</code>
                  <StatusBadge variant="warn">warning</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleKomdigiStaleDesc')}
              </p>
              <div>
                <label className="mb-1 block text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.ruleKomdigiStaleThreshold')}
                </label>
                <input
                  type="number"
                  min={60}
                  disabled={!canMutate}
                  value={rules.komdigi_stale_seconds}
                  onChange={(e) =>
                    setRules((prev) => ({ ...prev, komdigi_stale_seconds: Number(e.target.value) || 0 }))
                  }
                  className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            {/* 6. servfail_spike */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleServfailSpike')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>servfail_spike</code>
                  <StatusBadge variant="warn">warning</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleServfailSpikeDesc')}
              </p>
              <div>
                <label className="mb-1 block text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.ruleServfailThreshold')}
                </label>
                <input
                  type="number"
                  min={1}
                  disabled={!canMutate}
                  value={rules.servfail_spike_threshold}
                  onChange={(e) =>
                    setRules((prev) => ({ ...prev, servfail_spike_threshold: Number(e.target.value) || 0 }))
                  }
                  className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            {/* 7. rrl_drop_spike */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleRrlSpike')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>rrl_drop_spike</code>
                  <StatusBadge variant="warn">warning</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleRrlSpikeDesc')}
              </p>
              <div>
                <label className="mb-1 block text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.ruleRrlThreshold')}
                </label>
                <input
                  type="number"
                  min={1}
                  disabled={!canMutate}
                  value={rules.rrl_drop_spike_threshold}
                  onChange={(e) =>
                    setRules((prev) => ({ ...prev, rrl_drop_spike_threshold: Number(e.target.value) || 0 }))
                  }
                  className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            {/* 8. disk_high */}
            <div className="rounded border p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{translate(lang, 'alerts.ruleDiskHigh')}</span>
                <div className="flex items-center gap-1.5">
                  <code className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>disk_high</code>
                  <StatusBadge variant="danger">critical</StatusBadge>
                </div>
              </div>
              <p className="m-0 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'alerts.ruleDiskHighDesc')}
              </p>
              <div>
                <label className="mb-1 block text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.ruleDiskThreshold')}
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  step="0.5"
                  disabled={!canMutate}
                  value={rules.disk_high_pct}
                  onChange={(e) =>
                    setRules((prev) => ({ ...prev, disk_high_pct: Number(e.target.value) || 0 }))
                  }
                  className="w-full rounded border px-2 py-1 text-xs font-mono-tabular disabled:opacity-50"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>
          </div>
        </form>
      )}

      {/* TAB 3: Webhook Targets */}
      {tab === 'webhooks' && (
        <div className="space-y-3">
          {/* Test Results Banner */}
          {(testResults || testError) && (() => {
            const allFailed =
              Boolean(testError) ||
              (testResults !== null && testResults.length > 0 && testResults.every((r) => !r.ok));
            const partialFailed =
              !allFailed &&
              (testResponseOk === false || (testResults?.some((r) => !r.ok) ?? false));
            const bannerBg = allFailed
              ? 'var(--danger-soft)'
              : partialFailed
                ? 'var(--warn-soft)'
                : 'var(--ok-soft)';
            const bannerFg = allFailed
              ? 'var(--danger)'
              : partialFailed
                ? 'var(--warn)'
                : 'var(--ok)';
            return (
              <div
                className="rounded border p-3 space-y-2 text-xs"
                style={{
                  backgroundColor: bannerBg,
                  borderColor: bannerFg,
                }}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold" style={{ color: bannerFg }}>
                    {translate(lang, 'alerts.testResultsTitle')}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setTestResults(null);
                      setTestResponseOk(null);
                      setTestError(null);
                    }}
                    className="cursor-pointer"
                  >
                    ✕
                  </button>
                </div>
                {testError && <div className="font-mono-tabular" style={{ color: 'var(--danger)' }}>{testError}</div>}
                {testResults && (
                  <div className="space-y-1 font-mono-tabular">
                    {testResults.map((r, idx) => (
                      <div key={`${r.target_id}-${idx}`} className="flex flex-wrap items-center gap-2">
                        <StatusBadge variant={r.ok ? 'ok' : 'danger'} dot>
                          {r.ok ? 'OK' : 'FAIL'}
                        </StatusBadge>
                        <span className="font-semibold">{r.name || r.target_id}</span>
                        <span style={{ color: 'var(--text-secondary)' }}>({r.type})</span>
                        {r.error && <span style={{ color: 'var(--danger)' }}>{r.error}</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}

          <div className="rounded border" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}>
            <div
              className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold">
                  {translate(lang, 'alerts.webhooksTitle')} ({webhooks.length})
                </span>
                {webhooksVersion > 0 && (
                  <StatusBadge variant="neutral">
                    {translate(lang, 'policy.policyVersion')} v{webhooksVersion}
                    {webhooksUpdatedBy ? ` · ${webhooksUpdatedBy}` : ''}
                  </StatusBadge>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={!canMutate || testingTargetId !== null}
                  onClick={() => void handleTestWebhook()}
                  className="inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px] font-medium disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <Send className="h-3 w-3" />
                  <span>{translate(lang, 'alerts.testAllBtn')}</span>
                </button>

                <button
                  type="button"
                  disabled={!canMutate}
                  onClick={openNewWebhookModal}
                  className="inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px] font-medium disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'alerts.addWebhookBtn')}</span>
                </button>

                <button
                  type="button"
                  disabled={!canMutate || savingWebhooks}
                  onClick={() => void handleSaveWebhooks()}
                  className="inline-flex items-center gap-1.5 rounded px-3 py-1 text-[11.5px] font-semibold disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
                >
                  {savingWebhooks ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                  <span>{translate(lang, savingWebhooks ? 'policy.saving' : 'alerts.saveWebhooks')}</span>
                </button>
              </div>
            </div>

            {webhooks.length === 0 ? (
              <div className="p-6 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'alerts.noWebhooks')}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr
                      className="border-b text-[11px] uppercase"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                    >
                      <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.webhookName')}</th>
                      <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.webhookType')}</th>
                      <th className="px-3 py-2 font-semibold">URL / Chat ID</th>
                      <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.webhookMinSeverity')}</th>
                      <th className="px-3 py-2 font-semibold">{translate(lang, 'alerts.webhookEnabled')}</th>
                      <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                    {webhooks.map((wh) => (
                      <tr key={wh.id} style={{ borderColor: 'var(--border)' }}>
                        <td className="px-3 py-2 font-semibold">
                          <div>{wh.name}</div>
                          <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            {wh.id}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge variant="info">{wh.type}</StatusBadge>
                        </td>
                        <td className="px-3 py-2 max-w-xs break-all">
                          <div>{wh.url}</div>
                          {wh.type === 'telegram' && wh.telegram_chat_id && (
                            <div className="text-[10.5px]" style={{ color: 'var(--text-secondary)' }}>
                              chat_id: {wh.telegram_chat_id}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge variant={variantForStatus(wh.min_severity)}>{wh.min_severity}</StatusBadge>
                        </td>
                        <td className="px-3 py-2">
                          <input
                            type="checkbox"
                            aria-label={`Enable ${wh.name}`}
                            disabled={!canMutate}
                            checked={wh.enabled}
                            onChange={(e) =>
                              setWebhooks((prev) =>
                                prev.map((item) =>
                                  item.id === wh.id ? { ...item, enabled: e.target.checked } : item,
                                ),
                              )
                            }
                          />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={!canMutate || testingTargetId !== null}
                              onClick={() => void handleTestWebhook(wh)}
                              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                              style={{
                                backgroundColor: 'var(--accent-soft)',
                                borderColor: 'color-mix(in srgb, var(--accent) 40%, transparent)',
                                color: 'var(--accent)',
                              }}
                            >
                              <Send className="h-3 w-3" />
                              <span>{translate(lang, testingTargetId === wh.id ? 'alerts.testing' : 'alerts.testBtn')}</span>
                            </button>

                            <button
                              type="button"
                              disabled={!canMutate}
                              onClick={() => openEditWebhookModal(wh)}
                              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                            >
                              <Edit3 className="h-3 w-3" />
                              <span>{translate(lang, 'alerts.editWebhook')}</span>
                            </button>

                            <button
                              type="button"
                              disabled={!canMutate}
                              onClick={() => setWebhooks((prev) => prev.filter((item) => item.id !== wh.id))}
                              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                              style={{
                                backgroundColor: 'var(--danger-soft)',
                                borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                                color: 'var(--danger)',
                              }}
                            >
                              <Trash2 className="h-3 w-3" />
                              <span>{translate(lang, 'common.delete')}</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Webhook Add / Edit Modal */}
      {editingWebhook && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <form
            onSubmit={handleApplyWebhookModal}
            className="w-full max-w-lg rounded border shadow-xl"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <span className="text-xs font-bold">{translate(lang, 'alerts.webhookModalTitle')}</span>
              <button
                type="button"
                onClick={() => setEditingWebhook(null)}
                className="cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 p-4">
              {whError && (
                <div
                  className="flex items-start gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
                >
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                  <span>{whError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookName')} *
                  </label>
                  <input
                    type="text"
                    autoFocus
                    value={editingWebhook.name}
                    onChange={(e) => setEditingWebhook({ ...editingWebhook, name: e.target.value })}
                    placeholder="NOC Alerting"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookType')}
                  </label>
                  <select
                    value={editingWebhook.type}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, type: e.target.value as WebhookType })
                    }
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  >
                    <option value="generic_json">generic_json</option>
                    <option value="discord">discord</option>
                    <option value="telegram">telegram</option>
                    <option value="slack">slack</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.webhookUrl')} *
                </label>
                <input
                  type="url"
                  value={editingWebhook.url}
                  onChange={(e) => setEditingWebhook({ ...editingWebhook, url: e.target.value })}
                  placeholder={
                    editingWebhook.type === 'telegram'
                      ? 'https://api.telegram.org/bot<TOKEN>/sendMessage'
                      : 'https://hooks.example.com/alerts'
                  }
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
                <p className="mt-1 mb-0 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.webhookUrlHint')}
                </p>
              </div>

              {editingWebhook.type === 'telegram' && (
                <div>
                  <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookTelegramChatId')} *
                  </label>
                  <input
                    type="text"
                    value={editingWebhook.telegram_chat_id ?? ''}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, telegram_chat_id: e.target.value })
                    }
                    placeholder="-1001234567890"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  />
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookMinSeverity')}
                  </label>
                  <select
                    value={editingWebhook.min_severity}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, min_severity: e.target.value })
                    }
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  >
                    <option value="info">info</option>
                    <option value="warning">warning</option>
                    <option value="critical">critical</option>
                  </select>
                </div>

                <div className="flex items-end pb-1.5">
                  <label className="flex items-center gap-2 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editingWebhook.enabled}
                      onChange={(e) =>
                        setEditingWebhook({ ...editingWebhook, enabled: e.target.checked })
                      }
                    />
                    <span>{translate(lang, 'alerts.webhookEnabled')}</span>
                  </label>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t px-4 py-2.5" style={{ borderColor: 'var(--border)' }}>
              <button
                type="button"
                onClick={() => setEditingWebhook(null)}
                className="rounded border px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                className="rounded px-3 py-1.5 text-xs font-semibold cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
              >
                {translate(lang, 'common.save')}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
