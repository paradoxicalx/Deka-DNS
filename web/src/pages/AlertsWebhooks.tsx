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

  const inputClass =
    'w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none transition-colors';
  const inputStyle = {
    backgroundColor: 'var(--bg-inset)',
    borderColor: 'var(--border)',
    color: 'var(--text-primary)',
  };

  return (
    <div className="space-y-6">
      {/* Editorial Header on Canvas */}
      <header className="flex flex-wrap items-end justify-between gap-4 pt-1">
        <div className="min-w-0 space-y-1.5">
          <div className="flex items-center gap-2.5">
            <Bell className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'alerts.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'alerts.help')} />
          </div>
          <p className="m-0 max-w-2xl text-[14px] leading-[1.47]" style={{ color: 'var(--text-muted)' }}>
            {lang === 'id'
              ? 'Pemantauan insiden klaster real-time, ambang batas rule peringatan, dan target pengiriman webhook.'
              : 'Real-time cluster incident monitoring, alert rule thresholds, and webhook delivery targets.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!canMutate && (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
          <StatusBadge variant={firingCount > 0 ? 'danger' : 'ok'} dot>
            {firingCount} {translate(lang, 'status.firing')}
          </StatusBadge>
        </div>
      </header>

      {!canMutate && (
        <div
          className="rounded-[18px] border px-6 py-4 text-[14px]"
          style={{
            backgroundColor: 'var(--bg-surface)',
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
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
          style={{
            backgroundColor: policyFeedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
            borderColor:
              policyFeedback.kind === 'ok'
                ? 'color-mix(in srgb, var(--ok) 30%, transparent)'
                : 'color-mix(in srgb, var(--danger) 30%, transparent)',
            color: policyFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            {policyFeedback.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span className="break-words">{policyFeedback.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setPolicyFeedback(null)}
            className="apple-pressable shrink-0 rounded-full p-1 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Pill Tab Switcher */}
      <div className="flex flex-wrap items-center">
        <div
          className="inline-flex flex-wrap items-center gap-1 rounded-full border p-1"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <button
            type="button"
            onClick={() => setTab('events')}
            className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
            style={{
              backgroundColor: tab === 'events' ? 'var(--accent)' : 'transparent',
              color: tab === 'events' ? 'var(--on-accent)' : 'var(--text-secondary)',
              fontWeight: tab === 'events' ? 600 : 400,
            }}
          >
            <Bell className="h-4 w-4" />
            <span>{translate(lang, 'alerts.tabEvents')}</span>
          </button>

          <button
            type="button"
            onClick={() => setTab('rules')}
            className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
            style={{
              backgroundColor: tab === 'rules' ? 'var(--accent)' : 'transparent',
              color: tab === 'rules' ? 'var(--on-accent)' : 'var(--text-secondary)',
              fontWeight: tab === 'rules' ? 600 : 400,
            }}
          >
            <Settings2 className="h-4 w-4" />
            <span>{translate(lang, 'alerts.tabRules')}</span>
          </button>

          <button
            type="button"
            onClick={() => setTab('webhooks')}
            className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
            style={{
              backgroundColor: tab === 'webhooks' ? 'var(--accent)' : 'transparent',
              color: tab === 'webhooks' ? 'var(--on-accent)' : 'var(--text-secondary)',
              fontWeight: tab === 'webhooks' ? 600 : 400,
            }}
          >
            <Webhook className="h-4 w-4" />
            <span>{translate(lang, 'alerts.tabWebhooks')}</span>
            <span
              className="rounded-full px-2 py-0.5 text-[11px] font-mono-tabular leading-none"
              style={{
                backgroundColor: tab === 'webhooks' ? 'rgba(255, 255, 255, 0.22)' : 'var(--bg-surface-2)',
                color: tab === 'webhooks' ? 'var(--on-accent)' : 'var(--text-muted)',
              }}
            >
              {webhooks.length}
            </span>
          </button>
        </div>
      </div>

      {/* TAB 1: Alert Events */}
      {tab === 'events' && (
        <div className="space-y-6">
          {unreachable.length > 0 && (
            <div
              className="rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--warn-soft)',
                borderColor: 'color-mix(in srgb, var(--warn) 30%, transparent)',
                color: 'var(--warn)',
              }}
            >
              {translate(lang, 'overview.unreachableTitle')}:{' '}
              {unreachable.map((u) => `${u.name || u.node_id} (${u.error})`).join('; ')}
            </div>
          )}

          {ackFeedback && (
            <div
              className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--ok-soft)',
                borderColor: 'color-mix(in srgb, var(--ok) 30%, transparent)',
                color: 'var(--ok)',
              }}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span className="break-words">{ackFeedback}</span>
              </div>
              <button
                type="button"
                onClick={() => setAckFeedback(null)}
                className="apple-pressable shrink-0 rounded-full p-1 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {eventsError && (
            <div
              className="flex items-center gap-2.5 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                color: 'var(--danger)',
              }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{eventsError}</span>
            </div>
          )}

          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2.5">
                <Bell className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'alerts.tabEvents')}
                </span>
                <span
                  className="rounded-full px-2.5 py-0.5 text-[11.5px] font-mono-tabular leading-none"
                  style={{ backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-muted)' }}
                >
                  {filteredEvents.length}
                </span>
              </div>

              <button
                type="button"
                disabled={eventsLoading}
                onClick={() => void loadEvents()}
                className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <RefreshCw className={`h-4 w-4 ${eventsLoading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
            </div>

            <div className="space-y-6 p-6">
              <div className="flex flex-wrap items-center gap-3">
                <div className="relative flex-1 min-w-56">
                  <Search
                    className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2"
                    style={{ color: 'var(--text-muted)' }}
                  />
                  <input
                    type="text"
                    value={eventSearch}
                    onChange={(e) => setEventSearch(e.target.value)}
                    placeholder={translate(lang, 'alerts.searchPlaceholder')}
                    className="h-11 w-full rounded-full border pl-10 pr-4 text-[14px] font-mono-tabular outline-none"
                    style={inputStyle}
                  />
                </div>

                <select
                  aria-label="Filter alert status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as '' | 'firing' | 'resolved' | 'acked')}
                  className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                  style={inputStyle}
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
                  className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                  style={inputStyle}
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
                  className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                  style={inputStyle}
                >
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                  <option value={250}>250</option>
                  <option value={500}>500</option>
                </select>
              </div>

              <div
                className="overflow-x-auto rounded-[18px] border"
                style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
              >
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr
                      className="border-b text-[11.5px] uppercase tracking-[0.04em]"
                      style={{
                        backgroundColor: 'var(--bg-surface-2)',
                        borderColor: 'var(--divider-soft)',
                        color: 'var(--text-muted)',
                      }}
                    >
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colSeverity')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colStatus')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colRule')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colNode')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colMessage')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colTriggered')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.colAck')}</th>
                      <th className="px-4 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                    {filteredEvents.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="px-4 py-8 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
                          {eventsLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                        </td>
                      </tr>
                    ) : (
                      filteredEvents.map((ev) => {
                        const acked = isAlertAcked(ev);
                        const isFiring = ev.status.toLowerCase() === 'firing';
                        return (
                          <tr key={`${ev.source_node_id}-${ev.id}`} style={{ borderColor: 'var(--divider-soft)' }}>
                            <td className="px-4 py-3">
                              <StatusBadge variant={variantForStatus(ev.severity)}>{ev.severity}</StatusBadge>
                            </td>
                            <td className="px-4 py-3">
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
                            <td className="px-4 py-3 font-semibold">{ev.rule_type}</td>
                            <td className="px-4 py-3">{ev.source_node_id || ev.node_id || '-'}</td>
                            <td className="px-4 py-3 font-sans text-[13px]">{ev.message}</td>
                            <td className="px-4 py-3 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                              {formatTs(ev.triggered_at)}
                            </td>
                            <td className="px-4 py-3 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                              {ev.acked_by
                                ? `Ack: ${ev.acked_by} (${formatTs(ev.acked_at)})`
                                : ev.resolved_at
                                  ? `Resolved: ${formatTs(ev.resolved_at)}`
                                  : '-'}
                            </td>
                            <td className="px-4 py-3 text-right">
                              <button
                                type="button"
                                disabled={!canMutate || acked || ackingId === ev.id}
                                onClick={() => void handleAckAlert(ev.id)}
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-40 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--accent-soft)',
                                  borderColor: 'color-mix(in srgb, var(--accent) 30%, transparent)',
                                  color: 'var(--accent)',
                                }}
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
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
          </section>
        </div>
      )}

      {/* TAB 2: Alert Rules */}
      {tab === 'rules' && (
        <form
          onSubmit={(e) => void handleSaveRules(e)}
          className="overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'alerts.ruleMatrixTitle')}
              </span>
              {rulesVersion > 0 && (
                <StatusBadge variant="neutral">
                  {translate(lang, 'policy.policyVersion')} v{rulesVersion}
                  {rulesUpdatedBy ? ` · ${rulesUpdatedBy}` : ''}
                </StatusBadge>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={!canMutate}
                onClick={() => setRules({ ...DEFAULT_ALERT_RULES })}
                className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                <RotateCcw className="h-4 w-4" />
                <span>{translate(lang, 'alerts.resetDefaults')}</span>
              </button>
              <button
                type="submit"
                disabled={!canMutate || savingRules}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                {savingRules ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                <span>{translate(lang, savingRules ? 'policy.saving' : 'alerts.saveRules')}</span>
              </button>
            </div>
          </div>

          <div className="space-y-6 p-6">
            {/* Global Evaluator Controls */}
            <div
              className="grid grid-cols-1 gap-4 rounded-[18px] border p-5 md:grid-cols-3"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
            >
              <label className="flex items-center gap-2.5 text-[14px] font-normal cursor-pointer">
                <input
                  type="checkbox"
                  disabled={!canMutate}
                  checked={rules.enabled}
                  onChange={(e) => setRules((prev) => ({ ...prev, enabled: e.target.checked }))}
                  className="h-4 w-4 accent-[#0066cc]"
                />
                <span>{translate(lang, 'alerts.rulesEnabled')}</span>
              </label>

              <label className="flex items-center gap-2.5 text-[14px] font-normal cursor-pointer">
                <input
                  type="checkbox"
                  disabled={!canMutate}
                  checked={rules.notify_on_resolved}
                  onChange={(e) => setRules((prev) => ({ ...prev, notify_on_resolved: e.target.checked }))}
                  className="h-4 w-4 accent-[#0066cc]"
                />
                <span>{translate(lang, 'alerts.notifyOnResolved')}</span>
              </label>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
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
                  className={`${inputClass} disabled:opacity-50`}
                  style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                />
              </div>
            </div>

            {/* 8 Built-in Rules Grid */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {/* 1. peer_offline */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.rulePeerOffline')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>peer_offline</code>
                    <StatusBadge variant="danger">critical</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.rulePeerOfflineDesc')}
                </p>
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-muted)' }}>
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
                    className={`${inputClass} disabled:opacity-50`}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
              </div>

              {/* 2. edge_down */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleEdgeDown')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>edge_down</code>
                    <StatusBadge variant="danger">critical</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleEdgeDownDesc')}
                </p>
              </div>

              {/* 3. unbound_down */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleUnboundDown')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>unbound_down</code>
                    <StatusBadge variant="danger">critical</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleUnboundDownDesc')}
                </p>
              </div>

              {/* 4. komdigi_sync_failed */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleKomdigiFailed')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>komdigi_sync_failed</code>
                    <StatusBadge variant="danger">critical</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleKomdigiFailedDesc')}
                </p>
              </div>

              {/* 5. komdigi_stale */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleKomdigiStale')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>komdigi_stale</code>
                    <StatusBadge variant="warn">warning</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleKomdigiStaleDesc')}
                </p>
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-muted)' }}>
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
                    className={`${inputClass} disabled:opacity-50`}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
              </div>

              {/* 6. servfail_spike */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleServfailSpike')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>servfail_spike</code>
                    <StatusBadge variant="warn">warning</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleServfailSpikeDesc')}
                </p>
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-muted)' }}>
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
                    className={`${inputClass} disabled:opacity-50`}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
              </div>

              {/* 7. rrl_drop_spike */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleRrlSpike')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>rrl_drop_spike</code>
                    <StatusBadge variant="warn">warning</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleRrlSpikeDesc')}
                </p>
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-muted)' }}>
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
                    className={`${inputClass} disabled:opacity-50`}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
              </div>

              {/* 8. disk_high */}
              <div
                className="rounded-[18px] border p-5 space-y-3"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{translate(lang, 'alerts.ruleDiskHigh')}</span>
                  <div className="flex items-center gap-2">
                    <code className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>disk_high</code>
                    <StatusBadge variant="danger">critical</StatusBadge>
                  </div>
                </div>
                <p className="m-0 text-[13.5px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'alerts.ruleDiskHighDesc')}
                </p>
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-muted)' }}>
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
                    className={`${inputClass} disabled:opacity-50`}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
              </div>
            </div>
          </div>
        </form>
      )}

      {/* TAB 3: Webhook Targets */}
      {tab === 'webhooks' && (
        <div className="space-y-6">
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
                className="rounded-[18px] border p-5 space-y-3 text-[14px]"
                style={{
                  backgroundColor: bannerBg,
                  borderColor: `color-mix(in srgb, ${bannerFg} 30%, transparent)`,
                }}
              >
                <div className="flex items-center justify-between gap-3">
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
                    className="apple-pressable shrink-0 rounded-full p-1 cursor-pointer"
                    style={{ color: bannerFg }}
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
                {testError && <div className="font-mono-tabular text-[13px]" style={{ color: 'var(--danger)' }}>{testError}</div>}
                {testResults && (
                  <div className="space-y-2 font-mono-tabular text-[13px]">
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

          <section
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'alerts.webhooksTitle')}
                </span>
                <span
                  className="rounded-full px-2.5 py-0.5 text-[11.5px] font-mono-tabular leading-none"
                  style={{ backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-muted)' }}
                >
                  {webhooks.length}
                </span>
                {webhooksVersion > 0 && (
                  <StatusBadge variant="neutral">
                    {translate(lang, 'policy.policyVersion')} v{webhooksVersion}
                    {webhooksUpdatedBy ? ` · ${webhooksUpdatedBy}` : ''}
                  </StatusBadge>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  disabled={!canMutate || testingTargetId !== null}
                  onClick={() => void handleTestWebhook()}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-primary)',
                  }}
                >
                  <Send className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                  <span>{translate(lang, 'alerts.testAllBtn')}</span>
                </button>

                <button
                  type="button"
                  disabled={!canMutate}
                  onClick={openNewWebhookModal}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <Plus className="h-4 w-4" />
                  <span>{translate(lang, 'alerts.addWebhookBtn')}</span>
                </button>

                <button
                  type="button"
                  disabled={!canMutate || savingWebhooks}
                  onClick={() => void handleSaveWebhooks()}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  {savingWebhooks ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                  <span>{translate(lang, savingWebhooks ? 'policy.saving' : 'alerts.saveWebhooks')}</span>
                </button>
              </div>
            </div>

            {webhooks.length === 0 ? (
              <div className="p-8 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'alerts.noWebhooks')}
              </div>
            ) : (
              <div className="p-6">
                <div
                  className="overflow-x-auto rounded-[18px] border"
                  style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
                >
                  <table className="w-full border-collapse text-left text-[13px]">
                    <thead>
                      <tr
                        className="border-b text-[11.5px] uppercase tracking-[0.04em]"
                        style={{
                          backgroundColor: 'var(--bg-surface-2)',
                          borderColor: 'var(--divider-soft)',
                          color: 'var(--text-muted)',
                        }}
                      >
                        <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.webhookName')}</th>
                        <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.webhookType')}</th>
                        <th className="px-4 py-3 font-semibold">URL / Chat ID</th>
                        <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.webhookMinSeverity')}</th>
                        <th className="px-4 py-3 font-semibold">{translate(lang, 'alerts.webhookEnabled')}</th>
                        <th className="px-4 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                      {webhooks.map((wh) => (
                        <tr key={wh.id} style={{ borderColor: 'var(--divider-soft)' }}>
                          <td className="px-4 py-3 font-semibold">
                            <div>{wh.name}</div>
                            <div className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                              {wh.id}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge variant="info">{wh.type}</StatusBadge>
                          </td>
                          <td className="px-4 py-3 max-w-xs break-all">
                            <div>{wh.url}</div>
                            {wh.type === 'telegram' && wh.telegram_chat_id && (
                              <div className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                                chat_id: {wh.telegram_chat_id}
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge variant={variantForStatus(wh.min_severity)}>{wh.min_severity}</StatusBadge>
                          </td>
                          <td className="px-4 py-3">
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
                              className="h-4 w-4 accent-[#0066cc]"
                            />
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex flex-wrap items-center justify-end gap-2">
                              <button
                                type="button"
                                disabled={!canMutate || testingTargetId !== null}
                                onClick={() => void handleTestWebhook(wh)}
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-[12px] font-normal disabled:opacity-50 cursor-pointer"
                                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                              >
                                <Send className="h-3.5 w-3.5" />
                                <span>{translate(lang, testingTargetId === wh.id ? 'alerts.testing' : 'alerts.testBtn')}</span>
                              </button>

                              <button
                                type="button"
                                disabled={!canMutate}
                                onClick={() => openEditWebhookModal(wh)}
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--bg-surface-2)',
                                  borderColor: 'var(--divider-soft)',
                                  color: 'var(--text-secondary)',
                                }}
                              >
                                <Edit3 className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                                <span>{translate(lang, 'alerts.editWebhook')}</span>
                              </button>

                              <button
                                type="button"
                                disabled={!canMutate}
                                onClick={() => setWebhooks((prev) => prev.filter((item) => item.id !== wh.id))}
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--danger-soft)',
                                  borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                                  color: 'var(--danger)',
                                }}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                <span>{translate(lang, 'common.delete')}</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Webhook Add / Edit Modal */}
      {editingWebhook && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4">
          <form
            onSubmit={handleApplyWebhookModal}
            className="w-full max-w-lg overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'alerts.webhookModalTitle')}
              </span>
              <button
                type="button"
                onClick={() => setEditingWebhook(null)}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6">
              {whError && (
                <div
                  className="flex items-start gap-2.5 rounded-[11px] border px-3.5 py-2.5 text-[13px] font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{whError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookName')} *
                  </label>
                  <input
                    type="text"
                    autoFocus
                    value={editingWebhook.name}
                    onChange={(e) => setEditingWebhook({ ...editingWebhook, name: e.target.value })}
                    placeholder="NOC Alerting"
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookType')}
                  </label>
                  <select
                    value={editingWebhook.type}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, type: e.target.value as WebhookType })
                    }
                    className={inputClass}
                    style={inputStyle}
                  >
                    <option value="generic_json">generic_json</option>
                    <option value="discord">discord</option>
                    <option value="telegram">telegram</option>
                    <option value="slack">slack</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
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
                  className={inputClass}
                  style={inputStyle}
                />
                <p className="mt-1.5 mb-0 text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'alerts.webhookUrlHint')}
                </p>
              </div>

              {editingWebhook.type === 'telegram' && (
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookTelegramChatId')} *
                  </label>
                  <input
                    type="text"
                    value={editingWebhook.telegram_chat_id ?? ''}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, telegram_chat_id: e.target.value })
                    }
                    placeholder="-1001234567890"
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'alerts.webhookMinSeverity')}
                  </label>
                  <select
                    value={editingWebhook.min_severity}
                    onChange={(e) =>
                      setEditingWebhook({ ...editingWebhook, min_severity: e.target.value })
                    }
                    className={inputClass}
                    style={inputStyle}
                  >
                    <option value="info">info</option>
                    <option value="warning">warning</option>
                    <option value="critical">critical</option>
                  </select>
                </div>

                <div className="flex items-end pb-2">
                  <label className="flex items-center gap-2.5 text-[14px] font-normal cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editingWebhook.enabled}
                      onChange={(e) =>
                        setEditingWebhook({ ...editingWebhook, enabled: e.target.checked })
                      }
                      className="h-4 w-4 accent-[#0066cc]"
                    />
                    <span>{translate(lang, 'alerts.webhookEnabled')}</span>
                  </label>
                </div>
              </div>
            </div>

            <div
              className="flex items-center justify-end gap-2.5 border-t px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <button
                type="button"
                onClick={() => setEditingWebhook(null)}
                className="apple-pressable rounded-full border px-5 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                className="apple-pressable rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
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
