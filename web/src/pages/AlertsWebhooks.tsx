import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { CheckCircle2, Plus, RefreshCw, RotateCcw, Save, Send, Trash2 } from 'lucide-react';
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
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, Select, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';
import { ruleTypeLabel } from '../lib/ruleLabels';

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

function RuleCard({
  code,
  title,
  desc,
  severity,
  children,
}: {
  code: string;
  title: string;
  desc: string;
  severity: 'critical' | 'warning';
  children?: ReactNode;
}) {
  return (
    <div className="space-y-3 rounded-ctl border p-4" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-body font-semibold">{title}</div>
          <code className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {code}
          </code>
        </div>
        <StatusBadge variant={severity === 'critical' ? 'danger' : 'warn'}>{severity}</StatusBadge>
      </div>
      <p className="m-0 text-label" style={{ color: 'var(--text-secondary)' }}>
        {desc}
      </p>
      {children}
    </div>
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
        ruleTypeLabel(ev.rule_type).includes(q) ||
        ev.node_id.toLowerCase().includes(q) ||
        ev.source_node_id.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q)
      );
    });
  }, [eventSearch, events, severityFilter, statusFilter]);

  const closeLabel = translate(lang, 'common.close');
  const unackedFiring = events.filter((ev) => ev.status.toLowerCase() === 'firing' && !isAlertAcked(ev)).length;
  const webhooksOn = webhooks.filter((w) => w.enabled).length;

  const nodeName = (id: string): string => {
    if (!id) return '-';
    const peer = peers.find((p) => p.node_id === id);
    return peer?.name || `${id.slice(0, 8)}…`;
  };
  const humanize = (text: string): string =>
    text.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, (id) => nodeName(id));

  const num = (v: string) => Number(v) || 0;
  const setNum = (key: keyof AlertRulesConfig) => (e: { target: { value: string } }) =>
    setRules((prev) => ({ ...prev, [key]: num(e.target.value) }));

  const eventColumns: Column<ClusterAlertEvent>[] = [
    { key: 'sev', header: translate(lang, 'alerts.colSeverity'), render: (ev) => <StatusBadge variant={variantForStatus(ev.severity)}>{ev.severity}</StatusBadge> },
    {
      key: 'status',
      header: translate(lang, 'alerts.colStatus'),
      render: (ev) => {
        const acked = isAlertAcked(ev);
        const isFiring = ev.status.toLowerCase() === 'firing';
        return (
          <StatusBadge variant={acked && isFiring ? 'info' : variantForStatus(ev.status)} dot pulse={isFiring && !acked}>
            {acked && isFiring ? `${ev.status} (${translate(lang, 'status.acked')})` : ev.status}
          </StatusBadge>
        );
      },
    },
    { key: 'rule', header: translate(lang, 'alerts.colRule'), mono: true, render: (ev) => <span className="font-semibold">{ruleTypeLabel(ev.rule_type)}</span> },
    {
      key: 'node',
      header: translate(lang, 'alerts.colNode'),
      mono: true,
      render: (ev) => <span title={ev.source_node_id || ev.node_id || undefined}>{nodeName(ev.source_node_id || ev.node_id)}</span>,
    },
    { key: 'msg', header: translate(lang, 'alerts.colMessage'), wrap: true, render: (ev) => <span className="inline-block min-w-[11rem]">{humanize(ev.message)}</span> },
    { key: 'ts', header: translate(lang, 'alerts.colTriggered'), mono: true, render: (ev) => formatTs(ev.triggered_at) },
    {
      key: 'ack',
      header: translate(lang, 'alerts.colAck'),
      wrap: true,
      render: (ev) => (
        <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-secondary)' }}>
          {ev.acked_by ? `Ack: ${ev.acked_by} (${formatTs(ev.acked_at)})` : ev.resolved_at ? `Resolved: ${formatTs(ev.resolved_at)}` : '-'}
        </span>
      ),
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (ev) => (
        <Button
          variant="quiet"
          size="sm"
          icon={CheckCircle2}
          disabled={!canMutate || isAlertAcked(ev) || ackingId === ev.id}
          onClick={() => void handleAckAlert(ev.id)}
        >
          {translate(lang, ackingId === ev.id ? 'alerts.acking' : 'alerts.ackBtn')}
        </Button>
      ),
    },
  ];

  const webhookColumns: Column<WebhookTarget>[] = [
    {
      key: 'name',
      header: translate(lang, 'alerts.webhookName'),
      render: (wh) => (
        <div>
          <div className="font-semibold">{wh.name}</div>
          <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {wh.id}
          </div>
        </div>
      ),
    },
    { key: 'type', header: translate(lang, 'alerts.webhookType'), render: (wh) => <StatusBadge variant="info">{wh.type}</StatusBadge> },
    {
      key: 'url',
      header: translate(lang, 'alerts.webhookUrl'),
      mono: true,
      wrap: true,
      render: (wh) => (
        <div>
          <div className="break-all">{wh.url}</div>
          {wh.type === 'telegram' && wh.telegram_chat_id && (
            <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
              chat_id: {wh.telegram_chat_id}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'sev',
      header: translate(lang, 'alerts.webhookMinSeverity'),
      render: (wh) => <StatusBadge variant={variantForStatus(wh.min_severity)}>{wh.min_severity}</StatusBadge>,
    },
    {
      key: 'enabled',
      header: translate(lang, 'alerts.webhookEnabled'),
      render: (wh) => (
        <input
          type="checkbox"
          aria-label={`Enable ${wh.name}`}
          disabled={!canMutate}
          checked={wh.enabled}
          onChange={(e) => setWebhooks((prev) => prev.map((item) => (item.id === wh.id ? { ...item, enabled: e.target.checked } : item)))}
          className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
        />
      ),
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (wh) => (
        <div className="inline-flex items-center gap-2">
          <Button variant="quiet" size="sm" icon={Send} disabled={!canMutate || testingTargetId !== null} onClick={() => void handleTestWebhook(wh)}>
            {translate(lang, testingTargetId === wh.id ? 'alerts.testing' : 'alerts.testBtn')}
          </Button>
          <Button variant="quiet" size="sm" disabled={!canMutate} onClick={() => openEditWebhookModal(wh)}>
            {translate(lang, 'alerts.editWebhook')}
          </Button>
          <IconButton
            icon={Trash2}
            label={`${translate(lang, 'common.delete')} ${wh.name}`}
            disabled={!canMutate}
            onClick={() => setWebhooks((prev) => prev.filter((item) => item.id !== wh.id))}
          />
        </div>
      ),
    },
  ];

  const allFailed = Boolean(testError) || (testResults !== null && testResults.length > 0 && testResults.every((r) => !r.ok));
  const partialFailed = !allFailed && (testResponseOk === false || (testResults?.some((r) => !r.ok) ?? false));

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'alerts.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <StatusBadge variant={firingCount > 0 ? 'danger' : 'ok'} dot pulse={firingCount > 0}>
              {firingCount} {translate(lang, 'status.firing')}
            </StatusBadge>
          </>
        }
      />

      {!canMutate && <Notice tone="info">{translate(lang, 'policy.viewerBanner')}</Notice>}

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
        <Notice tone={policyFeedback.kind === 'ok' ? 'ok' : 'danger'} onDismiss={() => setPolicyFeedback(null)} dismissLabel={closeLabel}>
          <span className="font-mono-tabular">{policyFeedback.text}</span>
        </Notice>
      )}

      <StatStrip
        items={[
          {
            label: translate(lang, 'alerts.statFiring'),
            value: firingCount.toLocaleString(),
            tone: firingCount > 0 ? 'danger' : 'ok',
            sub: `${unackedFiring} ${translate(lang, 'alerts.statUnacked')}`,
          },
          { label: translate(lang, 'alerts.statLoaded'), value: events.length.toLocaleString(), sub: `${filteredEvents.length.toLocaleString()} ${translate(lang, 'audit.statShown')}` },
          {
            label: translate(lang, 'alerts.statWebhooks'),
            value: webhooks.length.toLocaleString(),
            tone: webhooks.length === 0 ? 'warn' : 'default',
            sub: `${webhooksOn} ${translate(lang, 'alerts.statWebhooksOn')}`,
          },
          {
            label: translate(lang, 'alerts.statRules'),
            value: <span className="text-lead">{translate(lang, rules.enabled ? 'alerts.rulesOn' : 'alerts.rulesOff')}</span>,
            tone: rules.enabled ? 'ok' : 'warn',
            sub: `${translate(lang, 'alerts.statCooldown')} ${rules.cooldown_seconds}s`,
          },
        ]}
      />

      <Segmented
        ariaLabel={translate(lang, 'alerts.title')}
        options={[
          { value: 'events', label: translate(lang, 'alerts.tabEvents') },
          { value: 'rules', label: translate(lang, 'alerts.tabRules') },
          { value: 'webhooks', label: translate(lang, 'alerts.tabWebhooks') },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'events' && (
        <div className="space-y-4">
          {unreachable.length > 0 && (
            <Notice tone="warn">
              {translate(lang, 'overview.unreachableTitle')}: {unreachable.map((u) => `${u.name || u.node_id} (${u.error})`).join('; ')}
            </Notice>
          )}
          {ackFeedback && (
            <Notice tone="ok" onDismiss={() => setAckFeedback(null)} dismissLabel={closeLabel}>
              <span className="font-mono-tabular">{ackFeedback}</span>
            </Notice>
          )}
          {eventsError && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{eventsError}</span>
            </Notice>
          )}

          <Panel
            flush
            title={translate(lang, 'alerts.tabEvents')}
            actions={
              <Button variant="secondary" size="sm" icon={RefreshCw} loading={eventsLoading} onClick={() => void loadEvents()}>
                {translate(lang, 'shell.refresh')}
              </Button>
            }
          >
            <div className="flex flex-wrap items-center gap-3 border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div className="min-w-56 flex-1">
                <TextInput
                  type="text"
                  aria-label={translate(lang, 'alerts.searchPlaceholder')}
                  value={eventSearch}
                  onChange={(e) => setEventSearch(e.target.value)}
                  placeholder={translate(lang, 'alerts.searchPlaceholder')}
                />
              </div>
              <div className="w-40">
                <Select aria-label="Filter status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}>
                  <option value="">{translate(lang, 'alerts.filterStatusAll')}</option>
                  <option value="firing">{translate(lang, 'status.firing')}</option>
                  <option value="resolved">{translate(lang, 'status.resolved')}</option>
                  <option value="acked">{translate(lang, 'status.acked')}</option>
                </Select>
              </div>
              <div className="w-40">
                <Select aria-label="Filter severity" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                  <option value="all">{translate(lang, 'alerts.filterSeverityAll')}</option>
                  <option value="critical">critical</option>
                  <option value="warning">warning</option>
                  <option value="info">info</option>
                </Select>
              </div>
              <div className="w-24">
                <Select aria-label="Alert row limit" value={eventsLimit} onChange={(e) => setEventsLimit(Number(e.target.value))}>
                  {[50, 100, 250, 500].map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </Select>
              </div>
            </div>
            <DataTable
              caption={translate(lang, 'alerts.tabEvents')}
              columns={eventColumns}
              rows={filteredEvents}
              rowKey={(ev) => `${ev.source_node_id}-${ev.id}`}
              loading={eventsLoading && events.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'alerts.emptyEvents'), hint: translate(lang, 'alerts.emptyEventsHint') }}
            />
          </Panel>
        </div>
      )}

      {tab === 'rules' && (
        <form onSubmit={(e) => void handleSaveRules(e)}>
          <Panel
            title={translate(lang, 'alerts.ruleMatrixTitle')}
            description={
              <span className="font-mono-tabular">
                {translate(lang, 'policy.policyVersion')} v{rulesVersion}
                {rulesUpdatedBy && rulesUpdatedBy.length <= 32 ? ` · ${rulesUpdatedBy}` : ''}
              </span>
            }
            actions={
              <>
                <Button variant="quiet" size="sm" icon={RotateCcw} disabled={!canMutate} onClick={() => setRules({ ...DEFAULT_ALERT_RULES })}>
                  {translate(lang, 'alerts.resetDefaults')}
                </Button>
                <Button type="submit" size="sm" icon={Save} loading={savingRules} disabled={!canMutate}>
                  {translate(lang, savingRules ? 'policy.saving' : 'alerts.saveRules')}
                </Button>
              </>
            }
          >
            <div className="space-y-5">
              <div className="flex flex-wrap items-end gap-x-8 gap-y-4">
                <label className="inline-flex cursor-pointer items-center gap-2.5 text-body">
                  <input
                    type="checkbox"
                    disabled={!canMutate}
                    checked={rules.enabled}
                    onChange={(e) => setRules((prev) => ({ ...prev, enabled: e.target.checked }))}
                    className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'alerts.rulesEnabled')}</span>
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2.5 text-body">
                  <input
                    type="checkbox"
                    disabled={!canMutate}
                    checked={rules.notify_on_resolved}
                    onChange={(e) => setRules((prev) => ({ ...prev, notify_on_resolved: e.target.checked }))}
                    className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'alerts.notifyOnResolved')}</span>
                </label>
                <div className="w-48">
                  <Field label={translate(lang, 'alerts.cooldownSeconds')} htmlFor="ar-cooldown">
                    <TextInput id="ar-cooldown" type="number" min={1} disabled={!canMutate} value={rules.cooldown_seconds} onChange={setNum('cooldown_seconds')} />
                  </Field>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <RuleCard code="peer_offline" severity="critical" title={translate(lang, 'alerts.rulePeerOffline')} desc={translate(lang, 'alerts.rulePeerOfflineDesc')}>
                  <Field label={translate(lang, 'alerts.rulePeerOfflineThreshold')} htmlFor="ar-peer">
                    <TextInput id="ar-peer" type="number" min={1} disabled={!canMutate} value={rules.peer_offline_seconds} onChange={setNum('peer_offline_seconds')} />
                  </Field>
                </RuleCard>
                <RuleCard code="edge_down" severity="critical" title={translate(lang, 'alerts.ruleEdgeDown')} desc={translate(lang, 'alerts.ruleEdgeDownDesc')} />
                <RuleCard code="unbound_down" severity="critical" title={translate(lang, 'alerts.ruleUnboundDown')} desc={translate(lang, 'alerts.ruleUnboundDownDesc')} />
                <RuleCard code="rpz_sync_failed" severity="critical" title={translate(lang, 'alerts.ruleRpzFailed')} desc={translate(lang, 'alerts.ruleRpzFailedDesc')} />
                <RuleCard code="rpz_stale" severity="warning" title={translate(lang, 'alerts.ruleRpzStale')} desc={translate(lang, 'alerts.ruleRpzStaleDesc')}>
                  <Field label={translate(lang, 'alerts.ruleRpzStaleThreshold')} htmlFor="ar-stale">
                    <TextInput id="ar-stale" type="number" min={60} disabled={!canMutate} value={rules.komdigi_stale_seconds} onChange={setNum('komdigi_stale_seconds')} />
                  </Field>
                </RuleCard>
                <RuleCard code="servfail_spike" severity="warning" title={translate(lang, 'alerts.ruleServfailSpike')} desc={translate(lang, 'alerts.ruleServfailSpikeDesc')}>
                  <Field label={translate(lang, 'alerts.ruleServfailThreshold')} htmlFor="ar-servfail">
                    <TextInput id="ar-servfail" type="number" min={1} disabled={!canMutate} value={rules.servfail_spike_threshold} onChange={setNum('servfail_spike_threshold')} />
                  </Field>
                </RuleCard>
                <RuleCard code="rrl_drop_spike" severity="warning" title={translate(lang, 'alerts.ruleRrlSpike')} desc={translate(lang, 'alerts.ruleRrlSpikeDesc')}>
                  <Field label={translate(lang, 'alerts.ruleRrlThreshold')} htmlFor="ar-rrl">
                    <TextInput id="ar-rrl" type="number" min={1} disabled={!canMutate} value={rules.rrl_drop_spike_threshold} onChange={setNum('rrl_drop_spike_threshold')} />
                  </Field>
                </RuleCard>
                <RuleCard code="disk_high" severity="critical" title={translate(lang, 'alerts.ruleDiskHigh')} desc={translate(lang, 'alerts.ruleDiskHighDesc')}>
                  <Field label={translate(lang, 'alerts.ruleDiskThreshold')} htmlFor="ar-disk">
                    <TextInput id="ar-disk" type="number" min={1} max={100} step="0.5" disabled={!canMutate} value={rules.disk_high_pct} onChange={setNum('disk_high_pct')} />
                  </Field>
                </RuleCard>
              </div>
            </div>
          </Panel>
        </form>
      )}

      {tab === 'webhooks' && (
        <div className="space-y-4">
          {(testResults || testError) && (
            <Notice
              tone={allFailed ? 'danger' : partialFailed ? 'warn' : 'ok'}
              title={translate(lang, 'alerts.testResultsTitle')}
              onDismiss={() => {
                setTestResults(null);
                setTestResponseOk(null);
                setTestError(null);
              }}
              dismissLabel={closeLabel}
            >
              {testError && <div className="font-mono-tabular">{testError}</div>}
              {testResults && (
                <div className="space-y-2 font-mono-tabular text-label">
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
            </Notice>
          )}

          <Panel
            flush
            title={translate(lang, 'alerts.webhooksTitle')}
            description={
              <span className="font-mono-tabular">
                {translate(lang, 'policy.policyVersion')} v{webhooksVersion}
                {webhooksUpdatedBy && webhooksUpdatedBy.length <= 32 ? ` · ${webhooksUpdatedBy}` : ''}
              </span>
            }
            actions={
              <>
                <Button variant="quiet" size="sm" icon={Send} disabled={!canMutate || testingTargetId !== null} onClick={() => void handleTestWebhook()}>
                  {translate(lang, 'alerts.testAllBtn')}
                </Button>
                <Button variant="secondary" size="sm" icon={Plus} disabled={!canMutate} onClick={openNewWebhookModal}>
                  {translate(lang, 'alerts.addWebhookBtn')}
                </Button>
                <Button size="sm" icon={Save} loading={savingWebhooks} disabled={!canMutate} onClick={() => void handleSaveWebhooks()}>
                  {translate(lang, savingWebhooks ? 'policy.saving' : 'alerts.saveWebhooks')}
                </Button>
              </>
            }
          >
            <DataTable
              caption={translate(lang, 'alerts.webhooksTitle')}
              columns={webhookColumns}
              rows={webhooks}
              rowKey={(wh) => wh.id}
              empty={{ title: translate(lang, 'alerts.noWebhooks') }}
            />
          </Panel>
        </div>
      )}

      {editingWebhook && (
        <Modal
          size="md"
          title={translate(lang, 'alerts.webhookModalTitle')}
          closeLabel={closeLabel}
          onClose={() => setEditingWebhook(null)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setEditingWebhook(null)}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button type="submit" form="webhook-form">
                {translate(lang, 'common.save')}
              </Button>
            </>
          }
        >
          <form id="webhook-form" onSubmit={handleApplyWebhookModal} className="space-y-4">
            {whError && (
              <Notice tone="danger">
                <span className="font-mono-tabular">{whError}</span>
              </Notice>
            )}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Field label={`${translate(lang, 'alerts.webhookName')} *`} htmlFor="wh-name">
                <TextInput id="wh-name" type="text" value={editingWebhook.name} onChange={(e) => setEditingWebhook({ ...editingWebhook, name: e.target.value })} placeholder="NOC Alerting" />
              </Field>
              <Field label={translate(lang, 'alerts.webhookType')} htmlFor="wh-type">
                <Select id="wh-type" value={editingWebhook.type} onChange={(e) => setEditingWebhook({ ...editingWebhook, type: e.target.value as WebhookType })}>
                  <option value="generic_json">generic_json</option>
                  <option value="discord">discord</option>
                  <option value="telegram">telegram</option>
                  <option value="slack">slack</option>
                </Select>
              </Field>
            </div>
            <Field label={`${translate(lang, 'alerts.webhookUrl')} *`} htmlFor="wh-url" hint={translate(lang, 'alerts.webhookUrlHint')}>
              <TextInput
                id="wh-url"
                type="url"
                value={editingWebhook.url}
                onChange={(e) => setEditingWebhook({ ...editingWebhook, url: e.target.value })}
                placeholder={editingWebhook.type === 'telegram' ? 'https://api.telegram.org/bot<TOKEN>/sendMessage' : 'https://hooks.example.com/...'}
              />
            </Field>
            {editingWebhook.type === 'telegram' && (
              <Field label={`${translate(lang, 'alerts.webhookTelegramChatId')} *`} htmlFor="wh-chat">
                <TextInput id="wh-chat" type="text" value={editingWebhook.telegram_chat_id ?? ''} onChange={(e) => setEditingWebhook({ ...editingWebhook, telegram_chat_id: e.target.value })} placeholder="-1001234567890" />
              </Field>
            )}
            <div className="grid grid-cols-1 items-end gap-4 md:grid-cols-2">
              <Field label={translate(lang, 'alerts.webhookMinSeverity')} htmlFor="wh-sev">
                <Select id="wh-sev" value={editingWebhook.min_severity} onChange={(e) => setEditingWebhook({ ...editingWebhook, min_severity: e.target.value })}>
                  <option value="info">info</option>
                  <option value="warning">warning</option>
                  <option value="critical">critical</option>
                </Select>
              </Field>
              <label className="inline-flex cursor-pointer items-center gap-2.5 pb-2 text-body">
                <input
                  type="checkbox"
                  checked={editingWebhook.enabled}
                  onChange={(e) => setEditingWebhook({ ...editingWebhook, enabled: e.target.checked })}
                  className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                />
                <span>{translate(lang, 'alerts.webhookEnabled')}</span>
              </label>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
