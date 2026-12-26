import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Download,
  HeartPulse,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldBan,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import type {
  AuthMeResponse,
  ClusterBackupBundle,
  ClusterBackupRestoreItem,
  ClusterBackupRestoreResponse,
  ClusterOverview,
  ClusterPolicy,
  CustomBlockRuleSpec,
  HealthzResponse,
  NodeTLSStatus,
  Peer,
  PolicySimulateResponse,
  TelemetryConfig,
  TelemetrySamplingMode,
} from '../lib/types';
import { PeerTimeoutPanel } from '../components/PeerTimeoutPanel';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge, type BadgeVariant } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, Select, TextArea, TextInput } from '../components/ui/Field';
import { HelpTip } from '../components/HelpTip';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';

type SettingsTab = 'simulator' | 'telemetry' | 'backup' | 'monitoring' | 'tls' | 'cluster';

const DEFAULT_TELEMETRY: TelemetryConfig = {
  mode: 'adaptive',
  raw_max_per_sec: 250,
  raw_retention_hours: 24,
  metrics_raw_hours: 24,
  rollup_retention_days: 30,
  max_db_bytes: 2 * 1024 * 1024 * 1024,
};

interface SettingsToolsProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId, nodeId?: string) => void;
  onRefreshCluster: () => Promise<void>;
}

function decisionBadgeVariant(decision: string): BadgeVariant {
  switch (decision) {
    case 'allow':
      return 'ok';
    case 'override':
    case 'reverse_auth':
      return 'info';
    case 'block':
    case 'refuse':
      return 'danger';
    default:
      return 'neutral';
  }
}

export function SettingsTools({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: SettingsToolsProps) {
  const canMutate = user.role === 'admin' || user.role === 'operator';
  const isAdmin = user.role === 'admin';

  const [tab, setTab] = useState<SettingsTab>('simulator');
  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);

  const nodeOptions = useMemo(() => {
    const map = new Map<string, { id: string; name: string; online: boolean }>();
    for (const p of peers) {
      map.set(p.node_id, { id: p.node_id, name: p.name || p.node_id, online: p.status === 'online' });
    }
    if (overview) {
      for (const n of overview.nodes) {
        map.set(n.node_id, { id: n.node_id, name: n.name || n.node_id, online: true });
      }
    }
    return Array.from(map.values()).filter((n) => n.online).sort((a, b) => a.name.localeCompare(b.name));
  }, [overview, peers]);

  // Simulator state
  const [simNodeId, setSimNodeId] = useState('');
  const [simDomain, setSimDomain] = useState('');
  const [simClientIP, setSimClientIP] = useState('10.10.10.10');
  const [simQType, setSimQType] = useState('A');
  const [simBusy, setSimBusy] = useState(false);
  const [simErr, setSimErr] = useState<string | null>(null);
  const [simRes, setSimRes] = useState<PolicySimulateResponse | null>(null);
  const [simQuickBusy, setSimQuickBusy] = useState(false);
  const [simQuickMsg, setSimQuickMsg] = useState<string | null>(null);

  // Telemetry config state
  const [telMode, setTelMode] = useState<TelemetrySamplingMode>('adaptive');
  const [telRate, setTelRate] = useState(250);
  const [telRawHours, setTelRawHours] = useState(24);
  const [telMetricsHours, setTelMetricsHours] = useState(24);
  const [telRollupDays, setTelRollupDays] = useState(30);
  const [telMaxMB, setTelMaxMB] = useState(2048);
  const [telSaving, setTelSaving] = useState(false);
  const [telErr, setTelErr] = useState<string | null>(null);
  const [telMsg, setTelMsg] = useState<string | null>(null);

  // Backup & Restore state
  const [bakText, setBakText] = useState('');
  const [bakPreview, setBakPreview] = useState<ClusterBackupRestoreResponse | null>(null);
  const [bakSelectedKeys, setBakSelectedKeys] = useState<Record<string, boolean>>({});
  const [bakBusy, setBakBusy] = useState(false);
  const [bakErr, setBakErr] = useState<string | null>(null);
  const [bakMsg, setBakMsg] = useState<string | null>(null);

  // Monitoring & Anycast state
  const [healthzRes, setHealthzRes] = useState<HealthzResponse | null>(null);
  const [healthzErr, setHealthzErr] = useState<string | null>(null);
  const [healthzBusy, setHealthzBusy] = useState(false);
  const [promNodeId, setPromNodeId] = useState('');
  const [promText, setPromText] = useState('');
  const [promErr, setPromErr] = useState<string | null>(null);
  const [promBusy, setPromBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Domain & TLS / Let's Encrypt state
  const [tlsNodeId, setTlsNodeId] = useState('');
  const [tlsStatus, setTlsStatus] = useState<NodeTLSStatus | null>(null);
  const [tlsLoading, setTlsLoading] = useState(false);
  const [tlsBusy, setTlsBusy] = useState(false);
  const [tlsErr, setTlsErr] = useState<string | null>(null);
  const [tlsMsg, setTlsMsg] = useState<string | null>(null);
  const [tlsDomain, setTlsDomain] = useState('');
  const [tlsEmail, setTlsEmail] = useState('');
  const [tlsStaging, setTlsStaging] = useState(false);
  const [tlsAutoRenew, setTlsAutoRenew] = useState(true);
  const [tlsDotEnabled, setTlsDotEnabled] = useState(true);
  const knownNodeIds = useMemo(() => {
    const ids = new Set<string>();
    for (const p of peers) {
      ids.add(p.node_id);
    }
    if (overview) {
      for (const n of overview.nodes) {
        ids.add(n.node_id);
      }
      for (const u of overview.unreachable) {
        ids.add(u.node_id);
      }
    }
    return ids;
  }, [overview, peers]);

  const [tlsCustomCert, setTlsCustomCert] = useState('');
  const [tlsCustomKey, setTlsCustomKey] = useState('');
  const tlsDirtyRef = useRef(false);
  const tlsLoadedNodeIdRef = useRef('');

  useEffect(() => {
    if (nodeOptions.length === 0) return;
    if (!simNodeId || !knownNodeIds.has(simNodeId)) {
      setSimNodeId(nodeOptions[0].id);
    }
    if (!promNodeId || !knownNodeIds.has(promNodeId)) {
      setPromNodeId(nodeOptions[0].id);
    }
    if (!tlsNodeId || !knownNodeIds.has(tlsNodeId)) {
      tlsDirtyRef.current = false;
      setTlsNodeId(nodeOptions[0].id);
    }
  }, [knownNodeIds, nodeOptions, promNodeId, simNodeId, tlsNodeId]);

  const loadPolicies = useCallback(async () => {
    try {
      const list = await api.listPolicies();
      setPolicies(list);
      const telPol = list.find((p) => p.key === 'telemetry_config');
      if (telPol) {
        const parsed = JSON.parse(telPol.payload_json) as Partial<TelemetryConfig>;
        setTelMode((parsed.mode as TelemetrySamplingMode) || DEFAULT_TELEMETRY.mode);
        setTelRate(parsed.raw_max_per_sec ?? DEFAULT_TELEMETRY.raw_max_per_sec);
        setTelRawHours(parsed.raw_retention_hours ?? DEFAULT_TELEMETRY.raw_retention_hours);
        setTelMetricsHours(parsed.metrics_raw_hours ?? DEFAULT_TELEMETRY.metrics_raw_hours);
        setTelRollupDays(parsed.rollup_retention_days ?? DEFAULT_TELEMETRY.rollup_retention_days);
        setTelMaxMB(Math.max(64, Math.round((parsed.max_db_bytes ?? DEFAULT_TELEMETRY.max_db_bytes) / (1024 * 1024))));
      }
    } catch {
      // keep current values on transient error
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const copyText = (id: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1600);
  };

  // Simulator handlers
  const handleRunSimulate = async (e: FormEvent) => {
    e.preventDefault();
    if (!simNodeId || !simDomain.trim() || !simClientIP.trim() || simBusy) return;
    setSimBusy(true);
    setSimErr(null);
    setSimQuickMsg(null);
    try {
      const res = await api.nodePolicySimulate(simNodeId, {
        domain: simDomain.trim(),
        client_ip: simClientIP.trim(),
        qtype: simQType,
      });
      setSimRes(res);
    } catch (err) {
      setSimErr(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleQuickPolicyAction = async (kind: 'whitelist' | 'block') => {
    if (!canMutate || !simRes || simQuickBusy) return;
    setSimQuickBusy(true);
    setSimErr(null);
    setSimQuickMsg(null);
    try {
      const dom = simRes.domain.toLowerCase();
      if (kind === 'whitelist') {
        const cur = policies.find((p) => p.key === 'whitelist');
        const list: string[] = cur ? JSON.parse(cur.payload_json) : [];
        if (!list.includes(dom)) {
          await api.putPolicy('whitelist', [...list, dom]);
        }
      } else {
        const cur = policies.find((p) => p.key === 'custom_blocklist');
        const list: CustomBlockRuleSpec[] = cur ? JSON.parse(cur.payload_json) : [];
        if (!list.some((r) => r.domain === dom)) {
          await api.putPolicy('custom_blocklist', [...list, { domain: dom, action: 'block_page_redirect' }]);
        }
      }
      await loadPolicies();
      await onRefreshCluster();
      const updated = await api.nodePolicySimulate(simNodeId, {
        domain: simRes.domain,
        client_ip: simRes.client_ip,
        qtype: simRes.qtype,
      });
      setSimRes(updated);
      setSimQuickMsg(translate(lang, 'settings.simQuickDone'));
    } catch (err) {
      setSimErr(err instanceof Error ? err.message : 'Failed to update policy');
    } finally {
      setSimQuickBusy(false);
    }
  };

  // Telemetry save handler
  const handleSaveTelemetry = async (e: FormEvent) => {
    e.preventDefault();
    if (!canMutate || telSaving) return;
    setTelSaving(true);
    setTelErr(null);
    setTelMsg(null);
    try {
      const payload: TelemetryConfig = {
        mode: telMode,
        raw_max_per_sec: Number(telRate) || 0,
        raw_retention_hours: Number(telRawHours) || 24,
        metrics_raw_hours: Number(telMetricsHours) || 24,
        rollup_retention_days: Number(telRollupDays) || 30,
        max_db_bytes: Math.max(64, Number(telMaxMB) || 2048) * 1024 * 1024,
      };
      await api.putPolicy('telemetry_config', payload);
      await loadPolicies();
      await onRefreshCluster();
      setTelMsg(translate(lang, 'settings.telSaved'));
    } catch (err) {
      setTelErr(err instanceof Error ? err.message : 'Failed to save telemetry_config');
    } finally {
      setTelSaving(false);
    }
  };

  // Backup handlers
  const handleDownloadBackup = async () => {
    if (!isAdmin || bakBusy) return;
    setBakBusy(true);
    setBakErr(null);
    try {
      const bundle = await api.clusterBackupExport();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `deka-dns-backup-${bundle.node_name || 'cluster'}-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setBakErr(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setBakBusy(false);
    }
  };

  const handleBackupFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const txt = await file.text();
      setBakText(txt);
      setBakPreview(null);
      setBakMsg(null);
      setBakErr(null);
    } catch (err) {
      setBakErr(err instanceof Error ? err.message : 'Failed to read file');
    }
  };

  const parseBackupPolicies = (): Record<string, unknown> => {
    const parsed = JSON.parse(bakText) as Partial<ClusterBackupBundle> | Record<string, unknown>;
    if (
      parsed &&
      typeof parsed === 'object' &&
      'policies' in parsed &&
      parsed.policies &&
      typeof parsed.policies === 'object'
    ) {
      return parsed.policies as Record<string, unknown>;
    }
    return parsed as Record<string, unknown>;
  };

  const handleDryRunRestore = async () => {
    if (!isAdmin || bakBusy) return;
    setBakBusy(true);
    setBakErr(null);
    setBakMsg(null);
    try {
      const polMap = parseBackupPolicies();
      const res = await api.clusterBackupRestore({ dry_run: true, policies: polMap });
      setBakPreview(res);
      const sel: Record<string, boolean> = {};
      for (const it of res.items) {
        sel[it.key] = it.status !== 'unchanged';
      }
      setBakSelectedKeys(sel);
    } catch (err) {
      setBakErr(err instanceof Error ? err.message : 'Dry-run restore failed');
    } finally {
      setBakBusy(false);
    }
  };

  const handleApplyRestore = async () => {
    if (!isAdmin || !bakPreview || bakBusy) return;
    const keys = bakPreview.items.filter((i) => bakSelectedKeys[i.key]).map((i) => i.key);
    if (keys.length === 0) return;
    setBakBusy(true);
    setBakErr(null);
    setBakMsg(null);
    try {
      const polMap = parseBackupPolicies();
      const res = await api.clusterBackupRestore({ dry_run: false, keys, policies: polMap });
      setBakPreview(res);
      await loadPolicies();
      await onRefreshCluster();
      setBakMsg(translate(lang, 'settings.bakSuccess'));
    } catch (err) {
      setBakErr(err instanceof Error ? err.message : 'Restore failed');
    } finally {
      setBakBusy(false);
    }
  };

  // Monitoring handlers
  const handleProbeHealthz = useCallback(async () => {
    setHealthzBusy(true);
    setHealthzErr(null);
    try {
      const res = await api.healthz();
      setHealthzRes(res);
    } catch (err) {
      setHealthzErr(err instanceof Error ? err.message : 'Health probe failed');
    } finally {
      setHealthzBusy(false);
    }
  }, []);

  const handleLoadProm = async () => {
    if (!promNodeId || promBusy) return;
    setPromBusy(true);
    setPromErr(null);
    try {
      const txt = await api.nodeMetricsPrometheus(promNodeId);
      setPromText(txt);
    } catch (err) {
      setPromErr(err instanceof Error ? err.message : 'Failed to fetch Prometheus metrics');
    } finally {
      setPromBusy(false);
    }
  };

  useEffect(() => {
    if (tab === 'monitoring' && !healthzRes) {
      void handleProbeHealthz();
    }
  }, [tab, healthzRes, handleProbeHealthz]);

  const applyTlsStatusToForm = (st: NodeTLSStatus, resetDirty = true) => {
    setTlsStatus(st);
    setTlsDomain(st.domain || '');
    setTlsEmail(st.acme_email || '');
    setTlsStaging(Boolean(st.acme_staging));
    setTlsAutoRenew(Boolean(st.auto_renew));
    setTlsDotEnabled(Boolean(st.dot_enabled));
    if (resetDirty) {
      tlsDirtyRef.current = false;
    }
  };

  const loadTlsStatus = useCallback(async (targetNodeId: string, forceApplyForm = false) => {
    if (!targetNodeId) return;
    setTlsLoading(true);
    setTlsErr(null);
    try {
      const st = await api.nodeTLSStatus(targetNodeId);
      setTlsStatus(st);
      if (forceApplyForm || tlsLoadedNodeIdRef.current !== targetNodeId || !tlsDirtyRef.current) {
        applyTlsStatusToForm(st, true);
        tlsLoadedNodeIdRef.current = targetNodeId;
      }
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : 'Failed to load TLS status');
    } finally {
      setTlsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'tls' && tlsNodeId) {
      void loadTlsStatus(tlsNodeId);
    }
  }, [tab, tlsNodeId, loadTlsStatus]);

  const handleSaveTlsConfig = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !tlsNodeId || tlsBusy) return;
    setTlsBusy(true);
    setTlsErr(null);
    setTlsMsg(null);
    try {
      const st = await api.nodeUpdateTLSConfig(tlsNodeId, {
        domain: tlsDomain.trim(),
        acme_email: tlsEmail.trim(),
        acme_staging: tlsStaging,
        auto_renew: tlsAutoRenew,
        dot_enabled: tlsDotEnabled,
      });
      applyTlsStatusToForm(st);
      setTlsMsg(translate(lang, 'settings.tlsConfigSaved'));
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : 'Failed to save TLS config');
    } finally {
      setTlsBusy(false);
    }
  };

  const handleIssueLetsEncrypt = async () => {
    if (!isAdmin || !tlsNodeId || tlsBusy) return;
    setTlsBusy(true);
    setTlsErr(null);
    setTlsMsg(null);
    try {
      const st = await api.nodeIssueLetsEncrypt(tlsNodeId, {
        domain: tlsDomain.trim(),
        email: tlsEmail.trim(),
        staging: tlsStaging,
      });
      applyTlsStatusToForm(st);
      setTlsMsg(translate(lang, 'settings.tlsIssuedOk'));
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : "Let's Encrypt issuance failed");
    } finally {
      setTlsBusy(false);
    }
  };

  const handlePickPemFile = async (e: ChangeEvent<HTMLInputElement>, target: 'cert' | 'key') => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const txt = await file.text();
      if (target === 'cert') setTlsCustomCert(txt);
      else setTlsCustomKey(txt);
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : 'Failed to read PEM file');
    }
  };

  const handleUploadCustomCert = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !tlsNodeId || tlsBusy) return;
    setTlsBusy(true);
    setTlsErr(null);
    setTlsMsg(null);
    try {
      const st = await api.nodeUploadCustomTLS(tlsNodeId, {
        domain: tlsDomain.trim(),
        cert_pem: tlsCustomCert,
        key_pem: tlsCustomKey,
      });
      applyTlsStatusToForm(st);
      setTlsCustomKey('');
      setTlsMsg(translate(lang, 'settings.tlsUploadedOk'));
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : 'Custom certificate upload failed');
    } finally {
      setTlsBusy(false);
    }
  };

  const handleResetSelfSigned = async () => {
    if (!isAdmin || !tlsNodeId || tlsBusy) return;
    setTlsBusy(true);
    setTlsErr(null);
    setTlsMsg(null);
    try {
      const st = await api.nodeResetSelfSignedTLS(tlsNodeId);
      applyTlsStatusToForm(st);
      setTlsMsg(translate(lang, 'settings.tlsResetOk'));
    } catch (err) {
      setTlsErr(err instanceof Error ? err.message : 'Reset to self-signed failed');
    } finally {
      setTlsBusy(false);
    }
  };

  const backupColumns: Column<ClusterBackupRestoreItem>[] = [
    {
      key: 'select',
      header: '',
      render: (row) => (
        <input
          type="checkbox"
          checked={Boolean(bakSelectedKeys[row.key])}
          disabled={row.status === 'unchanged' || !bakPreview?.dry_run}
          onChange={(e) => setBakSelectedKeys((prev) => ({ ...prev, [row.key]: e.target.checked }))}
          className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
        />
      ),
    },
    { key: 'key', header: translate(lang, 'settings.bakKey'), mono: true, render: (row) => row.key },
    {
      key: 'status',
      header: translate(lang, 'settings.bakStatus'),
      render: (row) => (
        <StatusBadge
          variant={row.status === 'create' ? 'info' : row.status === 'update' ? 'warn' : 'neutral'}
          dot
        >
          {row.status}
        </StatusBadge>
      ),
    },
    {
      key: 'versions',
      header: translate(lang, 'settings.bakVersions'),
      mono: true,
      render: (row) => `${row.old_version ?? 0} → ${row.new_version ?? 0}`,
    },
  ];

  const promSnippet = `scrape_configs:
  - job_name: 'deka-dns'
    scheme: https
    tls_config:
      insecure_skip_verify: true
    metrics_path: /api/v1/local/metrics/prometheus
    authorization:
      type: Bearer
      credentials: <ADMIN_OR_VIEWER_API_TOKEN>
    static_configs:
      - targets: ['${window.location.host}']`;

  const anycastScript = `#!/bin/bash
set -euo pipefail
curl -fsSk https://127.0.0.1:8443/healthz >/dev/null
dig @127.0.0.1 +short +time=2 +tries=1 cloudflare.com A | grep -qE '^[0-9]+\\.'`;

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'settings.pageDesc')}
        actions={
          <Segmented
            ariaLabel="Settings sections"
            options={[
              { value: 'simulator', label: translate(lang, 'settings.tabSimulator') },
              { value: 'telemetry', label: translate(lang, 'settings.tabTelemetry') },
              { value: 'backup', label: translate(lang, 'settings.tabBackup') },
              { value: 'monitoring', label: translate(lang, 'settings.tabMonitoring') },
              { value: 'tls', label: translate(lang, 'settings.tabTls') },
              { value: 'cluster', label: translate(lang, 'settings.tabCluster') },
            ]}
            value={tab}
            onChange={(v) => setTab(v as SettingsTab)}
          />
        }
      />

      <PendingSyncNotice
        lang={lang}
        canMutate={canMutate}
        overview={overview}
        peers={peers}
        onNavigate={onNavigate}
        onRefreshCluster={onRefreshCluster}
      />

      {tab === 'simulator' && (
        <div className="space-y-5">
          <Panel title={translate(lang, 'settings.simTitle')}>
            <form onSubmit={handleRunSimulate} className="space-y-4">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
                <div className="md:col-span-3">
                  <Field label={translate(lang, 'settings.simNode')} htmlFor="sim-node" lang={lang} help={translate(lang, 'help.simNode')}>
                    <Select id="sim-node" value={simNodeId} onChange={(e) => setSimNodeId(e.target.value)}>
                      {nodeOptions.map((n) => (
                        <option key={n.id} value={n.id}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>
                <div className="md:col-span-4">
                  <Field label={translate(lang, 'settings.simDomain')} htmlFor="sim-domain" lang={lang}>
                    <TextInput
                      id="sim-domain"
                      type="text"
                      value={simDomain}
                      onChange={(e) => setSimDomain(e.target.value)}
                      placeholder="e.g. reddit.com or 169.196.180.103.in-addr.arpa"
                    />
                  </Field>
                </div>
                <div className="md:col-span-3">
                  <Field label={translate(lang, 'settings.simClientIp')} htmlFor="sim-ip" lang={lang} help={translate(lang, 'help.simClientIp')}>
                    <TextInput
                      id="sim-ip"
                      type="text"
                      value={simClientIP}
                      onChange={(e) => setSimClientIP(e.target.value)}
                      placeholder="10.10.10.10"
                    />
                  </Field>
                </div>
                <div className="md:col-span-2">
                  <Field label={translate(lang, 'settings.simQType')} htmlFor="sim-qtype" lang={lang}>
                    <Select id="sim-qtype" value={simQType} onChange={(e) => setSimQType(e.target.value)}>
                      {['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX', 'HTTPS'].map((qt) => (
                        <option key={qt} value={qt}>
                          {qt}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" icon={Play} loading={simBusy} disabled={!simNodeId || !simDomain.trim()}>
                  {translate(lang, simBusy ? 'settings.simRunning' : 'settings.simRun')}
                </Button>
              </div>
            </form>
          </Panel>

          {simErr && <Notice tone="danger">{simErr}</Notice>}
          {simQuickMsg && <Notice tone="ok">{simQuickMsg}</Notice>}

          {simRes && (
            <Panel
              title={`${simRes.domain} (${simRes.qtype}) · ${simRes.client_ip}`}
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge variant={decisionBadgeVariant(simRes.decision)} dot>
                    {simRes.decision.toUpperCase()}
                    {simRes.action ? ` · ${simRes.action}` : ''}
                  </StatusBadge>
                  {canMutate && simRes.decision !== 'refuse' && simRes.decision !== 'reverse_auth' && (
                    <>
                      <Button
                        size="sm"
                        variant="quiet"
                        icon={ShieldCheck}
                        loading={simQuickBusy}
                        onClick={() => void handleQuickPolicyAction('whitelist')}
                      >
                        {translate(lang, 'settings.simQuickWhitelist')}
                      </Button>
                      <Button
                        size="sm"
                        variant="quiet"
                        icon={ShieldBan}
                        loading={simQuickBusy}
                        onClick={() => void handleQuickPolicyAction('block')}
                      >
                        {translate(lang, 'settings.simQuickBlock')}
                      </Button>
                    </>
                  )}
                </div>
              }
            >
              <div className="mb-4 grid grid-cols-1 gap-3 text-label md:grid-cols-3">
                <div className="rounded-ctl border p-3" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  <div style={{ color: 'var(--text-muted)' }}>{translate(lang, 'settings.simSource')}</div>
                  <div className="mt-1 font-mono-tabular font-semibold">{simRes.matched_source || '-'}</div>
                </div>
                <div className="rounded-ctl border p-3" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  <div style={{ color: 'var(--text-muted)' }}>{translate(lang, 'settings.simRule')}</div>
                  <div className="mt-1 font-mono-tabular font-semibold">{simRes.matched_rule || '-'}</div>
                </div>
                <div className="rounded-ctl border p-3" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  <div style={{ color: 'var(--text-muted)' }}>{translate(lang, 'settings.simSubnet')}</div>
                  <div className="mt-1 font-mono-tabular font-semibold">
                    {simRes.matched_subnet ? `${simRes.matched_subnet} (${simRes.subnet_group || '-'})` : '-'}
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'settings.simTrace')}
                </div>
                {simRes.trace.map((st, idx) => (
                  <div
                    key={`${st.step}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-ctl border px-3.5 py-2.5 text-label"
                    style={{ borderColor: 'var(--divider-soft)', backgroundColor: 'var(--bg-surface-2)' }}
                  >
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                        {idx + 1}.
                      </span>
                      <span className="font-mono-tabular font-semibold">{st.step}</span>
                      <span style={{ color: 'var(--text-secondary)' }}>{st.detail}</span>
                    </div>
                    <StatusBadge variant={st.matched ? 'info' : 'neutral'}>
                      {st.matched ? 'MATCH' : 'skip'}
                    </StatusBadge>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      )}

      {tab === 'telemetry' && (
        <Panel title={translate(lang, 'settings.telTitle')}>
          <form onSubmit={handleSaveTelemetry} className="space-y-4">
            {telErr && <Notice tone="danger">{telErr}</Notice>}
            {telMsg && <Notice tone="ok">{telMsg}</Notice>}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <Field label={translate(lang, 'settings.telMode')} htmlFor="tel-mode" lang={lang} help={translate(lang, 'help.telMode')}>
                <Select id="tel-mode" disabled={!canMutate} value={telMode} onChange={(e) => setTelMode(e.target.value as TelemetrySamplingMode)}>
                  <option value="adaptive">adaptive</option>
                  <option value="full">full</option>
                  <option value="rollups_only">rollups_only</option>
                </Select>
              </Field>
              <Field label={translate(lang, 'settings.telRawRate')} htmlFor="tel-rate" lang={lang}>
                <TextInput id="tel-rate" type="number" min={0} disabled={!canMutate} value={telRate} onChange={(e) => setTelRate(Number(e.target.value) || 0)} />
              </Field>
              <Field label={translate(lang, 'settings.telMaxDbMB')} htmlFor="tel-db" lang={lang} help={translate(lang, 'help.telMaxDb')}>
                <TextInput id="tel-db" type="number" min={64} disabled={!canMutate} value={telMaxMB} onChange={(e) => setTelMaxMB(Number(e.target.value) || 2048)} />
              </Field>
              <Field label={translate(lang, 'settings.telRawHours')} htmlFor="tel-raw-h" lang={lang}>
                <TextInput id="tel-raw-h" type="number" min={1} max={168} disabled={!canMutate} value={telRawHours} onChange={(e) => setTelRawHours(Number(e.target.value) || 24)} />
              </Field>
              <Field label={translate(lang, 'settings.telMetricsHours')} htmlFor="tel-met-h" lang={lang}>
                <TextInput id="tel-met-h" type="number" min={1} disabled={!canMutate} value={telMetricsHours} onChange={(e) => setTelMetricsHours(Number(e.target.value) || 24)} />
              </Field>
              <Field label={translate(lang, 'settings.telRollupDays')} htmlFor="tel-roll-d" lang={lang}>
                <TextInput id="tel-roll-d" type="number" min={1} disabled={!canMutate} value={telRollupDays} onChange={(e) => setTelRollupDays(Number(e.target.value) || 30)} />
              </Field>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {canMutate && (
                <Button type="submit" icon={Save} loading={telSaving}>
                  {translate(lang, 'settings.telSave')}
                </Button>
              )}
              <Button size="sm" variant="quiet" disabled={!canMutate} onClick={() => setTelMaxMB(1024)}>1 GB</Button>
              <Button size="sm" variant="quiet" disabled={!canMutate} onClick={() => setTelMaxMB(2048)}>2 GB</Button>
              <Button size="sm" variant="quiet" disabled={!canMutate} onClick={() => setTelMaxMB(5120)}>5 GB</Button>
              <Button size="sm" variant="quiet" disabled={!canMutate} onClick={() => setTelMaxMB(10240)}>10 GB</Button>
            </div>
          </form>
        </Panel>
      )}

      {tab === 'backup' && (
        <div className="space-y-5">
          {!isAdmin ? (
            <Notice tone="warn">{translate(lang, 'settings.bakAdminOnly')}</Notice>
          ) : (
            <>
              <Panel
                title={translate(lang, 'settings.bakExportTitle')}
                actions={
                  <Button icon={Download} loading={bakBusy} onClick={() => void handleDownloadBackup()}>
                    {translate(lang, 'settings.bakDownload')}
                  </Button>
                }
              >
                <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'settings.bakExportDesc')}
                </p>
              </Panel>

              <Panel
                title={translate(lang, 'settings.bakRestoreTitle')}
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="apple-pressable inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
                      <Upload className="h-4 w-4" aria-hidden="true" />
                      <span>{translate(lang, 'settings.bakUpload')}</span>
                      <input type="file" accept=".json" onChange={(e) => void handleBackupFileUpload(e)} className="hidden" />
                    </label>
                    <Button variant="secondary" icon={Activity} loading={bakBusy} disabled={!bakText.trim()} onClick={() => void handleDryRunRestore()}>
                      {translate(lang, 'settings.bakPreviewBtn')}
                    </Button>
                    {bakPreview?.dry_run && (
                      <Button icon={CheckCircle2} loading={bakBusy} onClick={() => void handleApplyRestore()}>
                        {translate(lang, 'settings.bakApplyBtn')}
                      </Button>
                    )}
                  </div>
                }
              >
                <div className="space-y-4">
                  <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'settings.bakRestoreDesc')}
                  </p>
                  {bakErr && <Notice tone="danger">{bakErr}</Notice>}
                  {bakMsg && <Notice tone="ok">{bakMsg}</Notice>}
                  <Field label={translate(lang, 'settings.bakPaste')} htmlFor="bak-json" lang={lang} help={translate(lang, 'help.bakRestore')}>
                    <TextArea
                      id="bak-json"
                      rows={8}
                      value={bakText}
                      onChange={(e) => {
                        setBakText(e.target.value);
                        setBakPreview(null);
                      }}
                      placeholder='{"format":"deka-dns-backup-v1","policies":{...}}'
                    />
                  </Field>

                  {bakPreview && (
                    <DataTable
                      lang={lang}
                      caption={translate(lang, 'settings.bakRestoreTitle')}
                      columns={backupColumns}
                      rows={bakPreview.items}
                      rowKey={(r) => r.key}
                    />
                  )}
                </div>
              </Panel>
            </>
          )}
        </div>
      )}

      {tab === 'monitoring' && (
        <div className="space-y-5">
          <Panel
            title={translate(lang, 'settings.monHealthTitle')}
            actions={
              <Button size="sm" variant="secondary" icon={RefreshCw} loading={healthzBusy} onClick={() => void handleProbeHealthz()}>
                {translate(lang, 'settings.monCheckBtn')}
              </Button>
            }
          >
            <div className="space-y-4">
              {healthzErr && <Notice tone="danger">{healthzErr}</Notice>}
              {healthzRes && (
                <div className="flex flex-wrap items-center gap-3">
                  <StatusBadge variant={healthzRes.ok ? 'ok' : 'danger'} dot>
                    <HeartPulse className="mr-1 inline h-3.5 w-3.5" />
                    /healthz: {healthzRes.ok ? 'OK (200)' : 'DEGRADED (503)'}
                  </StatusBadge>
                  <StatusBadge variant={healthzRes.edge_up ? 'ok' : 'danger'} dot>
                    deka-edge: {healthzRes.edge_up ? 'UP' : 'DOWN'}
                  </StatusBadge>
                  <StatusBadge variant={healthzRes.unbound_up ? 'ok' : 'danger'} dot>
                    unbound: {healthzRes.unbound_up ? 'UP' : 'DOWN'}
                  </StatusBadge>
                  <StatusBadge variant={healthzRes.policy_in_sync ? 'ok' : 'warn'} dot>
                    {healthzRes.policy_in_sync ? 'In Sync' : 'Pending Sync'}
                  </StatusBadge>
                  <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                    RPZ domains: {healthzRes.rpz_domain_count.toLocaleString()} · snapshot #{healthzRes.snapshot_version}
                  </span>
                </div>
              )}

              <div>
                <div className="mb-1.5 flex items-center justify-between text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  <span>{translate(lang, 'settings.monAnycastScript')}</span>
                  <Button size="sm" variant="quiet" icon={copiedId === 'anycast' ? Check : Copy} onClick={() => copyText('anycast', anycastScript)}>
                    {translate(lang, copiedId === 'anycast' ? 'settings.monCopied' : 'settings.monCopy')}
                  </Button>
                </div>
                <pre className="m-0 overflow-x-auto rounded-ctl border p-3 font-mono-tabular text-caption" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  {anycastScript}
                </pre>
              </div>
            </div>
          </Panel>

          <Panel
            title={translate(lang, 'settings.monPromTitle')}
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <div className="w-48">
                  <Select uiSize="sm" aria-label={translate(lang, 'common.node')} value={promNodeId} onChange={(e) => setPromNodeId(e.target.value)}>
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id}>{n.name}</option>
                    ))}
                  </Select>
                </div>
                <Button size="sm" variant="secondary" icon={RefreshCw} loading={promBusy} onClick={() => void handleLoadProm()}>
                  {translate(lang, 'settings.monLoadProm')}
                </Button>
              </div>
            }
          >
            <div className="space-y-4">
              {promErr && <Notice tone="danger">{promErr}</Notice>}
              <div>
                <div className="mb-1.5 flex items-center justify-between text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  <span>{translate(lang, 'settings.monScrapeConfig')}</span>
                  <Button size="sm" variant="quiet" icon={copiedId === 'prom' ? Check : Copy} onClick={() => copyText('prom', promSnippet)}>
                    {translate(lang, copiedId === 'prom' ? 'settings.monCopied' : 'settings.monCopy')}
                  </Button>
                </div>
                <pre className="m-0 overflow-x-auto rounded-ctl border p-3 font-mono-tabular text-caption" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  {promSnippet}
                </pre>
              </div>
              {promText && (
                <pre className="m-0 max-h-80 overflow-auto rounded-ctl border p-3 font-mono-tabular text-caption" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-inset)' }}>
                  {promText}
                </pre>
              )}
            </div>
          </Panel>
        </div>
      )}
      {tab === 'cluster' && (
        <PeerTimeoutPanel lang={lang} isAdmin={isAdmin} nodes={nodeOptions} onSaved={onRefreshCluster} />
      )}

      {tab === 'tls' && (
        <div className="space-y-5">
          {!isAdmin && <Notice tone="info">{translate(lang, 'settings.tlsAdminOnly')}</Notice>}
          {tlsErr && <Notice tone="danger">{tlsErr}</Notice>}
          {tlsMsg && <Notice tone="ok">{tlsMsg}</Notice>}
          {tlsStatus?.last_error && (
            <Notice tone="warn">{tlsStatus.last_error}</Notice>
          )}

          <Panel
            title={translate(lang, 'settings.tlsStatusTitle')}
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <div className="w-52">
                  <Select
                    uiSize="sm"
                    aria-label={translate(lang, 'settings.tlsNodeSelect')}
                    value={tlsNodeId}
                    onChange={(e) => {
                      tlsDirtyRef.current = false;
                      setTlsNodeId(e.target.value);
                    }}
                  >
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id}>{n.name}</option>
                    ))}
                  </Select>
                </div>
                <Button size="sm" variant="secondary" icon={RefreshCw} loading={tlsLoading} onClick={() => void loadTlsStatus(tlsNodeId, true)}>
                  {translate(lang, 'settings.tlsRefresh')}
                </Button>
              </div>
            }
          >
            {tlsStatus ? (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsMode')}
                  </div>
                  <div className="mt-1 flex items-center gap-2">
                    <StatusBadge
                      variant={tlsStatus.using_custom_or_acme ? 'ok' : 'neutral'}
                      dot
                    >
                      {tlsStatus.mode}
                    </StatusBadge>
                    {tlsStatus.acme_staging && tlsStatus.mode === 'letsencrypt' && (
                      <StatusBadge variant="warn">staging</StatusBadge>
                    )}
                  </div>
                </div>

                <div>
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsDomain')}
                  </div>
                  <div className="mt-1 font-mono-tabular text-label font-semibold">
                    {tlsStatus.domain || tlsStatus.subject || '-'}
                  </div>
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsIssuer')}: {tlsStatus.issuer || '-'}
                  </div>
                </div>

                <div>
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsValidUntil')}
                  </div>
                  <div className="mt-1 flex items-center gap-2">
                    <StatusBadge
                      variant={
                        tlsStatus.days_remaining <= 14
                          ? 'danger'
                          : tlsStatus.days_remaining <= 30
                            ? 'warn'
                            : 'ok'
                      }
                      dot
                    >
                      {tlsStatus.days_remaining} {translate(lang, 'settings.tlsDaysLeft')}
                    </StatusBadge>
                  </div>
                  <div className="mt-1 font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                    {tlsStatus.not_after > 0 ? new Date(tlsStatus.not_after * 1000).toLocaleDateString() : '-'}
                  </div>
                </div>

                <div>
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsDotStatus')}
                  </div>
                  <div className="mt-1">
                    <StatusBadge
                      variant={
                        tlsStatus.dot_listening && tlsStatus.dot_tls_loaded
                          ? 'ok'
                          : tlsStatus.dot_listening
                            ? 'warn'
                            : 'neutral'
                      }
                      dot
                    >
                      {tlsStatus.dot_listening && tlsStatus.dot_tls_loaded
                        ? translate(lang, 'settings.tlsDotListeningLoaded')
                        : tlsStatus.dot_listening
                          ? translate(lang, 'settings.tlsDotListeningNoCert')
                          : translate(lang, 'settings.tlsDotOff')}
                    </StatusBadge>
                  </div>
                  <div className="mt-1 text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'settings.tlsNodeCertExpiry')}: {tlsStatus.node_cert_days_remaining} {translate(lang, 'settings.tlsDaysLeft')}
                  </div>
                </div>
              </div>
            ) : (
              <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                {tlsLoading ? '...' : '-'}
              </div>
            )}
          </Panel>

          <Panel title={translate(lang, 'settings.tlsAcmeTitle')}>
            <form onSubmit={(e) => void handleSaveTlsConfig(e)} className="space-y-4">
              <Notice tone="info">{translate(lang, 'settings.tlsAcmePrereq')}</Notice>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <Field label={translate(lang, 'settings.tlsDomain')} htmlFor="tls-domain" lang={lang} help={translate(lang, 'help.tlsDomain')}>
                  <TextInput
                    id="tls-domain"
                    value={tlsDomain}
                    disabled={!isAdmin}
                    onChange={(e) => {
                      setTlsDomain(e.target.value);
                      tlsDirtyRef.current = true;
                    }}
                    placeholder="dns1.isp.net.id"
                  />
                </Field>
                <Field label={translate(lang, 'settings.tlsAcmeEmail')} htmlFor="tls-email" lang={lang} help={translate(lang, 'help.tlsEmail')}>
                  <TextInput
                    id="tls-email"
                    type="email"
                    value={tlsEmail}
                    disabled={!isAdmin}
                    onChange={(e) => {
                      setTlsEmail(e.target.value);
                      tlsDirtyRef.current = true;
                    }}
                    placeholder="noc@isp.net.id"
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="flex cursor-pointer items-center gap-2 text-body">
                  <input
                    type="checkbox"
                    checked={tlsStaging}
                    disabled={!isAdmin}
                    onChange={(e) => {
                      setTlsStaging(e.target.checked);
                      tlsDirtyRef.current = true;
                    }}
                    className="h-4 w-4 accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'settings.tlsStaging')}</span>
                  <HelpTip text={translate(lang, 'help.tlsStaging')} lang={lang} />
                </label>

                <label className="flex cursor-pointer items-center gap-2 text-body">
                  <input
                    type="checkbox"
                    checked={tlsAutoRenew}
                    disabled={!isAdmin}
                    onChange={(e) => {
                      setTlsAutoRenew(e.target.checked);
                      tlsDirtyRef.current = true;
                    }}
                    className="h-4 w-4 accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'settings.tlsAutoRenew')}</span>
                  <HelpTip text={translate(lang, 'help.tlsAutoRenew')} lang={lang} />
                </label>

                <label className="flex cursor-pointer items-center gap-2 text-body">
                  <input
                    type="checkbox"
                    checked={tlsDotEnabled}
                    disabled={!isAdmin}
                    onChange={(e) => {
                      setTlsDotEnabled(e.target.checked);
                      tlsDirtyRef.current = true;
                    }}
                    className="h-4 w-4 accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'settings.tlsDoTEnabled')}</span>
                  <HelpTip text={translate(lang, 'help.tlsDotEnabled')} lang={lang} />
                </label>
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2.5">
                  <Button type="submit" variant="secondary" icon={Save} loading={tlsBusy}>
                    {translate(lang, 'settings.tlsSaveConfig')}
                  </Button>
                  <Button
                    type="button"
                    icon={Lock}
                    loading={tlsBusy}
                    disabled={!tlsDomain.trim()}
                    onClick={() => void handleIssueLetsEncrypt()}
                  >
                    {tlsBusy ? translate(lang, 'settings.tlsIssuing') : translate(lang, 'settings.tlsIssueBtn')}
                  </Button>
                </div>
              )}
            </form>
          </Panel>

          <Panel
            title={translate(lang, 'settings.tlsCustomTitle')}
            actions={
              isAdmin ? (
                <div className="flex flex-wrap items-center gap-2">
                  <label className="apple-pressable inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
                    <Upload className="h-4 w-4" aria-hidden="true" />
                    <span>{translate(lang, 'settings.tlsPickCert')}</span>
                    <input type="file" accept=".pem,.crt,.cer" onChange={(e) => void handlePickPemFile(e, 'cert')} className="hidden" />
                  </label>
                  <label className="apple-pressable inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
                    <Upload className="h-4 w-4" aria-hidden="true" />
                    <span>{translate(lang, 'settings.tlsPickKey')}</span>
                    <input type="file" accept=".pem,.key" onChange={(e) => void handlePickPemFile(e, 'key')} className="hidden" />
                  </label>
                </div>
              ) : undefined
            }
          >
            <form onSubmit={(e) => void handleUploadCustomCert(e)} className="space-y-4">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Field label={translate(lang, 'settings.tlsCertPem')} htmlFor="tls-custom-cert" lang={lang} help={translate(lang, 'help.tlsCustomPem')}>
                  <TextArea
                    id="tls-custom-cert"
                    rows={6}
                    value={tlsCustomCert}
                    disabled={!isAdmin}
                    onChange={(e) => setTlsCustomCert(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                  />
                </Field>
                <Field label={translate(lang, 'settings.tlsKeyPem')} htmlFor="tls-custom-key" lang={lang} help={translate(lang, 'help.tlsCustomPem')}>
                  <TextArea
                    id="tls-custom-key"
                    rows={6}
                    value={tlsCustomKey}
                    disabled={!isAdmin}
                    onChange={(e) => setTlsCustomKey(e.target.value)}
                    placeholder="-----BEGIN PRIVATE KEY-----"
                  />
                </Field>
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2.5">
                  <Button
                    type="submit"
                    icon={Upload}
                    loading={tlsBusy}
                    disabled={!tlsCustomCert.trim() || !tlsCustomKey.trim()}
                  >
                    {translate(lang, 'settings.tlsUploadBtn')}
                  </Button>
                  {tlsStatus?.using_custom_or_acme && (
                    <Button
                      type="button"
                      variant="danger"
                      icon={RotateCcw}
                      loading={tlsBusy}
                      onClick={() => void handleResetSelfSigned()}
                    >
                      {translate(lang, 'settings.tlsResetBtn')}
                    </Button>
                  )}
                </div>
              )}
            </form>
          </Panel>

          <Panel title={translate(lang, 'settings.tlsGuideTitle')}>
            {(() => {
              const host = tlsDomain.trim() || tlsStatus?.domain || 'dns1.isp.net.id';
              const verifyCmd = `kdig @${host} +tls example.com A\nopenssl s_client -connect ${host}:853 -servername ${host} </dev/null`;
              return (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-caption" style={{ color: 'var(--text-secondary)' }}>
                    <span>
                      Android Private DNS: <code className="font-mono-tabular font-semibold">{host}</code> · Port <code className="font-mono-tabular font-semibold">853/tcp</code>
                    </span>
                    <Button size="sm" variant="quiet" icon={copiedId === 'dot' ? Check : Copy} onClick={() => copyText('dot', verifyCmd)}>
                      {translate(lang, copiedId === 'dot' ? 'settings.monCopied' : 'settings.monCopy')}
                    </Button>
                  </div>
                  <pre className="m-0 overflow-x-auto rounded-ctl border p-3 font-mono-tabular text-caption" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                    {verifyCmd}
                  </pre>
                </div>
              );
            })()}
          </Panel>
        </div>
      )}
    </div>
  );
}
