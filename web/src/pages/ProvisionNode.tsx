import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown, Check, Copy, Eraser, KeyRound, Play, RefreshCw, Server, Terminal, Trash2 } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type {
  AuthMeResponse,
  ClusterOverview,
  CreateJoinTokenResponse,
  JoinTokenMeta,
  NodeRole,
  ProvisionJob,
  ProvisionRequest,
  ProvisionWSMessage,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { StatusBadge, variantForStatus } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { CheckboxField, Field, Select, TextArea, TextInput } from '../components/ui/Field';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

interface ProvisionNodeProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  onRefreshCluster: () => Promise<void>;
}

type ProvisionTab = 'token' | 'ssh';
type SshAuthMethod = 'password' | 'key' | 'both';

function formatUnixTime(ts: number): string {
  if (!ts) return '-';
  return new Date(ts * 1000).toLocaleString();
}

function getTokenStatus(
  tok: JoinTokenMeta,
  nowSec: number,
): {
  labelKey:
    | 'provision.tokenActive'
    | 'provision.tokenRevoked'
    | 'provision.tokenExpired'
    | 'provision.tokenExhausted';
  variant: 'ok' | 'danger' | 'warn' | 'neutral';
} {
  if (tok.revoked) {
    return { labelKey: 'provision.tokenRevoked', variant: 'danger' };
  }
  if (tok.expires_at > 0 && tok.expires_at <= nowSec) {
    return { labelKey: 'provision.tokenExpired', variant: 'warn' };
  }
  if (tok.max_uses > 0 && tok.used_count >= tok.max_uses) {
    return { labelKey: 'provision.tokenExhausted', variant: 'neutral' };
  }
  return { labelKey: 'provision.tokenActive', variant: 'ok' };
}

function posixShellQuote(val: string): string {
  return `'${val.replace(/\x00/g, '').replace(/'/g, `'\\''`)}'`;
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fallback below
  }
  try {
    const el = document.createElement('textarea');
    el.value = text;
    el.setAttribute('readonly', 'true');
    el.style.position = 'fixed';
    el.style.opacity = '0';
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

export function ProvisionNode({
  lang,
  user,
  overview,
  onRefreshCluster,
}: ProvisionNodeProps) {
  const isAdmin = user.role === 'admin';
  const [tab, setTab] = useState<ProvisionTab>('token');

  // --- Tab 1: Join Token State ---
  const [tokens, setTokens] = useState<JoinTokenMeta[]>([]);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokensError, setTokensError] = useState<string | null>(null);
  const [ttlSeconds, setTtlSeconds] = useState('3600');
  const [maxUses, setMaxUses] = useState('1');
  const [snippetNodeName, setSnippetNodeName] = useState('ns2');
  const [snippetAdvAddr, setSnippetAdvAddr] = useState('10.10.0.12:8443');
  const [snippetRole, setSnippetRole] = useState<NodeRole>('resolver');
  const [creatingToken, setCreatingToken] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<CreateJoinTokenResponse | null>(null);
  const [copiedTarget, setCopiedTarget] = useState<'token' | 'cli' | null>(null);

  // --- Tab 2: SSH Provisioner State (Secrets strictly RAM-only) ---
  const [host, setHost] = useState('');
  const [port, setPort] = useState('22');
  const [username, setUsername] = useState('root');
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>('password');
  const [password, setPassword] = useState('');
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [hostKeyFingerprint, setHostKeyFingerprint] = useState('');
  const [trustHostKey, setTrustHostKey] = useState(false);

  const [nodeName, setNodeName] = useState('');
  const [advertiseAddr, setAdvertiseAddr] = useState('');
  const [nodeRole, setNodeRole] = useState<NodeRole>('resolver');
  const [binaryArch, setBinaryArch] = useState('');
  const [joinToken, setJoinToken] = useState('');
  const [enableFirewall, setEnableFirewall] = useState(false);
  const [rollbackOnFailure, setRollbackOnFailure] = useState(true);

  const [sshError, setSshError] = useState<string | null>(null);
  const [submittingKind, setSubmittingKind] = useState<'preflight' | 'provision' | null>(null);

  // --- Jobs & Live WebSocket Terminal State ---
  const [jobs, setJobs] = useState<ProvisionJob[]>([]);
  const [jobsLoading, setJobsLoading] = useState(false);
  const [activeJob, setActiveJob] = useState<ProvisionJob | null>(null);
  const [wsState, setWsState] = useState<'idle' | 'connecting' | 'open' | 'polling' | 'closed'>('idle');
  const [streamTrigger, setStreamTrigger] = useState<{ jobId: string; seq: number; manual: boolean } | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);

  const wsRef = useRef<WebSocket | null>(null);
  const terminalRef = useRef<HTMLDivElement | null>(null);
  const streamSeqRef = useRef(0);
  const selectJobSeqRef = useRef(0);
  const onRefreshClusterRef = useRef(onRefreshCluster);
  onRefreshClusterRef.current = onRefreshCluster;

  const triggerStream = useCallback((jobId: string, manual: boolean) => {
    streamSeqRef.current += 1;
    setStreamTrigger({ jobId, seq: streamSeqRef.current, manual });
  }, []);

  const clearSecretsFromRam = useCallback(() => {
    setPassword('');
    setPrivateKeyPem('');
    setPassphrase('');
    setJoinToken('');
    setCreatedToken(null);
  }, []);

  // Wipe RAM-only secrets and close WS on unmount.
  useEffect(() => {
    return () => {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      setPassword('');
      setPrivateKeyPem('');
      setPassphrase('');
      setJoinToken('');
      setCreatedToken(null);
    };
  }, []);

  const loadTokens = useCallback(async () => {
    if (!isAdmin) return;
    setTokensLoading(true);
    setTokensError(null);
    try {
      const list = await api.listJoinTokens();
      setTokens(Array.isArray(list) ? list : []);
    } catch (err) {
      setTokensError(err instanceof Error ? err.message : 'Failed to load join tokens');
    } finally {
      setTokensLoading(false);
    }
  }, [isAdmin]);

  const loadJobs = useCallback(async () => {
    if (!isAdmin) return;
    setJobsLoading(true);
    try {
      const res = await api.listProvisionJobs();
      const list = Array.isArray(res.jobs) ? res.jobs : [];
      setJobs(list);
    } catch {
      // ignore background list error if active error banner is shown elsewhere
    } finally {
      setJobsLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    if (!isAdmin) return;
    void loadTokens();
    void loadJobs();
  }, [isAdmin, loadJobs, loadTokens]);

  // WebSocket log stream + fallback polling for active job
  const activeJobId = activeJob?.id ?? null;
  useEffect(() => {
    if (!isAdmin || !streamTrigger) {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      setWsState(activeJobId ? 'closed' : 'idle');
      return;
    }

    const targetJobId = streamTrigger.jobId;
    let cancelled = false;
    let pollTimer: number | null = null;
    const streamLines: string[] = [];

    const stopPolling = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const startFallbackPolling = () => {
      if (cancelled || pollTimer !== null) return;
      setWsState('polling');
      let consecutiveFailures = 0;

      const pollOnce = async () => {
        if (cancelled) return;
        try {
          const latest = await api.getProvisionJob(targetJobId);
          if (cancelled) return;
          consecutiveFailures = 0;
          setActiveJob(latest);
          setJobs((prev) => {
            const idx = prev.findIndex((j) => j.id === latest.id);
            if (idx < 0) return [latest, ...prev];
            const copy = [...prev];
            copy[idx] = latest;
            return copy;
          });
          if (latest.status !== 'running') {
            stopPolling();
            setWsState('closed');
            void loadJobs();
            if (latest.kind === 'provision' && latest.status === 'succeeded') {
              void onRefreshClusterRef.current();
            }
          }
        } catch (err) {
          if (cancelled) return;
          consecutiveFailures += 1;
          const terminalHttp =
            err instanceof ApiError &&
            (err.status === 403 || err.status === 404 || err.status === 503);
          if (terminalHttp || consecutiveFailures >= 3) {
            stopPolling();
            setWsState('closed');
            setSshError(err instanceof Error ? err.message : 'Provisioning job stream polling failed');
          }
        }
      };

      void pollOnce();
      pollTimer = window.setInterval(() => {
        void pollOnce();
      }, 2000);
    };

    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }

    setWsState('connecting');
    const ws = new WebSocket(api.provisionJobWsUrl(targetJobId));
    wsRef.current = ws;

    let receivedStatusFrame = false;

    ws.onopen = () => {
      if (cancelled || wsRef.current !== ws) return;
      setWsState('open');
    };

    ws.onmessage = (ev) => {
      if (cancelled || wsRef.current !== ws) return;
      try {
        const msg = JSON.parse(String(ev.data)) as ProvisionWSMessage;
        if (msg.type === 'log' && typeof msg.line === 'string') {
          streamLines.push(msg.line);
          const nextLogs = [...streamLines];
          setActiveJob((prev) => (prev && prev.id === targetJobId ? { ...prev, logs: nextLogs } : prev));
        } else if (msg.type === 'status') {
          receivedStatusFrame = true;
          if (msg.job) {
            setActiveJob(msg.job);
            setJobs((prev) => {
              const idx = prev.findIndex((j) => j.id === msg.job!.id);
              if (idx < 0) return [msg.job!, ...prev];
              const copy = [...prev];
              copy[idx] = msg.job!;
              return copy;
            });
            if (msg.job.kind === 'provision' && msg.job.status === 'succeeded') {
              void onRefreshClusterRef.current();
            }
          } else if (msg.status) {
            setActiveJob((prev) => (prev && prev.id === targetJobId ? { ...prev, status: msg.status! } : prev));
          }
          void loadJobs();
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onerror = () => {
      // Wait for onclose so fallback polling is started in a single path without duplicate fetches.
    };

    ws.onclose = () => {
      if (cancelled || wsRef.current !== ws) return;
      wsRef.current = null;
      if (receivedStatusFrame) {
        stopPolling();
        setWsState('closed');
      } else {
        // Check job status via REST in case job is still running or finished right before close.
        void api
          .getProvisionJob(targetJobId)
          .then((latest) => {
            if (cancelled) return;
            setActiveJob(latest);
            if (latest.status === 'running') {
              startFallbackPolling();
            } else {
              stopPolling();
              setWsState('closed');
              void loadJobs();
              if (latest.kind === 'provision' && latest.status === 'succeeded') {
                void onRefreshClusterRef.current();
              }
            }
          })
          .catch((err) => {
            if (!cancelled) {
              stopPolling();
              setWsState('closed');
              if (err instanceof ApiError && (err.status === 403 || err.status === 404 || err.status === 503)) {
                setSshError(err.message);
              } else {
                startFallbackPolling();
              }
            }
          });
      }
    };

    return () => {
      cancelled = true;
      stopPolling();
      if (wsRef.current === ws) {
        wsRef.current = null;
      }
      ws.close();
    };
  }, [activeJobId, isAdmin, loadJobs, streamTrigger]);

  const activeLogs = activeJob?.logs ?? [];
  const preflightReverseZones = activeJob?.preflight?.reverse_zone_files ?? [];
  const preflightWarnings = activeJob?.preflight?.warnings ?? [];
  const importedReverseZones = activeJob?.result?.imported_reverse_zones ?? [];

  // Auto-scroll terminal log output
  useEffect(() => {
    if (!autoScroll || !terminalRef.current) return;
    terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
  }, [activeJob?.id, activeLogs.length, autoScroll]);

  const handleGenerateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || creatingToken) return;
    const ttl = Number.parseInt(ttlSeconds, 10);
    const uses = Number.parseInt(maxUses, 10);
    if (!Number.isFinite(ttl) || ttl <= 0 || !Number.isFinite(uses) || uses <= 0) {
      setTokensError(translate(lang, 'provision.errTokenParams'));
      return;
    }
    setCreatingToken(true);
    setTokensError(null);
    try {
      const res = await api.createJoinToken({ ttl_seconds: ttl, max_uses: uses });
      setCreatedToken(res);
      setCopiedTarget(null);
      await loadTokens();
    } catch (err) {
      setTokensError(err instanceof Error ? err.message : 'Failed to create join token');
    } finally {
      setCreatingToken(false);
    }
  };

  const handleRevokeToken = async (id: string) => {
    if (!isAdmin || revokingId) return;
    setRevokingId(id);
    setTokensError(null);
    try {
      await api.revokeJoinToken(id);
      await loadTokens();
    } catch (err) {
      setTokensError(err instanceof Error ? err.message : 'Failed to revoke join token');
    } finally {
      setRevokingId(null);
    }
  };

  const buildProvisionPayload = (kind: 'preflight' | 'provision'): ProvisionRequest | null => {
    const cleanHost = host.trim();
    if (!cleanHost) {
      setSshError(translate(lang, 'provision.errHostRequired'));
      return null;
    }
    const trimmedPort = port.trim();
    const parsedPort = trimmedPort === '' ? 22 : Number(trimmedPort);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setSshError(translate(lang, 'provision.errSshPort'));
      return null;
    }
    const cleanFp = hostKeyFingerprint.trim();
    if (!cleanFp && !trustHostKey) {
      setSshError(translate(lang, 'provision.errHostKeyRequired'));
      return null;
    }

    const cleanNodeName = nodeName.trim();
    const cleanAdvAddr = advertiseAddr.trim();
    if (kind === 'provision' && (!cleanNodeName || !cleanAdvAddr)) {
      setSshError(translate(lang, 'provision.errStartFields'));
      return null;
    }

    const req: ProvisionRequest = {
      host: cleanHost,
      port: parsedPort,
      username: username.trim() || 'root',
      host_key_fingerprint: cleanFp || undefined,
      trust_host_key: trustHostKey,
      node_name: cleanNodeName || undefined,
      advertise_addr: cleanAdvAddr || undefined,
      node_role: nodeRole,
      binary_arch: binaryArch || undefined,
      enable_firewall: enableFirewall,
      rollback_on_failure: rollbackOnFailure,
    };

    if ((authMethod === 'password' || authMethod === 'both') && password) {
      req.password = password;
    }
    if ((authMethod === 'key' || authMethod === 'both') && privateKeyPem.trim()) {
      req.private_key_pem = privateKeyPem;
      if (passphrase) {
        req.passphrase = passphrase;
      }
    }
    if (kind === 'provision' && joinToken.trim()) {
      req.join_token = joinToken.trim();
    }
    return req;
  };

  const handleRunPreflight = async () => {
    if (!isAdmin || submittingKind) return;
    setSshError(null);
    const req = buildProvisionPayload('preflight');
    if (!req) return;
    setSubmittingKind('preflight');
    try {
      const job = await api.provisionPreflight(req);
      setActiveJob(job);
      if (job.status === 'running') {
        triggerStream(job.id, false);
      } else {
        setStreamTrigger(null);
      }
      void loadJobs();
    } catch (err) {
      setSshError(err instanceof Error ? err.message : 'Preflight failed to start');
    } finally {
      setSubmittingKind(null);
    }
  };

  const handleStartProvision = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || submittingKind) return;
    setSshError(null);
    const req = buildProvisionPayload('provision');
    if (!req) return;
    setSubmittingKind('provision');
    try {
      const job = await api.provisionStart(req);
      setActiveJob(job);
      if (job.status === 'running') {
        triggerStream(job.id, false);
      } else {
        setStreamTrigger(null);
      }
      void loadJobs();
    } catch (err) {
      setSshError(err instanceof Error ? err.message : 'Provisioning failed to start');
    } finally {
      setSubmittingKind(null);
    }
  };

  const handleSelectJob = async (jobId: string) => {
    const seq = ++selectJobSeqRef.current;
    try {
      const full = await api.getProvisionJob(jobId);
      if (selectJobSeqRef.current !== seq) return;
      setActiveJob(full);
      if (full.status === 'running') {
        triggerStream(full.id, false);
      } else {
        setStreamTrigger(null);
      }
    } catch (err) {
      if (selectJobSeqRef.current !== seq) return;
      setSshError(err instanceof Error ? err.message : 'Failed to load job details');
    }
  };

  const quotedToken = createdToken ? posixShellQuote(createdToken.token) : "''";
  const quotedName = posixShellQuote(snippetNodeName.trim() || 'ns2');
  const quotedAdv = posixShellQuote(snippetAdvAddr.trim() || '10.10.0.12:8443');
  const cliSnippet = createdToken
    ? `deka-dns join --token ${quotedToken} --name ${quotedName} --advertise ${quotedAdv} --role ${snippetRole}\ndeka-dns serve --name ${quotedName} --advertise ${quotedAdv} --role ${snippetRole}`
    : '';

  const nowSec = Math.floor(Date.now() / 1000);

  const closeLabel = translate(lang, 'common.close');
  const submitting = submittingKind !== null;
  const activeTokens = tokens.filter((tok) => getTokenStatus(tok, nowSec).labelKey === 'provision.tokenActive').length;
  const runningJobs = jobs.filter((job) => job.status === 'running').length;
  const latestJob = jobs[0];
  const dash = '-';

  const tokenColumns: Column<JoinTokenMeta>[] = [
    { key: 'id', header: translate(lang, 'provision.colTokenId'), mono: true, render: (tok) => <span className="font-semibold" title={tok.id}>{tok.id.slice(0, 8)}…</span> },
    { key: 'by', header: translate(lang, 'provision.colCreatedBy'), mono: true, render: (tok) => <span title={tok.created_by}>{tok.created_by.length > 14 ? `${tok.created_by.slice(0, 8)}…` : tok.created_by}</span> },
    { key: 'created', header: translate(lang, 'provision.colCreatedAt'), mono: true, render: (tok) => formatUnixTime(tok.created_at) },
    { key: 'expires', header: translate(lang, 'provision.colExpiresAt'), mono: true, render: (tok) => formatUnixTime(tok.expires_at) },
    { key: 'uses', header: translate(lang, 'provision.colUses'), mono: true, render: (tok) => `${tok.used_count} / ${tok.max_uses}` },
    {
      key: 'status',
      header: translate(lang, 'provision.colStatus'),
      render: (tok) => {
        const st = getTokenStatus(tok, nowSec);
        return <StatusBadge variant={st.variant} dot>{translate(lang, st.labelKey)}</StatusBadge>;
      },
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (tok) => (
        <Button variant="quiet" size="sm" icon={Trash2} disabled={!isAdmin || tok.revoked || revokingId === tok.id} onClick={() => void handleRevokeToken(tok.id)}>
          {translate(lang, 'provision.revokeToken')}
        </Button>
      ),
    },
  ];

  const jobColumns: Column<ProvisionJob>[] = [
    { key: 'id', header: translate(lang, 'provision.colJobId'), mono: true, render: (job) => <span className="font-semibold">{job.id.slice(0, 8)}…</span> },
    { key: 'kind', header: translate(lang, 'provision.colKind'), render: (job) => job.kind },
    { key: 'target', header: translate(lang, 'provision.colTarget'), mono: true, render: (job) => `${job.host}${job.node_name ? ` (${job.node_name})` : ''}` },
    { key: 'status', header: translate(lang, 'provision.colStatus'), render: (job) => <StatusBadge variant={variantForStatus(job.status)} dot pulse={job.status === 'running'}>{job.status}</StatusBadge> },
    { key: 'by', header: translate(lang, 'provision.colCreatedBy'), mono: true, render: (job) => <span title={job.created_by}>{job.created_by.length > 14 ? `${job.created_by.slice(0, 8)}…` : job.created_by}</span> },
    { key: 'created', header: translate(lang, 'provision.colCreated'), mono: true, render: (job) => formatUnixTime(job.created_at) },
    {
      key: 'open',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (job) => (
        <Button variant={activeJob?.id === job.id ? 'secondary' : 'quiet'} size="sm" icon={Terminal} onClick={() => void handleSelectJob(job.id)}>
          {translate(lang, 'provision.openJob')}
        </Button>
      ),
    },
  ];

  const infoCell = (label: string, value: string) => (
    <div className="min-w-0 rounded-ctl border p-3" style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}>
      <div className="text-micro" style={{ color: 'var(--text-muted)' }}>
        {label}
      </div>
      <div className="mt-1 break-all font-mono-tabular text-label font-semibold">{value}</div>
    </div>
  );

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'provision.pageDesc')}
        actions={
          <>
            <HelpTip lang={lang} text={translate(lang, 'provision.help')} align="right" />
            {!isAdmin && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
          </>
        }
      />

      {!isAdmin && (
        <Notice tone="warn" title={translate(lang, 'provision.adminOnlyTitle')}>
          {translate(lang, 'provision.adminOnlyDesc')} ({user.username}: {user.role})
        </Notice>
      )}

      <StatStrip
        items={[
          {
            label: translate(lang, 'provision.statTokens'),
            value: isAdmin ? activeTokens.toLocaleString() : dash,
            sub: isAdmin ? `${tokens.length.toLocaleString()} ${translate(lang, 'provision.statTokensSub')}` : undefined,
          },
          {
            label: translate(lang, 'provision.statJobs'),
            value: isAdmin ? runningJobs.toLocaleString() : dash,
            tone: runningJobs > 0 ? 'warn' : 'default',
            sub: isAdmin ? `${jobs.length.toLocaleString()} ${translate(lang, 'provision.statJobsSub')}` : undefined,
          },
          {
            label: translate(lang, 'provision.statLastJob'),
            value: <span className="text-lead">{latestJob ? latestJob.status : translate(lang, 'provision.statNoJobs')}</span>,
            tone: latestJob?.status === 'failed' ? 'danger' : latestJob?.status === 'succeeded' ? 'ok' : 'default',
            sub: latestJob ? `${latestJob.kind} · ${latestJob.host}` : undefined,
          },
          {
            label: translate(lang, 'provision.statNodes'),
            value: overview ? overview.total_nodes.toLocaleString() : dash,
            sub: overview ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'provision.statNodesSub')}` : undefined,
          },
        ]}
      />

      <Segmented
        ariaLabel={translate(lang, 'provision.title')}
        options={[
          { value: 'token', label: translate(lang, 'provision.tabToken') },
          { value: 'ssh', label: translate(lang, 'provision.tabSsh') },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'token' && (
        <div className="space-y-5">
          <form onSubmit={(e) => void handleGenerateToken(e)}>
            <Panel
              title={translate(lang, 'provision.tokenGenTitle')}
              actions={
                <Button type="submit" icon={KeyRound} loading={creatingToken} disabled={!isAdmin}>
                  {translate(lang, creatingToken ? 'provision.generatingToken' : 'provision.generateTokenBtn')}
                </Button>
              }
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-[minmax(13rem,1.6fr)_repeat(4,minmax(0,1fr))]">
                <Field label={translate(lang, 'provision.tokenTtl')} htmlFor="pv-ttl">
                  <div className="flex gap-2">
                    <TextInput id="pv-ttl" type="number" min={60} max={2592000} disabled={!isAdmin} value={ttlSeconds} onChange={(e) => setTtlSeconds(e.target.value)} />
                    <div className="w-24 shrink-0">
                      <Select
                        aria-label="TTL preset"
                        disabled={!isAdmin}
                        value={['900', '3600', '86400', '604800'].includes(ttlSeconds) ? ttlSeconds : ''}
                        onChange={(e) => {
                          if (e.target.value) setTtlSeconds(e.target.value);
                        }}
                      >
                        <option value="">custom</option>
                        <option value="900">15m</option>
                        <option value="3600">1h</option>
                        <option value="86400">24h</option>
                        <option value="604800">7d</option>
                      </Select>
                    </div>
                  </div>
                </Field>
                <Field label={translate(lang, 'provision.tokenMaxUses')} htmlFor="pv-uses">
                  <TextInput id="pv-uses" type="number" min={1} max={1000} disabled={!isAdmin} value={maxUses} onChange={(e) => setMaxUses(e.target.value)} />
                </Field>
                <Field label={translate(lang, 'provision.tokenSnippetName')} htmlFor="pv-snip-name">
                  <TextInput id="pv-snip-name" type="text" disabled={!isAdmin} value={snippetNodeName} onChange={(e) => setSnippetNodeName(e.target.value)} placeholder="ns2" />
                </Field>
                <Field label={translate(lang, 'provision.tokenSnippetAddr')} htmlFor="pv-snip-addr">
                  <TextInput id="pv-snip-addr" type="text" disabled={!isAdmin} value={snippetAdvAddr} onChange={(e) => setSnippetAdvAddr(e.target.value)} placeholder="10.10.0.12:8443" />
                </Field>
                <Field label={translate(lang, 'provision.tokenSnippetRole')} htmlFor="pv-snip-role">
                  <Select id="pv-snip-role" disabled={!isAdmin} value={snippetRole} onChange={(e) => setSnippetRole(e.target.value as NodeRole)}>
                    <option value="resolver">resolver</option>
                    <option value="rpz_mirror">rpz_mirror</option>
                    <option value="rpz_puller">rpz_puller</option>
                  </Select>
                </Field>
              </div>
            </Panel>
          </form>

          {createdToken && (
            <Notice tone="ok" title={`${translate(lang, 'provision.tokenCreatedTitle')} (${createdToken.meta.id})`} onDismiss={() => setCreatedToken(null)} dismissLabel={closeLabel}>
              <div className="space-y-4 pt-1">
                <p className="m-0 text-label">{translate(lang, 'provision.tokenCreatedWarn')}</p>
                <div className="flex flex-wrap items-center gap-3">
                  <code
                    className="min-w-60 flex-1 break-all rounded-ctl border px-3.5 py-2 font-mono-tabular text-label"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  >
                    {createdToken.token}
                  </code>
                  <Button
                    icon={copiedTarget === 'token' ? Check : Copy}
                    onClick={() => {
                      void copyText(createdToken.token).then((ok) => {
                        if (ok) setCopiedTarget('token');
                      });
                    }}
                  >
                    {translate(lang, copiedTarget === 'token' ? 'provision.copied' : 'provision.copyToken')}
                  </Button>
                </div>
                <div className="space-y-2">
                  <div className="text-label font-semibold">{translate(lang, 'provision.tokenSnippetTitle')}</div>
                  <div className="flex flex-wrap items-start gap-3">
                    <pre
                      className="m-0 min-w-64 flex-1 overflow-x-auto rounded-ctl border p-3.5 font-mono-tabular text-label leading-[1.5]"
                      style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                    >
                      {cliSnippet}
                    </pre>
                    <Button
                      variant="secondary"
                      icon={copiedTarget === 'cli' ? Check : Copy}
                      onClick={() => {
                        void copyText(cliSnippet).then((ok) => {
                          if (ok) setCopiedTarget('cli');
                        });
                      }}
                    >
                      {translate(lang, copiedTarget === 'cli' ? 'provision.copied' : 'provision.copyCli')}
                    </Button>
                  </div>
                </div>
              </div>
            </Notice>
          )}

          {tokensError && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{tokensError}</span>
            </Notice>
          )}

          <Panel
            flush
            title={`${translate(lang, 'provision.tokensListTitle')} (${tokens.length})`}
            actions={
              <Button variant="secondary" size="sm" icon={RefreshCw} loading={tokensLoading} disabled={!isAdmin} onClick={() => void loadTokens()}>
                {translate(lang, 'shell.refresh')}
              </Button>
            }
          >
            <DataTable
              caption={translate(lang, 'provision.tokensListTitle')}
              columns={tokenColumns}
              rows={tokens}
              rowKey={(tok) => tok.id}
              loading={tokensLoading && tokens.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'provision.emptyTokens'), hint: translate(lang, isAdmin ? 'provision.emptyTokensHint' : 'provision.emptyTokensViewer') }}
            />
          </Panel>
        </div>
      )}

      {tab === 'ssh' && (
        <div className="space-y-5">
          <Notice
            tone="info"
            title={translate(lang, 'provision.ramNoticeTitle')}
            action={
              <Button variant="quiet" size="sm" icon={Eraser} onClick={clearSecretsFromRam}>
                {translate(lang, 'provision.clearSecrets')}
              </Button>
            }
          >
            {translate(lang, 'provision.ramNoticeDesc')}
          </Notice>

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <form onSubmit={(e) => void handleStartProvision(e)} className="xl:col-span-5">
              <Panel title={translate(lang, 'provision.targetFormTitle')}>
                <div className="space-y-6">
                  {sshError && (
                    <Notice tone="danger">
                      <span className="font-mono-tabular">{sshError}</span>
                    </Notice>
                  )}

                  <fieldset className="m-0 min-w-0 space-y-4 border-0 p-0">
                    <legend className="mb-3 text-label font-semibold">{translate(lang, 'provision.sectionConnection')}</legend>
                    <div className="grid grid-cols-3 gap-4">
                      <div className="col-span-3">
                        <Field label={`${translate(lang, 'provision.host')} *`} htmlFor="pv-host" lang={lang} help={translate(lang, 'help.provHost')}>
                          <TextInput id="pv-host" type="text" disabled={!isAdmin} value={host} onChange={(e) => setHost(e.target.value)} placeholder="103.180.196.10" />
                        </Field>
                      </div>
                      <div className="col-span-1">
                        <Field label={translate(lang, 'provision.port')} htmlFor="pv-port" lang={lang} help={translate(lang, 'help.provPort')}>
                          <TextInput id="pv-port" type="number" min={1} max={65535} disabled={!isAdmin} value={port} onChange={(e) => setPort(e.target.value)} />
                        </Field>
                      </div>
                      <div className="col-span-2">
                        <Field label={translate(lang, 'provision.username')} htmlFor="pv-user" lang={lang} help={translate(lang, 'help.provUser')}>
                          <TextInput id="pv-user" type="text" disabled={!isAdmin} value={username} onChange={(e) => setUsername(e.target.value)} placeholder="root" />
                        </Field>
                      </div>
                    </div>

                    <div className="space-y-3">
                      <div className="flex items-center gap-1 text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                        <span>{translate(lang, 'provision.authMethod')}</span>
                        <HelpTip lang={lang} text={translate(lang, 'help.provAuth')} title={translate(lang, 'provision.authMethod')} size="sm" />
                      </div>
                      <Segmented
                        ariaLabel={translate(lang, 'provision.authMethod')}
                        options={[
                          { value: 'password', label: translate(lang, 'provision.authPassword') },
                          { value: 'key', label: translate(lang, 'provision.authKey') },
                          { value: 'both', label: translate(lang, 'provision.authBoth') },
                        ]}
                        value={authMethod}
                        onChange={setAuthMethod}
                      />
                      {(authMethod === 'password' || authMethod === 'both') && (
                        <Field label={translate(lang, 'provision.password')} htmlFor="pv-pass">
                          <TextInput id="pv-pass" type="password" autoComplete="new-password" disabled={!isAdmin} value={password} onChange={(e) => setPassword(e.target.value)} />
                        </Field>
                      )}
                      {(authMethod === 'key' || authMethod === 'both') && (
                        <>
                          <Field label={translate(lang, 'provision.privateKeyPem')} htmlFor="pv-key">
                            <TextArea
                              id="pv-key"
                              rows={3}
                              spellCheck={false}
                              disabled={!isAdmin}
                              value={privateKeyPem}
                              onChange={(e) => setPrivateKeyPem(e.target.value)}
                              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                            />
                          </Field>
                          <Field label={translate(lang, 'provision.passphrase')} htmlFor="pv-passphrase">
                            <TextInput id="pv-passphrase" type="password" autoComplete="new-password" disabled={!isAdmin} value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />
                          </Field>
                        </>
                      )}
                    </div>
                  </fieldset>

                  <fieldset className="m-0 min-w-0 space-y-3 border-0 border-t p-0 pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                    <legend className="sr-only">{translate(lang, 'provision.sectionHostKey')}</legend>
                    <div className="text-label font-semibold">{translate(lang, 'provision.sectionHostKey')}</div>
                    <Field label={translate(lang, 'provision.hostKeyFingerprint')} htmlFor="pv-fp" lang={lang} help={translate(lang, 'help.provFp')}>
                      <TextInput id="pv-fp" type="text" disabled={!isAdmin} value={hostKeyFingerprint} onChange={(e) => setHostKeyFingerprint(e.target.value)} placeholder="SHA256:..." />
                    </Field>
                    <CheckboxField
                      label={translate(lang, 'provision.trustHostKey')}
                      checked={trustHostKey}
                      disabled={!isAdmin}
                      onChange={setTrustHostKey}
                      lang={lang}
                      help={translate(lang, 'help.provTrust')}
                    />
                  </fieldset>

                  <fieldset className="m-0 min-w-0 space-y-4 border-0 border-t p-0 pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                    <legend className="sr-only">{translate(lang, 'provision.sectionIdentity')}</legend>
                    <div className="text-label font-semibold">{translate(lang, 'provision.sectionIdentity')}</div>
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <Field label={translate(lang, 'provision.nodeName')} htmlFor="pv-node-name" lang={lang} help={translate(lang, 'help.provNodeName')}>
                        <TextInput id="pv-node-name" type="text" disabled={!isAdmin} value={nodeName} onChange={(e) => setNodeName(e.target.value)} placeholder="ns2-jkt" />
                      </Field>
                      <Field label={translate(lang, 'provision.advertiseAddr')} htmlFor="pv-adv" lang={lang} help={translate(lang, 'help.provAdvertise')}>
                        <TextInput id="pv-adv" type="text" disabled={!isAdmin} value={advertiseAddr} onChange={(e) => setAdvertiseAddr(e.target.value)} placeholder="10.10.0.12:8443" />
                      </Field>
                      <Field label={translate(lang, 'provision.nodeRole')} htmlFor="pv-role" lang={lang} help={translate(lang, 'help.provRole')}>
                        <Select id="pv-role" disabled={!isAdmin} value={nodeRole} onChange={(e) => setNodeRole(e.target.value as NodeRole)}>
                          <option value="resolver">resolver</option>
                          <option value="rpz_mirror">rpz_mirror</option>
                          <option value="rpz_puller">rpz_puller</option>
                        </Select>
                      </Field>
                      <Field label={translate(lang, 'provision.binaryArch')} htmlFor="pv-arch" lang={lang} help={translate(lang, 'help.provArch')}>
                        <Select id="pv-arch" disabled={!isAdmin} value={binaryArch} onChange={(e) => setBinaryArch(e.target.value)}>
                          <option value="">{translate(lang, 'provision.archAuto')}</option>
                          <option value="amd64">amd64 (x86_64)</option>
                          <option value="arm64">arm64 (aarch64)</option>
                        </Select>
                      </Field>
                    </div>
                    <Field label={translate(lang, 'provision.joinTokenOptional')} htmlFor="pv-join-token" lang={lang} help={translate(lang, 'help.provToken')}>
                      <TextInput id="pv-join-token" type="password" autoComplete="off" disabled={!isAdmin} value={joinToken} onChange={(e) => setJoinToken(e.target.value)} placeholder="deka_join_..." />
                    </Field>
                  </fieldset>

                  <fieldset className="m-0 min-w-0 space-y-2.5 border-0 border-t p-0 pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                    <legend className="sr-only">{translate(lang, 'provision.sectionOptions')}</legend>
                    <label className="flex cursor-pointer items-center gap-2.5 text-label">
                      <input type="checkbox" disabled={!isAdmin} checked={enableFirewall} onChange={(e) => setEnableFirewall(e.target.checked)} className="h-4 w-4 cursor-pointer accent-[var(--accent)]" />
                      <span>{translate(lang, 'provision.enableFirewall')}</span>
                    </label>
                    <label className="flex cursor-pointer items-center gap-2.5 text-label">
                      <input type="checkbox" disabled={!isAdmin} checked={rollbackOnFailure} onChange={(e) => setRollbackOnFailure(e.target.checked)} className="h-4 w-4 cursor-pointer accent-[var(--accent)]" />
                      <span>{translate(lang, 'provision.rollbackOnFailure')}</span>
                    </label>
                  </fieldset>

                  <div className="flex flex-wrap items-center justify-end gap-3 border-t pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                    <Button variant="secondary" icon={Server} loading={submittingKind === 'preflight'} disabled={!isAdmin || submitting} onClick={() => void handleRunPreflight()}>
                      {translate(lang, submittingKind === 'preflight' ? 'provision.submittingPreflight' : 'provision.runPreflight')}
                    </Button>
                    <Button type="submit" icon={Play} loading={submittingKind === 'provision'} disabled={!isAdmin || submitting}>
                      {translate(lang, submittingKind === 'provision' ? 'provision.submittingProvision' : 'provision.startProvision')}
                    </Button>
                  </div>
                </div>
              </Panel>
            </form>

            <div className="space-y-5 xl:col-span-7">
              <Panel
                title={translate(lang, 'provision.activeJobTitle')}
                actions={
                  <>
                    {activeJob && (
                      <StatusBadge variant={variantForStatus(activeJob.status)} dot pulse={activeJob.status === 'running'}>
                        {activeJob.kind} · {activeJob.status}
                      </StatusBadge>
                    )}
                    {activeJob && (
                      <StatusBadge variant={wsState === 'open' ? 'ok' : wsState === 'connecting' || wsState === 'polling' ? 'warn' : 'neutral'}>
                        {translate(lang, wsState === 'open' ? 'provision.wsLive' : wsState === 'connecting' ? 'provision.wsConnecting' : wsState === 'polling' ? 'provision.wsPolling' : 'provision.wsClosed')}
                      </StatusBadge>
                    )}
                  </>
                }
              >
                {activeJob ? (
                  <div className="space-y-4">
                    {activeJob.error && (
                      <Notice tone="danger">
                        <span className="font-mono-tabular">{activeJob.error}</span>
                      </Notice>
                    )}
                    <div className="flex flex-wrap items-center gap-3">
                      <label className="inline-flex cursor-pointer items-center gap-2 text-label" style={{ color: 'var(--text-secondary)' }}>
                        <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} className="h-4 w-4 cursor-pointer accent-[var(--accent)]" />
                        <span>{translate(lang, 'provision.autoScroll')}</span>
                      </label>
                      <Button
                        variant="quiet"
                        size="sm"
                        icon={ArrowDown}
                        onClick={() => {
                          if (terminalRef.current) terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
                        }}
                      >
                        {translate(lang, 'provision.scrollBottom')}
                      </Button>
                      <Button variant="quiet" size="sm" icon={RefreshCw} onClick={() => triggerStream(activeJob.id, true)}>
                        {translate(lang, 'provision.reconnectWs')}
                      </Button>
                    </div>

                    <div className="overflow-hidden rounded-ctl border" style={{ backgroundColor: 'var(--tile-dark-3)', borderColor: 'var(--border)' }}>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-b px-4 py-2.5 font-mono-tabular text-caption" style={{ borderColor: 'rgba(255, 255, 255, 0.12)', color: '#cccccc' }}>
                        <span>
                          <span style={{ color: '#2997ff' }}>ID:</span> {activeJob.id}
                        </span>
                        <span>
                          <span style={{ color: '#2997ff' }}>Host:</span> {activeJob.host}
                        </span>
                        {activeJob.node_name && (
                          <span>
                            <span style={{ color: '#2997ff' }}>Node:</span> {activeJob.node_name}
                          </span>
                        )}
                        {activeJob.node_role && (
                          <span>
                            <span style={{ color: '#2997ff' }}>Role:</span> {activeJob.node_role}
                          </span>
                        )}
                        {activeJob.arch && (
                          <span>
                            <span style={{ color: '#2997ff' }}>Arch:</span> {activeJob.arch}
                          </span>
                        )}
                      </div>
                      <div ref={terminalRef} className="h-80 overflow-y-auto p-4 font-mono-tabular text-caption leading-[1.6]" style={{ backgroundColor: 'var(--tile-dark-3)', color: '#ffffff' }}>
                        {activeLogs.length === 0 ? (
                          <span style={{ color: '#cccccc' }}>{translate(lang, activeJob.status === 'running' ? 'provision.waitingOutput' : 'provision.noLogsRecorded')}</span>
                        ) : (
                          activeLogs.map((line, i) => {
                            const isInfoLine =
                              line.startsWith('==>') ||
                              line.startsWith('[INFO]') ||
                              line.startsWith('INFO ') ||
                              line.includes('[preflight]') ||
                              line.includes('[provision]');
                            return (
                              <div key={`${i}-${line.slice(0, 16)}`} className="whitespace-pre-wrap break-words">
                                <span className="mr-3 select-none" style={{ color: '#cccccc', opacity: 0.55 }}>
                                  {String(i + 1).padStart(3, '0')}
                                </span>
                                <span style={{ color: isInfoLine ? '#2997ff' : '#ffffff' }}>{line}</span>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="py-6 text-center text-body" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'provision.noActiveJob')}
                  </div>
                )}
              </Panel>

              {activeJob?.preflight && (
                <Panel
                  title={translate(lang, 'provision.preflightReportTitle')}
                  actions={
                    <StatusBadge variant={activeJob.preflight.bind9_detected ? 'warn' : 'ok'}>
                      {translate(lang, activeJob.preflight.bind9_detected ? 'provision.bind9Detected' : 'provision.bind9NotDetected')}
                      {activeJob.preflight.bind9_service_name ? ` (${activeJob.preflight.bind9_service_name})` : ''}
                    </StatusBadge>
                  }
                >
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                      {infoCell(translate(lang, 'provision.distro'), activeJob.preflight.distro || '-')}
                      {infoCell(translate(lang, 'provision.pkgMgr'), activeJob.preflight.package_manager || '-')}
                      {infoCell(translate(lang, 'provision.arch'), activeJob.preflight.arch || '-')}
                      {infoCell(translate(lang, 'provision.unbound'), translate(lang, activeJob.preflight.unbound_installed ? 'provision.installed' : 'provision.notInstalled'))}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-label">
                      <span className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                        {translate(lang, 'provision.portsTitle')}:
                      </span>
                      {([
                        [':53', activeJob.preflight.port_53_busy],
                        [':80', activeJob.preflight.port_80_busy],
                        [':443', activeJob.preflight.port_443_busy],
                      ] as const).map(([lbl, busy]) => (
                        <StatusBadge key={lbl} variant={busy ? 'warn' : 'ok'}>
                          {lbl} {translate(lang, busy ? 'provision.portBusy' : 'provision.portFree')}
                        </StatusBadge>
                      ))}
                    </div>
                    {activeJob.preflight.bind9_detected && (
                      <Notice tone="warn" title={translate(lang, 'provision.bind9MigrationNote')}>
                        {preflightReverseZones.length > 0 && (
                          <span className="font-mono-tabular">
                            {translate(lang, 'provision.reverseZoneFiles')}: {preflightReverseZones.join(', ')}
                          </span>
                        )}
                      </Notice>
                    )}
                    {preflightWarnings.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-caption font-semibold" style={{ color: 'var(--warn)' }}>
                          {translate(lang, 'provision.warnings')}
                        </div>
                        <ul className="m-0 space-y-1 pl-5 text-label" style={{ color: 'var(--text-secondary)' }}>
                          {preflightWarnings.map((w, idx) => (
                            <li key={idx}>{w}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </Panel>
              )}

              {activeJob?.result && (
                <Panel
                  title={translate(lang, 'provision.resultTitle')}
                  actions={
                    <StatusBadge variant={variantForStatus(activeJob.result.status)} dot>
                      {activeJob.result.status}
                    </StatusBadge>
                  }
                >
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      {infoCell('Node', `${activeJob.result.node_name} (${activeJob.result.arch})`)}
                      {infoCell(translate(lang, 'provision.importedReverseZones'), String(importedReverseZones.length))}
                      {infoCell(translate(lang, 'provision.rollbackPerformed'), translate(lang, activeJob.result.rollback_performed ? 'provision.yes' : 'provision.no'))}
                    </div>
                    {activeJob.result.bind9_backup_path && (
                      <div className="font-mono-tabular text-label" style={{ color: 'var(--text-secondary)' }}>
                        {translate(lang, 'provision.bind9BackupPath')}: {activeJob.result.bind9_backup_path}
                      </div>
                    )}
                    {importedReverseZones.length > 0 && (
                      <Notice tone="warn">
                        {translate(lang, 'provision.importedReverseNote')} ({importedReverseZones.map((z) => z.zone.zone).join(', ')})
                      </Notice>
                    )}
                  </div>
                </Panel>
              )}
            </div>
          </div>

          <Panel
            flush
            title={`${translate(lang, 'provision.jobHistoryTitle')} (${jobs.length})`}
            actions={
              <Button variant="secondary" size="sm" icon={RefreshCw} loading={jobsLoading} disabled={!isAdmin} onClick={() => void loadJobs()}>
                {translate(lang, 'shell.refresh')}
              </Button>
            }
          >
            <DataTable
              caption={translate(lang, 'provision.jobHistoryTitle')}
              columns={jobColumns}
              rows={jobs}
              rowKey={(job) => job.id}
              loading={jobsLoading && jobs.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'provision.emptyJobs'), hint: translate(lang, isAdmin ? 'provision.emptyJobsHint' : 'provision.emptyJobsViewer') }}
            />
          </Panel>
        </div>
      )}
    </div>
  );
}
