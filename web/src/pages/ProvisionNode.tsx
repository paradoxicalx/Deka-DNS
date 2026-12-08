import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  Check,
  CheckCircle2,
  Copy,
  Eraser,
  HardDriveUpload,
  KeyRound,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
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

  const inputClass =
    'w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none transition-colors disabled:opacity-50';
  const inputStyle = {
    backgroundColor: 'var(--bg-inset)',
    borderColor: 'var(--border)',
    color: 'var(--text-primary)',
  };
  const labelClass = 'mb-1.5 block text-[13px] font-semibold';

  return (
    <div className="space-y-6">
      {/* Editorial Header */}
      <header className="flex flex-wrap items-end justify-between gap-4 pt-1">
        <div className="min-w-0 space-y-1.5">
          <div className="flex items-center gap-2.5">
            <HardDriveUpload className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'provision.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'provision.help')} />
          </div>
          <p className="m-0 max-w-2xl text-[14px] leading-[1.47]" style={{ color: 'var(--text-muted)' }}>
            {lang === 'id'
              ? 'Terbitkan token bootstrap cluster atau jalankan zero-touch SSH provisioner untuk node Linux baru.'
              : 'Issue bootstrap join tokens or run the zero-touch SSH provisioner to onboard new Linux cluster nodes.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!isAdmin && (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
          <StatusBadge variant="info" dot>
            {overview ? `${overview.online_nodes}/${overview.total_nodes} ${translate(lang, 'shell.online')}` : '-'}
          </StatusBadge>
        </div>
      </header>

      {/* Admin-only RBAC Banner */}
      {!isAdmin && (
        <div
          className="flex items-start gap-3 rounded-[18px] border px-6 py-4 text-[14px]"
          style={{
            backgroundColor: 'var(--warn-soft)',
            borderColor: 'color-mix(in srgb, var(--warn) 32%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <ShieldAlert className="h-5 w-5 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <div className="font-semibold tracking-[-0.015em]">{translate(lang, 'provision.adminOnlyTitle')}</div>
            <div className="text-[13px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
              {translate(lang, 'provision.adminOnlyDesc')} ({user.username}: {user.role})
            </div>
          </div>
        </div>
      )}

      {/* Apple Pill Segmented Tabs */}
      <div className="flex flex-wrap items-center">
        <div
          className="inline-flex flex-wrap items-center gap-1 rounded-full border p-1"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <button
            type="button"
            onClick={() => setTab('token')}
            className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
            style={{
              backgroundColor: tab === 'token' ? 'var(--accent)' : 'transparent',
              color: tab === 'token' ? 'var(--on-accent)' : 'var(--text-secondary)',
              fontWeight: tab === 'token' ? 600 : 400,
            }}
          >
            <KeyRound className="h-4 w-4 shrink-0" />
            <span>{translate(lang, 'provision.tabToken')}</span>
          </button>
          <button
            type="button"
            onClick={() => setTab('ssh')}
            className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
            style={{
              backgroundColor: tab === 'ssh' ? 'var(--accent)' : 'transparent',
              color: tab === 'ssh' ? 'var(--on-accent)' : 'var(--text-secondary)',
              fontWeight: tab === 'ssh' ? 600 : 400,
            }}
          >
            <Terminal className="h-4 w-4 shrink-0" />
            <span>{translate(lang, 'provision.tabSsh')}</span>
          </button>
        </div>
      </div>

      {/* TAB 1: Join via Token */}
      {tab === 'token' && (
        <div className="space-y-6">
          {/* Generator Form */}
          <form
            onSubmit={(e) => void handleGenerateToken(e)}
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'provision.tokenGenTitle')}
              </span>
            </div>

            <div className="p-6 space-y-6">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.tokenTtl')}
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="number"
                      min={60}
                      max={2592000}
                      disabled={!isAdmin}
                      value={ttlSeconds}
                      onChange={(e) => setTtlSeconds(e.target.value)}
                      className={inputClass}
                      style={inputStyle}
                    />
                    <select
                      aria-label="TTL preset"
                      disabled={!isAdmin}
                      value={['900', '3600', '86400', '604800'].includes(ttlSeconds) ? ttlSeconds : ''}
                      onChange={(e) => {
                        if (e.target.value) setTtlSeconds(e.target.value);
                      }}
                      className="shrink-0 rounded-[11px] border px-3 py-2 text-[14px] font-mono-tabular outline-none transition-colors disabled:opacity-50"
                      style={{
                        backgroundColor: 'var(--bg-surface-2)',
                        borderColor: 'var(--border)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      <option value="">custom</option>
                      <option value="900">15m</option>
                      <option value="3600">1h</option>
                      <option value="86400">24h</option>
                      <option value="604800">7d</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.tokenMaxUses')}
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    disabled={!isAdmin}
                    value={maxUses}
                    onChange={(e) => setMaxUses(e.target.value)}
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.tokenSnippetName')}
                  </label>
                  <input
                    type="text"
                    disabled={!isAdmin}
                    value={snippetNodeName}
                    onChange={(e) => setSnippetNodeName(e.target.value)}
                    placeholder="ns2"
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.tokenSnippetAddr')}
                  </label>
                  <input
                    type="text"
                    disabled={!isAdmin}
                    value={snippetAdvAddr}
                    onChange={(e) => setSnippetAdvAddr(e.target.value)}
                    placeholder="10.10.0.12:8443"
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.tokenSnippetRole')}
                  </label>
                  <select
                    disabled={!isAdmin}
                    value={snippetRole}
                    onChange={(e) => setSnippetRole(e.target.value as NodeRole)}
                    className={inputClass}
                    style={inputStyle}
                  >
                    <option value="resolver">resolver</option>
                    <option value="rpz_mirror">rpz_mirror</option>
                    <option value="rpz_puller">rpz_puller</option>
                  </select>
                </div>
              </div>

              <div className="flex items-center justify-end gap-3">
                <button
                  type="submit"
                  disabled={!isAdmin || creatingToken}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  {creatingToken ? (
                    <RefreshCw className="h-4 w-4 animate-spin" />
                  ) : (
                    <KeyRound className="h-4 w-4" />
                  )}
                  <span>
                    {translate(lang, creatingToken ? 'provision.generatingToken' : 'provision.generateTokenBtn')}
                  </span>
                </button>
              </div>
            </div>
          </form>

          {/* One-Time Generated Token Banner */}
          {createdToken && (
            <div
              className="rounded-[18px] border p-6 space-y-4"
              style={{
                backgroundColor: 'var(--ok-soft)',
                borderColor: 'color-mix(in srgb, var(--ok) 35%, transparent)',
              }}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 text-[15px] font-semibold tracking-[-0.015em]" style={{ color: 'var(--ok)' }}>
                  <CheckCircle2 className="h-5 w-5 shrink-0" />
                  <span>{translate(lang, 'provision.tokenCreatedTitle')}</span>
                  <span className="font-mono-tabular text-[12px] font-normal opacity-80">
                    ({createdToken.meta.id})
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setCreatedToken(null)}
                  aria-label={translate(lang, 'common.close')}
                  className="apple-pressable rounded-full p-1 hover:opacity-80 cursor-pointer"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <p className="m-0 text-[13px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'provision.tokenCreatedWarn')}
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <code
                  className="flex-1 min-w-[240px] break-all rounded-[11px] border px-3.5 py-2 text-[13px] font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  {createdToken.token}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    void copyText(createdToken.token).then((ok) => {
                      if (ok) setCopiedTarget('token');
                    });
                  }}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  {copiedTarget === 'token' ? (
                    <Check className="h-4 w-4" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                  <span>{translate(lang, copiedTarget === 'token' ? 'provision.copied' : 'provision.copyToken')}</span>
                </button>
              </div>

              <div className="space-y-2">
                <div className="text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'provision.cliSnippetLabel')}
                </div>
                <div className="flex flex-wrap items-start gap-3">
                  <pre
                    className="m-0 flex-1 min-w-[260px] overflow-x-auto rounded-[11px] border p-3.5 text-[13px] leading-[1.5] font-mono-tabular"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  >
                    {cliSnippet}
                  </pre>
                  <button
                    type="button"
                    onClick={() => {
                      void copyText(cliSnippet).then((ok) => {
                        if (ok) setCopiedTarget('cli');
                      });
                    }}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-4 py-2 text-[14px] font-normal cursor-pointer"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {copiedTarget === 'cli' ? (
                      <Check className="h-4 w-4" style={{ color: 'var(--ok)' }} />
                    ) : (
                      <Copy className="h-4 w-4" />
                    )}
                    <span>{translate(lang, copiedTarget === 'cli' ? 'provision.copied' : 'provision.copyCli')}</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Error Banner */}
          {tokensError && (
            <div
              className="flex items-center gap-2.5 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                color: 'var(--danger)',
              }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{tokensError}</span>
            </div>
          )}

          {/* Existing Join Tokens Table */}
          <div
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'provision.tokensListTitle')} ({tokens.length})
              </span>
              <button
                type="button"
                disabled={!isAdmin || tokensLoading}
                onClick={() => void loadTokens()}
                className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-1.5 text-[13px] font-normal disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${tokensLoading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr
                    className="border-b text-[11px] font-semibold uppercase tracking-[0.04em]"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--divider-soft)',
                      color: 'var(--text-muted)',
                    }}
                  >
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colTokenId')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colCreatedBy')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colCreatedAt')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colExpiresAt')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colUses')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colStatus')}</th>
                    <th className="px-6 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  {tokens.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-6 py-8 text-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                        {tokensLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    tokens.map((tok) => {
                      const st = getTokenStatus(tok, nowSec);
                      const canRevoke = isAdmin && !tok.revoked;
                      return (
                        <tr key={tok.id} style={{ borderColor: 'var(--divider-soft)' }}>
                          <td className="px-6 py-3.5 font-semibold">{tok.id}</td>
                          <td className="px-6 py-3.5">{tok.created_by}</td>
                          <td className="px-6 py-3.5" style={{ color: 'var(--text-secondary)' }}>
                            {formatUnixTime(tok.created_at)}
                          </td>
                          <td className="px-6 py-3.5" style={{ color: 'var(--text-secondary)' }}>
                            {formatUnixTime(tok.expires_at)}
                          </td>
                          <td className="px-6 py-3.5">
                            {tok.used_count} / {tok.max_uses}
                          </td>
                          <td className="px-6 py-3.5">
                            <StatusBadge variant={st.variant} dot>
                              {translate(lang, st.labelKey)}
                            </StatusBadge>
                          </td>
                          <td className="px-6 py-3.5 text-right">
                            <button
                              type="button"
                              disabled={!canRevoke || revokingId === tok.id}
                              onClick={() => void handleRevokeToken(tok.id)}
                              className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-[12px] font-normal disabled:opacity-40 cursor-pointer"
                              style={{
                                backgroundColor: 'var(--danger-soft)',
                                borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                                color: 'var(--danger)',
                              }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>{translate(lang, 'provision.revokeToken')}</span>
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

      {/* TAB 2: Zero-Touch SSH Provisioner */}
      {tab === 'ssh' && (
        <div className="space-y-6">
          {/* RAM-only Credentials Security Notice */}
          <div
            className="flex flex-wrap items-center justify-between gap-4 rounded-[18px] border px-6 py-4"
            style={{
              backgroundColor: 'var(--info-soft)',
              borderColor: 'color-mix(in srgb, var(--info) 28%, transparent)',
            }}
          >
            <div className="flex items-start gap-3 min-w-0 flex-1">
              <ShieldCheck className="h-5 w-5 shrink-0 mt-0.5" style={{ color: 'var(--info)' }} />
              <div className="space-y-0.5">
                <div className="text-[14px] font-semibold tracking-[-0.015em]" style={{ color: 'var(--info)' }}>
                  {translate(lang, 'provision.ramNoticeTitle')}
                </div>
                <div className="text-[13px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'provision.ramNoticeDesc')}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={clearSecretsFromRam}
              className="apple-pressable inline-flex items-center gap-2 rounded-[11px] border px-4 py-2 text-[13px] font-normal cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              <Eraser className="h-4 w-4" />
              <span>{translate(lang, 'provision.clearSecrets')}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            {/* Left: Target VPS & Node Form */}
            <form
              onSubmit={(e) => void handleStartProvision(e)}
              className="xl:col-span-5 overflow-hidden rounded-[18px] border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            >
              <div
                className="flex items-center justify-between border-b px-6 py-4"
                style={{ borderColor: 'var(--divider-soft)' }}
              >
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'provision.targetFormTitle')}
                </span>
              </div>

              <div className="p-6 space-y-5">
                {sshError && (
                  <div
                    className="flex items-start gap-2.5 rounded-[11px] border px-4 py-3 text-[13px] font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--danger-soft)',
                      borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                      color: 'var(--danger)',
                    }}
                  >
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                    <span className="break-words">{sshError}</span>
                  </div>
                )}

                {/* SSH Connection */}
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-12">
                  <div className="sm:col-span-6">
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.host')} *
                    </label>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={host}
                      onChange={(e) => setHost(e.target.value)}
                      placeholder="103.180.196.10"
                      className={inputClass}
                      style={inputStyle}
                    />
                  </div>

                  <div className="sm:col-span-2">
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.port')}
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      disabled={!isAdmin}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                      className={inputClass}
                      style={inputStyle}
                    />
                  </div>

                  <div className="sm:col-span-4">
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.username')}
                    </label>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="root"
                      className={inputClass}
                      style={inputStyle}
                    />
                  </div>
                </div>

                {/* Auth Method */}
                <div className="space-y-3">
                  <label className="block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.authMethod')}
                  </label>
                  <div className="flex flex-wrap gap-2">
                    {(['password', 'key', 'both'] as const).map((m) => {
                      const active = authMethod === m;
                      return (
                        <button
                          key={m}
                          type="button"
                          disabled={!isAdmin}
                          onClick={() => setAuthMethod(m)}
                          className="apple-pressable rounded-full border px-3.5 py-1.5 text-[13px] disabled:opacity-50 cursor-pointer"
                          style={{
                            backgroundColor: active ? 'var(--accent-soft)' : 'var(--bg-surface-2)',
                            borderColor: active ? 'var(--accent)' : 'var(--border)',
                            color: active ? 'var(--accent)' : 'var(--text-secondary)',
                            fontWeight: active ? 600 : 400,
                          }}
                        >
                          {translate(
                            lang,
                            m === 'password'
                              ? 'provision.authPassword'
                              : m === 'key'
                                ? 'provision.authKey'
                                : 'provision.authBoth',
                          )}
                        </button>
                      );
                    })}
                  </div>

                  {(authMethod === 'password' || authMethod === 'both') && (
                    <div>
                      <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                        {translate(lang, 'provision.password')}
                      </label>
                      <input
                        type="password"
                        autoComplete="new-password"
                        disabled={!isAdmin}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className={inputClass}
                        style={inputStyle}
                      />
                    </div>
                  )}

                  {(authMethod === 'key' || authMethod === 'both') && (
                    <div className="space-y-3">
                      <div>
                        <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                          {translate(lang, 'provision.privateKeyPem')}
                        </label>
                        <textarea
                          rows={3}
                          spellCheck={false}
                          disabled={!isAdmin}
                          value={privateKeyPem}
                          onChange={(e) => setPrivateKeyPem(e.target.value)}
                          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                          className="w-full rounded-[11px] border px-3.5 py-2 text-[13px] font-mono-tabular outline-none transition-colors disabled:opacity-50"
                          style={inputStyle}
                        />
                      </div>
                      <div>
                        <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                          {translate(lang, 'provision.passphrase')}
                        </label>
                        <input
                          type="password"
                          autoComplete="new-password"
                          disabled={!isAdmin}
                          value={passphrase}
                          onChange={(e) => setPassphrase(e.target.value)}
                          className={inputClass}
                          style={inputStyle}
                        />
                      </div>
                    </div>
                  )}
                </div>

                {/* Host Key Verification */}
                <div
                  className="space-y-3 rounded-[14px] border p-4"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                >
                  <div>
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.hostKeyFingerprint')}
                    </label>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={hostKeyFingerprint}
                      onChange={(e) => setHostKeyFingerprint(e.target.value)}
                      placeholder="SHA256:..."
                      className={inputClass}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                  <label className="flex items-center gap-2.5 text-[13px] cursor-pointer" style={{ color: 'var(--text-secondary)' }}>
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={trustHostKey}
                      onChange={(e) => setTrustHostKey(e.target.checked)}
                      className="h-4 w-4 accent-[#0066cc] cursor-pointer"
                    />
                    <span>{translate(lang, 'provision.trustHostKey')}</span>
                  </label>
                </div>

                {/* Node Identity */}
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.nodeName')}
                    </label>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={nodeName}
                      onChange={(e) => setNodeName(e.target.value)}
                      placeholder="ns2-jkt"
                      className={inputClass}
                      style={inputStyle}
                    />
                  </div>

                  <div>
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.advertiseAddr')}
                    </label>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={advertiseAddr}
                      onChange={(e) => setAdvertiseAddr(e.target.value)}
                      placeholder="10.10.0.12:8443"
                      className={inputClass}
                      style={inputStyle}
                    />
                  </div>

                  <div>
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.nodeRole')}
                    </label>
                    <select
                      disabled={!isAdmin}
                      value={nodeRole}
                      onChange={(e) => setNodeRole(e.target.value as NodeRole)}
                      className={inputClass}
                      style={inputStyle}
                    >
                      <option value="resolver">resolver</option>
                      <option value="rpz_mirror">rpz_mirror</option>
                      <option value="rpz_puller">rpz_puller</option>
                    </select>
                  </div>

                  <div>
                    <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.binaryArch')}
                    </label>
                    <select
                      disabled={!isAdmin}
                      value={binaryArch}
                      onChange={(e) => setBinaryArch(e.target.value)}
                      className={inputClass}
                      style={inputStyle}
                    >
                      <option value="">{translate(lang, 'provision.archAuto')}</option>
                      <option value="amd64">amd64 (x86_64)</option>
                      <option value="arm64">arm64 (aarch64)</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className={labelClass} style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'provision.joinTokenOptional')}
                  </label>
                  <input
                    type="password"
                    autoComplete="off"
                    disabled={!isAdmin}
                    value={joinToken}
                    onChange={(e) => setJoinToken(e.target.value)}
                    placeholder="deka_join_..."
                    className={inputClass}
                    style={inputStyle}
                  />
                </div>

                <div className="space-y-2.5 text-[13px]" style={{ color: 'var(--text-secondary)' }}>
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={enableFirewall}
                      onChange={(e) => setEnableFirewall(e.target.checked)}
                      className="h-4 w-4 accent-[#0066cc] cursor-pointer"
                    />
                    <span>{translate(lang, 'provision.enableFirewall')}</span>
                  </label>
                  <label className="flex items-center gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={rollbackOnFailure}
                      onChange={(e) => setRollbackOnFailure(e.target.checked)}
                      className="h-4 w-4 accent-[#0066cc] cursor-pointer"
                    />
                    <span>{translate(lang, 'provision.rollbackOnFailure')}</span>
                  </label>
                </div>

                <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
                  <button
                    type="button"
                    disabled={!isAdmin || submittingKind !== null}
                    onClick={() => void handleRunPreflight()}
                    className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                  >
                    {submittingKind === 'preflight' ? (
                      <RefreshCw className="h-4 w-4 animate-spin" />
                    ) : (
                      <Server className="h-4 w-4" />
                    )}
                    <span>
                      {translate(
                        lang,
                        submittingKind === 'preflight' ? 'provision.submittingPreflight' : 'provision.runPreflight',
                      )}
                    </span>
                  </button>

                  <button
                    type="submit"
                    disabled={!isAdmin || submittingKind !== null}
                    className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                  >
                    {submittingKind === 'provision' ? (
                      <RefreshCw className="h-4 w-4 animate-spin" />
                    ) : (
                      <Play className="h-4 w-4" />
                    )}
                    <span>
                      {translate(
                        lang,
                        submittingKind === 'provision' ? 'provision.submittingProvision' : 'provision.startProvision',
                      )}
                    </span>
                  </button>
                </div>
              </div>
            </form>

            {/* Right: Live WebSocket Terminal + Preflight / Provision Report */}
            <div className="xl:col-span-7 space-y-6">
              <div
                className="overflow-hidden rounded-[18px] border"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
              >
                <div
                  className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
                  style={{ borderColor: 'var(--divider-soft)' }}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Terminal className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
                    <span className="text-[17px] font-semibold tracking-[-0.02em] truncate">
                      {translate(lang, 'provision.activeJobTitle')}
                    </span>
                    {activeJob && (
                      <StatusBadge variant={variantForStatus(activeJob.status)} dot pulse={activeJob.status === 'running'}>
                        {activeJob.kind} · {activeJob.status}
                      </StatusBadge>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    {activeJob && (
                      <StatusBadge
                        variant={
                          wsState === 'open'
                            ? 'ok'
                            : wsState === 'connecting' || wsState === 'polling'
                              ? 'warn'
                              : 'neutral'
                        }
                      >
                        {wsState === 'open'
                          ? translate(lang, 'provision.wsLive')
                          : wsState === 'connecting'
                            ? translate(lang, 'provision.wsConnecting')
                            : wsState === 'polling'
                              ? translate(lang, 'provision.wsPolling')
                              : translate(lang, 'provision.wsClosed')}
                      </StatusBadge>
                    )}

                    <label className="inline-flex items-center gap-1.5 text-[12px] cursor-pointer" style={{ color: 'var(--text-secondary)' }}>
                      <input
                        type="checkbox"
                        checked={autoScroll}
                        onChange={(e) => setAutoScroll(e.target.checked)}
                        className="h-4 w-4 accent-[#0066cc] cursor-pointer"
                      />
                      <span>{translate(lang, 'provision.autoScroll')}</span>
                    </label>

                    <button
                      type="button"
                      disabled={!activeJob}
                      onClick={() => {
                        if (terminalRef.current) {
                          terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
                        }
                      }}
                      className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-[12px] font-normal disabled:opacity-40 cursor-pointer"
                      style={{
                        backgroundColor: 'var(--bg-surface)',
                        borderColor: 'var(--border)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                      <span>{translate(lang, 'provision.scrollBottom')}</span>
                    </button>

                    {activeJob && (
                      <button
                        type="button"
                        onClick={() => triggerStream(activeJob.id, true)}
                        className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-[12px] font-normal cursor-pointer"
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          borderColor: 'var(--border)',
                          color: 'var(--text-secondary)',
                        }}
                      >
                        <RefreshCw className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                        <span>{translate(lang, 'provision.reconnectWs')}</span>
                      </button>
                    )}
                  </div>
                </div>

                {activeJob ? (
                  <div className="p-6 space-y-4">
                    {activeJob.error && (
                      <div
                        className="rounded-[11px] border px-4 py-3 text-[13px] font-mono-tabular"
                        style={{
                          backgroundColor: 'var(--danger-soft)',
                          borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                          color: 'var(--danger)',
                        }}
                      >
                        {activeJob.error}
                      </div>
                    )}

                    {/* Apple Near-Black Tile 3 Live Log Terminal */}
                    <div
                      className="overflow-hidden rounded-[18px] border"
                      style={{
                        backgroundColor: 'var(--tile-dark-3)',
                        borderColor: 'var(--border)',
                      }}
                    >
                      <div
                        className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-b px-4 py-2.5 text-[12px] font-mono-tabular"
                        style={{
                          borderColor: 'rgba(255, 255, 255, 0.12)',
                          color: '#cccccc',
                        }}
                      >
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
                        <span>
                          <span style={{ color: '#2997ff' }}>Actor:</span> {activeJob.created_by}
                        </span>
                      </div>

                      <div
                        ref={terminalRef}
                        className="h-80 overflow-y-auto p-4 text-[12.5px] leading-[1.6] font-mono-tabular"
                        style={{
                          backgroundColor: 'var(--tile-dark-3)',
                          color: '#ffffff',
                        }}
                      >
                        {activeLogs.length === 0 ? (
                          <span style={{ color: '#cccccc' }}>
                            {translate(
                              lang,
                              activeJob.status === 'running' ? 'provision.waitingOutput' : 'provision.noLogsRecorded',
                            )}
                          </span>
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
                  <div className="p-10 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'provision.noActiveJob')}
                  </div>
                )}
              </div>

              {/* Structured Preflight Report */}
              {activeJob?.preflight && (
                <div
                  className="rounded-[18px] border p-6 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="text-[17px] font-semibold tracking-[-0.02em]">
                      {translate(lang, 'provision.preflightReportTitle')}
                    </span>
                    <StatusBadge variant={activeJob.preflight.bind9_detected ? 'warn' : 'ok'}>
                      {translate(
                        lang,
                        activeJob.preflight.bind9_detected ? 'provision.bind9Detected' : 'provision.bind9NotDetected',
                      )}
                      {activeJob.preflight.bind9_service_name ? ` (${activeJob.preflight.bind9_service_name})` : ''}
                    </StatusBadge>
                  </div>

                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-[13px] font-mono-tabular">
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.distro')}
                      </div>
                      <div className="font-semibold mt-1">{activeJob.preflight.distro || '-'}</div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.pkgMgr')}
                      </div>
                      <div className="font-semibold mt-1">{activeJob.preflight.package_manager || '-'}</div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.arch')}
                      </div>
                      <div className="font-semibold mt-1">{activeJob.preflight.arch || '-'}</div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.unbound')}
                      </div>
                      <div className="font-semibold mt-1">
                        {translate(lang, activeJob.preflight.unbound_installed ? 'provision.installed' : 'provision.notInstalled')}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-[13px]">
                    <span className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.portsTitle')}:
                    </span>
                    <StatusBadge variant={activeJob.preflight.port_53_busy ? 'warn' : 'ok'}>
                      :53 {translate(lang, activeJob.preflight.port_53_busy ? 'provision.portBusy' : 'provision.portFree')}
                    </StatusBadge>
                    <StatusBadge variant={activeJob.preflight.port_80_busy ? 'warn' : 'ok'}>
                      :80 {translate(lang, activeJob.preflight.port_80_busy ? 'provision.portBusy' : 'provision.portFree')}
                    </StatusBadge>
                    <StatusBadge variant={activeJob.preflight.port_443_busy ? 'warn' : 'ok'}>
                      :443 {translate(lang, activeJob.preflight.port_443_busy ? 'provision.portBusy' : 'provision.portFree')}
                    </StatusBadge>
                  </div>

                  {activeJob.preflight.bind9_detected && (
                    <div
                      className="rounded-[11px] border p-4 text-[13px] space-y-1.5"
                      style={{
                        backgroundColor: 'var(--warn-soft)',
                        borderColor: 'color-mix(in srgb, var(--warn) 35%, transparent)',
                      }}
                    >
                      <div className="font-semibold" style={{ color: 'var(--warn)' }}>
                        {translate(lang, 'provision.bind9MigrationNote')}
                      </div>
                      {preflightReverseZones.length > 0 && (
                        <div className="font-mono-tabular" style={{ color: 'var(--text-primary)' }}>
                          {translate(lang, 'provision.reverseZoneFiles')}: {preflightReverseZones.join(', ')}
                        </div>
                      )}
                    </div>
                  )}

                  {preflightWarnings.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[12px] font-semibold" style={{ color: 'var(--warn)' }}>
                        {translate(lang, 'provision.warnings')}
                      </div>
                      <ul className="m-0 pl-5 text-[13px] space-y-1" style={{ color: 'var(--text-secondary)' }}>
                        {preflightWarnings.map((w, idx) => (
                          <li key={idx}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {/* Structured Provision Result */}
              {activeJob?.result && (
                <div
                  className="rounded-[18px] border p-6 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="text-[17px] font-semibold tracking-[-0.02em]">
                      {translate(lang, 'provision.resultTitle')}
                    </span>
                    <StatusBadge variant={variantForStatus(activeJob.result.status)} dot>
                      {activeJob.result.status}
                    </StatusBadge>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-[13px] font-mono-tabular">
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        Node
                      </div>
                      <div className="font-semibold mt-1">
                        {activeJob.result.node_name} ({activeJob.result.arch})
                      </div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.importedReverseZones')}
                      </div>
                      <div className="font-semibold mt-1">{importedReverseZones.length}</div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'provision.rollbackPerformed')}
                      </div>
                      <div className="font-semibold mt-1">
                        {translate(lang, activeJob.result.rollback_performed ? 'provision.yes' : 'provision.no')}
                      </div>
                    </div>
                  </div>

                  {activeJob.result.bind9_backup_path && (
                    <div className="text-[13px] font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'provision.bind9BackupPath')}: {activeJob.result.bind9_backup_path}
                    </div>
                  )}

                  {importedReverseZones.length > 0 && (
                    <div
                      className="rounded-[11px] border px-4 py-3 text-[13px]"
                      style={{
                        backgroundColor: 'var(--warn-soft)',
                        borderColor: 'color-mix(in srgb, var(--warn) 35%, transparent)',
                        color: 'var(--warn)',
                      }}
                    >
                      {translate(lang, 'provision.importedReverseNote')} (
                      {importedReverseZones.map((z) => z.zone.zone).join(', ')})
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Job History List */}
          <div
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'provision.jobHistoryTitle')} ({jobs.length})
              </span>
              <button
                type="button"
                disabled={!isAdmin || jobsLoading}
                onClick={() => void loadJobs()}
                className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-1.5 text-[13px] font-normal disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${jobsLoading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr
                    className="border-b text-[11px] font-semibold uppercase tracking-[0.04em]"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--divider-soft)',
                      color: 'var(--text-muted)',
                    }}
                  >
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colJobId')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colKind')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colTarget')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colStatus')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colCreatedBy')}</th>
                    <th className="px-6 py-3 font-semibold">{translate(lang, 'provision.colCreated')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  {jobs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-6 py-8 text-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                        {jobsLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    jobs.map((job) => {
                      const selected = activeJob?.id === job.id;
                      return (
                        <tr
                          key={job.id}
                          onClick={() => void handleSelectJob(job.id)}
                          className="cursor-pointer transition-colors hover:opacity-90"
                          style={{
                            backgroundColor: selected ? 'var(--accent-soft)' : 'transparent',
                            borderColor: 'var(--divider-soft)',
                          }}
                        >
                          <td className="px-6 py-3.5 font-semibold">{job.id.slice(0, 8)}...</td>
                          <td className="px-6 py-3.5">{job.kind}</td>
                          <td className="px-6 py-3.5">
                            {job.host}
                            {job.node_name ? ` (${job.node_name})` : ''}
                          </td>
                          <td className="px-6 py-3.5">
                            <StatusBadge variant={variantForStatus(job.status)} dot pulse={job.status === 'running'}>
                              {job.status}
                            </StatusBadge>
                          </td>
                          <td className="px-6 py-3.5">{job.created_by}</td>
                          <td className="px-6 py-3.5" style={{ color: 'var(--text-secondary)' }}>
                            {formatUnixTime(job.created_at)}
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
    </div>
  );
}
