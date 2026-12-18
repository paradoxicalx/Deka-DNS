import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, Maximize2, Minimize2, RefreshCw, Terminal as TerminalIcon, Trash2, Unplug, Wrench } from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuthMeResponse, ClusterOverview, Peer, TerminalDiagnosticsResponse } from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { Field, Select } from '../components/ui/Field';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';

interface TerminalPageProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string) => void;
}

type ConnState = 'connecting' | 'connected' | 'disconnected' | 'error';

const QUICK_COMMANDS: Array<{ label: string; cmd: string }> = [
  { label: 'Service Status', cmd: 'systemctl status deka-dns deka-edge unbound --no-pager' },
  { label: 'deka-dns Logs', cmd: 'journalctl -u deka-dns -n 40 --no-pager' },
  { label: 'deka-edge Logs', cmd: 'journalctl -u deka-edge -n 40 --no-pager' },
  { label: 'Ports (:53/:8443)', cmd: 'ss -tulnp | grep -E ":53|:8443"' },
  { label: 'Disk & Memory', cmd: 'df -h && free -h' },
];

export function TerminalPage({
  lang,
  user,
  overview,
  peers,
  selectedNodeId,
  onSelectNode,
}: TerminalPageProps) {
  const isAdmin = user.role === 'admin';

  const nodeOptions = useMemo(() => {
    const map = new Map<string, { id: string; name: string; role: string; online: boolean }>();
    for (const p of peers) {
      map.set(p.node_id, {
        id: p.node_id,
        name: p.name || p.node_id,
        role: p.role || 'resolver',
        online: p.status === 'online',
      });
    }
    if (overview) {
      for (const n of overview.nodes) {
        map.set(n.node_id, {
          id: n.node_id,
          name: n.name || n.node_id,
          role: n.role || 'resolver',
          online: true,
        });
      }
      for (const u of overview.unreachable) {
        const cur = map.get(u.node_id);
        map.set(u.node_id, {
          id: u.node_id,
          name: u.name || cur?.name || u.node_id,
          role: cur?.role || 'resolver',
          online: false,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name));
  }, [overview, peers]);

  const [autoNodeId, setAutoNodeId] = useState<string>('');

  useEffect(() => {
    if (!selectedNodeId && !autoNodeId && nodeOptions.length > 0) {
      const picked = nodeOptions.find((n) => n.online)?.id ?? nodeOptions[0].id;
      setAutoNodeId(picked);
    }
  }, [autoNodeId, nodeOptions, selectedNodeId]);

  const activeNodeId = useMemo(() => {
    if (selectedNodeId && nodeOptions.some((n) => n.id === selectedNodeId)) {
      return selectedNodeId;
    }
    if (autoNodeId && nodeOptions.some((n) => n.id === autoNodeId)) {
      return autoNodeId;
    }
    return nodeOptions.find((n) => n.online)?.id ?? nodeOptions[0]?.id ?? '';
  }, [autoNodeId, nodeOptions, selectedNodeId]);

  const activeNode = nodeOptions.find((n) => n.id === activeNodeId) ?? null;

  const [connState, setConnState] = useState<ConnState>('disconnected');
  const [connMeta, setConnMeta] = useState<string>('');
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const [sessionNonce, setSessionNonce] = useState(0);

  const [diag, setDiag] = useState<TerminalDiagnosticsResponse | null>(null);
  const [repairPhase, setRepairPhase] = useState<'idle' | 'repairing' | 'reconnecting'>('idle');
  const [repairNotice, setRepairNotice] = useState<{ kind: 'ok' | 'err' | 'info'; text: string } | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const langRef = useRef<Lang>(lang);
  langRef.current = lang;
  const diagSeqRef = useRef(0);
  const repairTimerRef = useRef<number | null>(null);
  const activeNodeIdRef = useRef(activeNodeId);
  activeNodeIdRef.current = activeNodeId;

  const closeActiveSession = useCallback(() => {
    const ws = wsRef.current;
    wsRef.current = null;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try {
        ws.close(1000, 'user disconnected');
      } catch {
        // ignore close error
      }
    }
  }, []);

  useEffect(() => {
    if (!isAdmin || !activeNodeId || !hostRef.current) {
      return;
    }

    let disposed = false;
    setConnState('connecting');
    setErrMsg(null);
    setConnMeta('');

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono Variable", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: 13,
      lineHeight: 1.35,
      scrollback: 5000,
      theme: {
        background: '#0d1117',
        foreground: '#e6edf3',
        cursor: '#2997ff',
        selectionBackground: 'rgba(41, 151, 255, 0.3)',
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostRef.current);
    try {
      fit.fit();
    } catch {
      // ignore initial fit errors before layout settles
    }
    term.focus();

    termRef.current = term;
    fitRef.current = fit;

    const decoder = new TextDecoder();
    const encoder = new TextEncoder();

    const ws = new WebSocket(api.nodeWsTerminalUrl(activeNodeId, term.cols || 120, term.rows || 36));
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    const sendResize = () => {
      if (ws.readyState !== WebSocket.OPEN) return;
      try {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      } catch {
        // ignore send errors
      }
    };

    const dataSub = term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(encoder.encode(data));
      }
    });

    ws.onopen = () => {
      if (disposed) return;
      setConnState('connected');
      try {
        fit.fit();
      } catch {
        // ignore
      }
      sendResize();
    };

    ws.onmessage = (ev) => {
      if (disposed) return;
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
        return;
      }
      if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data) as {
            type?: string;
            shell?: string;
            cols?: number;
            rows?: number;
            code?: number;
            reason?: string;
            error?: string;
          };
          if (msg.type === 'ready') {
            setConnMeta(`${msg.shell || '/bin/sh'} · ${msg.cols ?? term.cols}x${msg.rows ?? term.rows}`);
            term.focus();
            return;
          }
          if (msg.type === 'exit') {
            term.writeln(`\r\n[${translate(langRef.current, 'terminal.shellExitMsg')}: code=${msg.code ?? 0}]`);
            setConnState('disconnected');
            return;
          }
          if (msg.type === 'error' && msg.error) {
            setErrMsg(msg.error);
            setConnState('error');
            return;
          }
        } catch {
          term.write(ev.data);
        }
        return;
      }
      if (ev.data instanceof Blob) {
        void ev.data.arrayBuffer().then((buf) => {
          if (!disposed) term.write(decoder.decode(buf));
        });
      }
    };

    ws.onerror = () => {
      if (disposed) return;
      setConnState('error');
    };

    ws.onclose = (ev) => {
      if (disposed) return;
      setConnState((prev) => (prev === 'error' ? 'error' : 'disconnected'));
      if (ev.code !== 1000 && ev.reason) {
        setErrMsg(ev.reason);
      }
    };

    const observer = new ResizeObserver(() => {
      if (disposed) return;
      try {
        fit.fit();
        sendResize();
      } catch {
        // ignore resize before layout
      }
    });
    observer.observe(hostRef.current);

    return () => {
      disposed = true;
      observer.disconnect();
      dataSub.dispose();
      closeActiveSession();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [activeNodeId, closeActiveSession, isAdmin, sessionNonce]);

  useEffect(() => {
    const t = window.setTimeout(() => {
      try {
        fitRef.current?.fit();
        const ws = wsRef.current;
        const term = termRef.current;
        if (ws && term && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        }
      } catch {
        // ignore
      }
    }, 60);
    return () => window.clearTimeout(t);
  }, [fullscreen]);

  const handleSendQuickCommand = (cmd: string) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(new TextEncoder().encode(`${cmd}\n`));
    termRef.current?.focus();
  };

  const handleDisconnect = () => {
    closeActiveSession();
    setConnState('disconnected');
  };

  const handleReconnect = () => {
    closeActiveSession();
    setSessionNonce((n) => n + 1);
  };

  useEffect(() => {
    const seq = ++diagSeqRef.current;
    if (repairTimerRef.current !== null) {
      window.clearTimeout(repairTimerRef.current);
      repairTimerRef.current = null;
    }
    setRepairPhase('idle');
    setDiag(null);
    setRepairNotice(null);
    setCopiedCmd(false);

    if (!isAdmin || !activeNodeId) return;

    void api
      .nodeTerminalDiagnostics(activeNodeId)
      .then((res) => {
        if (diagSeqRef.current !== seq) return;
        setDiag(res);
      })
      .catch(() => {
        // Ignore diagnostics failure on offline or older nodes
      });

    return () => {
      if (repairTimerRef.current !== null) {
        window.clearTimeout(repairTimerRef.current);
        repairTimerRef.current = null;
      }
    };
  }, [activeNodeId, isAdmin]);

  const handleCopyManualCmd = async (cmd: string) => {
    try {
      await navigator.clipboard?.writeText(cmd);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleRepairCapabilities = async () => {
    if (!isAdmin || !activeNodeId || repairPhase !== 'idle') return;
    const targetNodeId = activeNodeId;
    setRepairPhase('repairing');
    setRepairNotice(null);
    try {
      const res = await api.nodeTerminalRepairCapabilities(targetNodeId);
      if (activeNodeIdRef.current !== targetNodeId) return;
      if (!res.async) {
        const nextDiag = await api.nodeTerminalDiagnostics(targetNodeId).catch(() => null);
        if (activeNodeIdRef.current !== targetNodeId) return;
        if (nextDiag) setDiag(nextDiag);
        setRepairPhase('idle');
        setRepairNotice({
          kind: 'ok',
          text: res.message || translate(langRef.current, 'terminal.capRepairedOk'),
        });
        return;
      }

      closeActiveSession();
      setConnState('disconnected');
      setRepairPhase('reconnecting');
      setRepairNotice({
        kind: 'info',
        text: translate(langRef.current, 'terminal.capReconnecting'),
      });

      let attempts = 0;
      const pollRepair = async () => {
        if (activeNodeIdRef.current !== targetNodeId) return;
        attempts += 1;
        try {
          const nextDiag = await api.nodeTerminalDiagnostics(targetNodeId);
          if (activeNodeIdRef.current !== targetNodeId) return;
          if (!nextDiag.capabilities_restricted) {
            repairTimerRef.current = null;
            setDiag(nextDiag);
            setRepairPhase('idle');
            setRepairNotice({
              kind: 'ok',
              text: translate(langRef.current, 'terminal.capRepairedOk'),
            });
            setSessionNonce((n) => n + 1);
            return;
          }
        } catch {
          // control plane is restarting; keep polling
        }
        if (attempts >= 20) {
          repairTimerRef.current = null;
          setRepairPhase('idle');
          setRepairNotice({
            kind: 'err',
            text: translate(langRef.current, 'terminal.capRepairTimeout'),
          });
          return;
        }
        repairTimerRef.current = window.setTimeout(() => {
          void pollRepair();
        }, 2000);
      };

      repairTimerRef.current = window.setTimeout(() => {
        void pollRepair();
      }, 2000);
    } catch (err) {
      if (activeNodeIdRef.current !== targetNodeId) return;
      setRepairPhase('idle');
      setRepairNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Capability repair failed',
      });
    }
  };

  if (!isAdmin) {
    return (
      <div className="space-y-5">
        <PageHeader description={translate(lang, 'terminal.pageDesc')} />
        <Notice tone="warn">{translate(lang, 'terminal.adminOnly')}</Notice>
      </div>
    );
  }

  const badgeVariant =
    connState === 'connected'
      ? 'ok'
      : connState === 'connecting'
        ? 'warn'
        : connState === 'error'
          ? 'danger'
          : 'neutral';

  const statusTextKey =
    connState === 'connected'
      ? 'terminal.statusConnected'
      : connState === 'connecting'
        ? 'terminal.statusConnecting'
        : connState === 'error'
          ? 'terminal.statusError'
          : 'terminal.statusDisconnected';

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'terminal.pageDesc')}
        actions={
          <div className="inline-flex flex-wrap items-center gap-2">
            <StatusBadge variant={badgeVariant} dot pulse={connState === 'connecting'}>
              {translate(lang, statusTextKey)}
            </StatusBadge>
            {connMeta && (
              <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                {connMeta}
              </span>
            )}
          </div>
        }
      />

      {errMsg && (
        <Notice tone="danger" onDismiss={() => setErrMsg(null)} dismissLabel={translate(lang, 'common.close')}>
          <span className="font-mono-tabular">{errMsg}</span>
        </Notice>
      )}

      {repairNotice && (
        <Notice
          tone={repairNotice.kind === 'err' ? 'danger' : repairNotice.kind}
          onDismiss={repairPhase === 'idle' ? () => setRepairNotice(null) : undefined}
          dismissLabel={translate(lang, 'common.close')}
        >
          {repairNotice.text}
        </Notice>
      )}

      {diag?.capabilities_restricted && repairPhase !== 'reconnecting' && (
        <Notice
          tone="warn"
          title={translate(lang, 'terminal.capAlertTitle')}
          action={
            diag.can_auto_repair ? (
              <Button
                size="sm"
                variant="primary"
                icon={Wrench}
                loading={repairPhase === 'repairing'}
                onClick={() => void handleRepairCapabilities()}
              >
                {repairPhase === 'repairing'
                  ? translate(lang, 'terminal.capRepairing')
                  : diag.needs_restart_only
                    ? translate(lang, 'terminal.capRestartBtn')
                    : translate(lang, 'terminal.capRepairBtn')}
              </Button>
            ) : undefined
          }
        >
          <div className="space-y-2">
            <p className="m-0">
              {diag.can_auto_repair
                ? diag.needs_restart_only
                  ? translate(lang, 'terminal.capAlertRestartOnlyDesc')
                  : translate(lang, 'terminal.capAlertDesc')
                : translate(lang, 'terminal.capAlertManualDesc')}
            </p>
            <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
              CapBnd: {diag.cap_bnd || '-'} · Unit: {diag.unit_path}
            </div>
            {!diag.can_auto_repair && diag.manual_command && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <code
                  className="min-w-0 flex-1 overflow-x-auto rounded-ctl border px-3 py-1.5 font-mono-tabular text-caption"
                  style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-inset)', color: 'var(--text-primary)' }}
                >
                  {diag.manual_command}
                </code>
                <Button
                  size="sm"
                  variant="secondary"
                  icon={copiedCmd ? Check : Copy}
                  onClick={() => void handleCopyManualCmd(diag.manual_command!)}
                >
                  {copiedCmd ? translate(lang, 'terminal.capCopied') : translate(lang, 'terminal.capCopyCmd')}
                </Button>
              </div>
            )}
          </div>
        </Notice>
      )}

      {nodeOptions.length === 0 ? (
        <Notice tone="warn">{translate(lang, 'terminal.noOnlineNodes')}</Notice>
      ) : (
        <div
          className={
            fullscreen
              ? 'fixed inset-3 z-50 flex flex-col gap-3 rounded-[16px] border p-4 shadow-2xl'
              : 'space-y-4'
          }
          style={fullscreen ? { backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border)' } : undefined}
        >
          <Panel
            title={
              <span className="inline-flex items-center gap-2">
                <TerminalIcon className="h-4 w-4" aria-hidden="true" />
                <span>{activeNode?.name || activeNodeId}</span>
              </span>
            }
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <HelpTip lang={lang} text={translate(lang, 'help.terminalToolbar')} />
                <Button size="sm" variant="secondary" icon={RefreshCw} onClick={handleReconnect} disabled={!activeNodeId}>
                  {translate(lang, 'terminal.reconnect')}
                </Button>
                <Button
                  size="sm"
                  variant="quiet"
                  icon={Unplug}
                  onClick={handleDisconnect}
                  disabled={connState !== 'connected' && connState !== 'connecting'}
                >
                  {translate(lang, 'terminal.disconnect')}
                </Button>
                <Button size="sm" variant="quiet" icon={Trash2} onClick={() => termRef.current?.clear()}>
                  {translate(lang, 'terminal.clear')}
                </Button>
                <Button
                  size="sm"
                  variant="quiet"
                  icon={fullscreen ? Minimize2 : Maximize2}
                  onClick={() => setFullscreen((v) => !v)}
                >
                  {translate(lang, fullscreen ? 'terminal.exitFullscreen' : 'terminal.fullscreen')}
                </Button>
              </div>
            }
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <Field
                  label={translate(lang, 'terminal.selectNode')}
                  htmlFor="term-node-select"
                  lang={lang}
                  help={translate(lang, 'help.terminalNode')}
                >
                  <Select
                    id="term-node-select"
                    value={activeNodeId}
                    onChange={(e) => onSelectNode(e.target.value)}
                  >
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id} disabled={!n.online}>
                        {n.name} ({n.role}) {n.online ? '' : '- offline'}
                      </option>
                    ))}
                  </Select>
                </Field>

                <div className="flex h-full flex-col lg:col-span-2">
                  <div className="mb-1.5 flex items-start gap-1">
                    <span className="block text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'terminal.quickCmdsTitle')}
                    </span>
                    <HelpTip lang={lang} text={translate(lang, 'help.terminalQuickCmds')} size="sm" />
                  </div>
                  <div className="mt-auto flex flex-wrap gap-2">
                    {QUICK_COMMANDS.map((item) => (
                      <Button
                        key={item.label}
                        size="sm"
                        variant="quiet"
                        disabled={connState !== 'connected'}
                        onClick={() => handleSendQuickCommand(item.cmd)}
                      >
                        {item.label}
                      </Button>
                    ))}
                  </div>
                </div>
              </div>

              <div
                ref={hostRef}
                className={fullscreen ? 'min-h-0 flex-1 overflow-hidden rounded-ctl border p-2' : 'h-[540px] w-full overflow-hidden rounded-ctl border p-2'}
                style={{ backgroundColor: '#0d1117', borderColor: 'var(--border)' }}
              />
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
