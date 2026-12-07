import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { AlertTriangle, Play, RefreshCw, Search, Server } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { DigResult, UnreachablePeer } from '../lib/types';
import { HelpTip } from './HelpTip';
import { StatusBadge, type BadgeVariant } from './StatusBadge';

const QTYPES = ['A', 'AAAA', 'PTR', 'TXT', 'MX', 'NS', 'CNAME', 'SOA', 'HTTPS', 'SVCB', 'ANY'] as const;

interface DigPanelProps {
  lang: Lang;
  mode: 'cluster' | 'node';
  nodeId?: string;
  nodes?: Array<{ node_id: string; name: string }>;
  allowModeSwitch?: boolean;
  initialDomain?: string;
  initialQType?: string;
  autoRun?: boolean;
  compact?: boolean;
}

function rcodeBadgeVariant(rcode: string): BadgeVariant {
  switch (rcode.toUpperCase()) {
    case 'NOERROR':
      return 'ok';
    case 'NXDOMAIN':
      return 'warn';
    case 'REFUSED':
    case 'SERVFAIL':
    case 'FORMERR':
      return 'danger';
    default:
      return 'neutral';
  }
}

export function DigPanel({
  lang,
  mode: initialMode,
  nodeId,
  nodes,
  allowModeSwitch = false,
  initialDomain = '',
  initialQType = 'A',
  autoRun = false,
  compact = false,
}: DigPanelProps) {
  const [mode, setMode] = useState<'cluster' | 'node'>(initialMode);
  const [domain, setDomain] = useState(initialDomain);
  const [qtype, setQtype] = useState(initialQType);
  const [useTcp, setUseTcp] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<DigResult[]>([]);
  const [unreachable, setUnreachable] = useState<UnreachablePeer[]>([]);
  const [hasQueried, setHasQueried] = useState(false);

  const nodeNameMap = useMemo(() => {
    const m = new Map<string, string>();
    if (nodes) {
      for (const n of nodes) {
        m.set(n.node_id, n.name || n.node_id);
      }
    }
    return m;
  }, [nodes]);

  const executeDig = useCallback(
    async (targetDomain: string, targetQtype: string, tcp: boolean, targetMode: 'cluster' | 'node') => {
      const cleaned = targetDomain.trim();
      if (!cleaned) return;
      setLoading(true);
      setError(null);
      setHasQueried(true);
      try {
        if (targetMode === 'node' && nodeId) {
          const single = await api.nodeDig(nodeId, {
            domain: cleaned,
            qtype: targetQtype,
            use_tcp: tcp,
          });
          setResults([single]);
          setUnreachable([]);
        } else {
          const clusterRes = await api.clusterDig({
            domain: cleaned,
            qtype: targetQtype,
            use_tcp: tcp,
          });
          setResults(clusterRes.results);
          setUnreachable(clusterRes.unreachable);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Dig request failed');
        setResults([]);
        setUnreachable([]);
      } finally {
        setLoading(false);
      }
    },
    [nodeId],
  );

  useEffect(() => {
    if (initialDomain) {
      setDomain(initialDomain);
    }
  }, [initialDomain]);

  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    if (autoRun && initialDomain.trim()) {
      void executeDig(initialDomain, initialQType, false, initialMode);
    }
  }, [autoRun, executeDig, initialDomain, initialMode, initialQType]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void executeDig(domain, qtype, useTcp, mode);
  };

  return (
    <div
      className="rounded border"
      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
    >
      {/* Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2"
        style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-1.5">
          <Search className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
          <span className="text-xs font-semibold">{translate(lang, 'dig.title')}</span>
          <HelpTip lang={lang} text={translate(lang, 'help.clusterDig')} />
        </div>

        {allowModeSwitch && nodeId && (
          <div
            className="inline-flex items-center rounded border p-0.5 text-[11px] font-medium"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <button
              type="button"
              onClick={() => setMode('cluster')}
              className="rounded px-2 py-0.5 cursor-pointer"
              style={{
                backgroundColor: mode === 'cluster' ? 'var(--accent-soft)' : 'transparent',
                color: mode === 'cluster' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              {translate(lang, 'dig.modeCluster')}
            </button>
            <button
              type="button"
              onClick={() => setMode('node')}
              className="rounded px-2 py-0.5 cursor-pointer"
              style={{
                backgroundColor: mode === 'node' ? 'var(--accent-soft)' : 'transparent',
                color: mode === 'node' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              {translate(lang, 'dig.modeNode')}
            </button>
          </div>
        )}
      </div>

      <div className={compact ? 'p-2.5 space-y-2.5' : 'p-3.5 space-y-3'}>
        {/* Query Form */}
        <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder={translate(lang, 'dig.domainPlaceholder')}
            className="min-w-[200px] flex-1 rounded border px-2.5 py-1.5 text-xs font-mono-tabular outline-none"
            style={{
              backgroundColor: 'var(--bg-inset)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
            }}
          />

          <select
            aria-label={translate(lang, 'dig.qtype')}
            value={qtype}
            onChange={(e) => setQtype(e.target.value)}
            className="rounded border px-2 py-1.5 text-xs font-mono-tabular outline-none cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-inset)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
            }}
          >
            {QTYPES.map((qt) => (
              <option key={qt} value={qt}>
                {qt}
              </option>
            ))}
          </select>

          <label
            className="inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-xs cursor-pointer select-none"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            <input
              type="checkbox"
              checked={useTcp}
              onChange={(e) => setUseTcp(e.target.checked)}
              className="accent-cyan-500"
            />
            <span className="font-mono-tabular">{translate(lang, 'dig.tcp')}</span>
          </label>

          <button
            type="submit"
            disabled={loading || !domain.trim()}
            className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold transition-opacity disabled:opacity-50 cursor-pointer"
            style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
          >
            {loading ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            <span>{loading ? translate(lang, 'dig.running') : translate(lang, 'dig.run')}</span>
          </button>
        </form>

        {/* Error */}
        {error && (
          <div
            className="flex items-center gap-2 rounded border px-3 py-2 text-xs"
            style={{
              backgroundColor: 'var(--danger-soft)',
              borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
              color: 'var(--danger)',
            }}
          >
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="font-mono-tabular">{error}</span>
          </div>
        )}

        {/* Unreachable Peers Warning Pills */}
        {unreachable.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {unreachable.map((u) => (
              <span
                key={u.node_id}
                title={u.error}
                className="inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] font-mono-tabular"
                style={{
                  backgroundColor: 'var(--warn-soft)',
                  borderColor: 'color-mix(in srgb, var(--warn) 35%, transparent)',
                  color: 'var(--warn)',
                }}
              >
                <AlertTriangle className="h-3 w-3 shrink-0" />
                <span>
                  {u.name || u.node_id}: {translate(lang, 'shell.unreachable')} ({u.error})
                </span>
              </span>
            ))}
          </div>
        )}

        {/* Empty Initial Hint */}
        {!hasQueried && results.length === 0 && (
          <div
            className="rounded border border-dashed px-3 py-5 text-center text-xs"
            style={{ borderColor: 'var(--border)', color: 'var(--text-muted)' }}
          >
            {translate(lang, 'dig.emptyHint')}
          </div>
        )}

        {/* Results Grid */}
        {results.length > 0 && (
          <div className={`grid gap-2.5 ${results.length > 1 ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1'}`}>
            {results.map((res) => {
              const friendlyName = nodeNameMap.get(res.node_id) ?? res.node_id;
              return (
                <div
                  key={res.node_id}
                  className="rounded border"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  <div
                    className="flex flex-wrap items-center justify-between gap-2 border-b px-2.5 py-1.5"
                    style={{ borderColor: 'var(--border)' }}
                  >
                    <div className="flex items-center gap-1.5 min-w-0">
                      <Server className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
                      <span className="truncate text-xs font-semibold font-mono-tabular">
                        {friendlyName}
                      </span>
                      <span className="text-[10.5px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                        ({res.server})
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      {res.authoritative && (
                        <StatusBadge variant="info">{translate(lang, 'dig.authoritative')}</StatusBadge>
                      )}
                      <StatusBadge variant={rcodeBadgeVariant(res.rcode)}>
                        {res.rcode || 'ERR'}
                      </StatusBadge>
                      <span className="text-[11px] font-mono-tabular" style={{ color: 'var(--text-secondary)' }}>
                        {res.latency_ms.toFixed(1)} ms
                      </span>
                    </div>
                  </div>

                  <div className="p-2.5 space-y-2">
                    {res.error ? (
                      <div className="text-xs font-mono-tabular" style={{ color: 'var(--danger)' }}>
                        {res.error}
                      </div>
                    ) : (
                      <>
                        {res.answers.length === 0 && res.authorities.length === 0 ? (
                          <div className="text-[11.5px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                            {translate(lang, 'dig.noRecords')}
                          </div>
                        ) : (
                          <>
                            {res.answers.length > 0 && (
                              <div>
                                <div
                                  className="mb-1 text-[10px] font-bold uppercase tracking-wider"
                                  style={{ color: 'var(--text-muted)' }}
                                >
                                  {translate(lang, 'dig.answers')} ({res.answers.length})
                                </div>
                                <div className="overflow-x-auto rounded border" style={{ borderColor: 'var(--border)' }}>
                                  <table className="w-full border-collapse text-left text-[11px] font-mono-tabular">
                                    <tbody>
                                      {res.answers.map((ans, idx) => (
                                        <tr
                                          key={`${ans.name}-${ans.type}-${idx}`}
                                          className="border-b last:border-b-0"
                                          style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
                                        >
                                          <td className="px-2 py-1 truncate max-w-[140px]" title={ans.name}>
                                            {ans.name}
                                          </td>
                                          <td className="px-2 py-1" style={{ color: 'var(--text-muted)' }}>
                                            {ans.ttl}s
                                          </td>
                                          <td className="px-2 py-1 font-semibold" style={{ color: 'var(--accent)' }}>
                                            {ans.type}
                                          </td>
                                          <td className="px-2 py-1 break-all">{ans.value}</td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              </div>
                            )}

                            {res.authorities.length > 0 && (
                              <div>
                                <div
                                  className="mb-1 text-[10px] font-bold uppercase tracking-wider"
                                  style={{ color: 'var(--text-muted)' }}
                                >
                                  {translate(lang, 'dig.authorities')} ({res.authorities.length})
                                </div>
                                <div className="overflow-x-auto rounded border" style={{ borderColor: 'var(--border)' }}>
                                  <table className="w-full border-collapse text-left text-[11px] font-mono-tabular">
                                    <tbody>
                                      {res.authorities.map((authRec, idx) => (
                                        <tr
                                          key={`${authRec.name}-${authRec.type}-${idx}`}
                                          className="border-b last:border-b-0"
                                          style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
                                        >
                                          <td className="px-2 py-1 truncate max-w-[140px]">{authRec.name}</td>
                                          <td className="px-2 py-1" style={{ color: 'var(--text-muted)' }}>
                                            {authRec.ttl}s
                                          </td>
                                          <td className="px-2 py-1 font-semibold">{authRec.type}</td>
                                          <td className="px-2 py-1 break-all">{authRec.value}</td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              </div>
                            )}
                          </>
                        )}
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
