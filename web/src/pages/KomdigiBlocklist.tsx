import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileUp,
  ListFilter,
  Plus,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import {
  findAndParsePolicy,
  formatBlockAction,
  isValidDomainName,
  isValidHostPort,
  isValidIPv4,
  isValidIPv6,
  isValidRpzZoneName,
  KOMDIGI_OFFICIAL_PRESET,
  normalizeDomain,
  parseCsvOrLines,
} from '../lib/policyHelpers';
import type {
  AuthMeResponse,
  BlockAction,
  ClusterOverview,
  ClusterPolicy,
  CustomBlockRuleSpec,
  ImportPreview,
  KomdigiConfig,
  KomdigiSyncState,
  LocalOverrideSpec,
  Peer,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';

type KomdigiTab = 'config' | 'blocklist' | 'whitelist' | 'overrides';
type ActionKind = 'default' | 'block_page_redirect' | 'nx_domain' | 'no_data' | 'cname';

interface KomdigiBlocklistProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

const DEFAULT_KOMDIGI_CONFIG: KomdigiConfig = {
  enabled: false,
  zone: KOMDIGI_OFFICIAL_PRESET.zone,
  primary_servers: [...KOMDIGI_OFFICIAL_PRESET.primary_servers],
  poll_interval_seconds: KOMDIGI_OFFICIAL_PRESET.poll_interval_seconds,
  mode: KOMDIGI_OFFICIAL_PRESET.mode,
};

function buildBlockAction(kind: ActionKind, cnameTarget: string): BlockAction | null {
  switch (kind) {
    case 'default':
      return null;
    case 'block_page_redirect':
    case 'nx_domain':
    case 'no_data':
      return kind;
    case 'cname':
      return { cname: normalizeDomain(cnameTarget) };
  }
}

function formatTs(tsSec: number): string {
  if (!tsSec) return '-';
  return new Date(tsSec * 1000).toLocaleString(undefined, { hour12: false });
}

export function KomdigiBlocklist({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: KomdigiBlocklistProps) {
  const canMutate = user.role !== 'viewer';
  const [tab, setTab] = useState<KomdigiTab>('config');

  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Komdigi Config state
  const [komdigiCfg, setKomdigiCfg] = useState<KomdigiConfig>(DEFAULT_KOMDIGI_CONFIG);
  const [primariesText, setPrimariesText] = useState<string>(
    KOMDIGI_OFFICIAL_PRESET.primary_servers.join('\n'),
  );
  const [komdigiStates, setKomdigiStates] = useState<Record<string, KomdigiSyncState>>({});
  const [komdigiStateErrors, setKomdigiStateErrors] = useState<Record<string, string>>({});
  const [syncTargetNodeId, setSyncTargetNodeId] = useState<string>('');
  const [syncingRpz, setSyncingRpz] = useState(false);

  // Custom Blocklist state
  const [customBlocklist, setCustomBlocklist] = useState<CustomBlockRuleSpec[]>([]);
  const [blockFilter, setBlockFilter] = useState('');
  const [newBlockDomain, setNewBlockDomain] = useState('');
  const [newBlockKind, setNewBlockKind] = useState<ActionKind>('default');
  const [newBlockCname, setNewBlockCname] = useState('');

  // Bulk Import Preview modal state
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkContent, setBulkContent] = useState('');
  const [bulkZoneHint, setBulkZoneHint] = useState('trustpositifkominfo');
  const [bulkAnalyzing, setBulkAnalyzing] = useState(false);
  const [bulkPreview, setBulkPreview] = useState<ImportPreview | null>(null);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const [bulkApplyKind, setBulkApplyKind] = useState<ActionKind>('default');
  const [bulkApplyCname, setBulkApplyCname] = useState('');

  // Whitelist state
  const [whitelist, setWhitelist] = useState<string[]>([]);
  const [wlFilter, setWlFilter] = useState('');
  const [newWlInput, setNewWlInput] = useState('');

  // Local Overrides state
  const [localOverrides, setLocalOverrides] = useState<LocalOverrideSpec[]>([]);
  const [ovFilter, setOvFilter] = useState('');
  const [editingOvIndex, setEditingOvIndex] = useState<number | null>(null);
  const [ovName, setOvName] = useState('');
  const [ovTtl, setOvTtl] = useState('300');
  const [ovAText, setOvAText] = useState('');
  const [ovAaaaText, setOvAaaaText] = useState('');
  const [ovCname, setOvCname] = useState('');
  const [ovTxtText, setOvTxtText] = useState('');

  const loadSeqRef = useRef(0);
  const statusSeqRef = useRef(0);

  const onlineNodes = useMemo(() => overview?.nodes ?? [], [overview]);

  useEffect(() => {
    if (onlineNodes.length === 0) return;
    if (!syncTargetNodeId || !onlineNodes.some((n) => n.node_id === syncTargetNodeId)) {
      const puller = onlineNodes.find((n) => n.role === 'rpz_puller');
      setSyncTargetNodeId(puller?.node_id ?? onlineNodes[0].node_id);
    }
  }, [onlineNodes, syncTargetNodeId]);

  const loadPolicies = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const list = await api.listPolicies();
      if (loadSeqRef.current !== seq) return;
      setPolicies(list);

      const kParsed = findAndParsePolicy<KomdigiConfig>(
        list,
        'komdigi_config',
        DEFAULT_KOMDIGI_CONFIG,
      );
      const nextK: KomdigiConfig = {
        enabled: Boolean(kParsed.value.enabled),
        zone: kParsed.value.zone || KOMDIGI_OFFICIAL_PRESET.zone,
        primary_servers:
          Array.isArray(kParsed.value.primary_servers) && kParsed.value.primary_servers.length > 0
            ? kParsed.value.primary_servers
            : [...KOMDIGI_OFFICIAL_PRESET.primary_servers],
        poll_interval_seconds:
          kParsed.value.poll_interval_seconds > 0 ? kParsed.value.poll_interval_seconds : 300,
        mode:
          kParsed.value.mode === 'cluster_mirror' ? 'cluster_mirror' : 'direct_pull',
      };
      setKomdigiCfg(nextK);
      setPrimariesText(nextK.primary_servers.join('\n'));

      const cbParsed = findAndParsePolicy<CustomBlockRuleSpec[]>(list, 'custom_blocklist', []);
      setCustomBlocklist(Array.isArray(cbParsed.value) ? cbParsed.value : []);

      const wlParsed = findAndParsePolicy<string[]>(list, 'whitelist', []);
      setWhitelist(Array.isArray(wlParsed.value) ? wlParsed.value : []);

      const ovParsed = findAndParsePolicy<LocalOverrideSpec[]>(list, 'local_overrides', []);
      setLocalOverrides(Array.isArray(ovParsed.value) ? ovParsed.value : []);
    } catch (err) {
      if (loadSeqRef.current !== seq) return;
      setLoadError(err instanceof Error ? err.message : 'Failed to load policies');
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  const loadNodeKomdigiStates = useCallback(async () => {
    const seq = ++statusSeqRef.current;
    if (onlineNodes.length === 0) {
      setKomdigiStates({});
      setKomdigiStateErrors({});
      return;
    }
    const settled = await Promise.allSettled(
      onlineNodes.map(async (n) => {
        const st = await api.nodeKomdigiStatus(n.node_id);
        return [n.node_id, st] as const;
      }),
    );
    if (statusSeqRef.current !== seq) return;
    const nextStates: Record<string, KomdigiSyncState> = {};
    const nextErrs: Record<string, string> = {};
    settled.forEach((res, idx) => {
      const nodeId = onlineNodes[idx].node_id;
      if (res.status === 'fulfilled') {
        nextStates[res.value[0]] = res.value[1];
      } else {
        nextErrs[nodeId] = res.reason instanceof Error ? res.reason.message : 'Status unavailable';
      }
    });
    setKomdigiStates(nextStates);
    setKomdigiStateErrors(nextErrs);
  }, [onlineNodes]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  useEffect(() => {
    void loadNodeKomdigiStates();
  }, [loadNodeKomdigiStates]);

  useEffect(() => {
    if (!bulkOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setBulkOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [bulkOpen]);

  const policyMeta = (key: string) => policies.find((p) => p.key === key);

  const savePolicy = async (key: string, payload: unknown) => {
    if (!canMutate || savingKey) return;
    setSavingKey(key);
    setFeedback(null);
    try {
      const updated = await api.putPolicy(key, payload);
      setPolicies((prev) => {
        const idx = prev.findIndex((p) => p.key === key);
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = updated;
          return copy;
        }
        return [...prev, updated];
      });
      setJustSavedKey(key);
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'policy.savedPending')} (${key} → v${updated.version})`,
      });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : `Failed to save ${key}`,
      });
    } finally {
      setSavingKey(null);
    }
  };

  const handleApplyOfficialPreset = () => {
    setKomdigiCfg((prev) => ({
      ...prev,
      zone: KOMDIGI_OFFICIAL_PRESET.zone,
      primary_servers: [...KOMDIGI_OFFICIAL_PRESET.primary_servers],
      poll_interval_seconds: KOMDIGI_OFFICIAL_PRESET.poll_interval_seconds,
      mode: KOMDIGI_OFFICIAL_PRESET.mode,
    }));
    setPrimariesText(KOMDIGI_OFFICIAL_PRESET.primary_servers.join('\n'));
    setFeedback({ kind: 'ok', text: translate(lang, 'komdigi.presetApplied') });
  };

  const handleSaveKomdigiConfig = async (e: FormEvent) => {
    e.preventDefault();
    if (!isValidRpzZoneName(komdigiCfg.zone)) {
      setFeedback({ kind: 'err', text: 'Invalid RPZ zone name (must not contain "..", empty labels, or illegal characters).' });
      return;
    }
    const zone = normalizeDomain(komdigiCfg.zone);
    const servers = parseCsvOrLines(primariesText);
    if (servers.length === 0) {
      setFeedback({ kind: 'err', text: 'At least one primary RPZ server (IP:port) is required.' });
      return;
    }
    for (const srv of servers) {
      if (!isValidHostPort(srv)) {
        setFeedback({ kind: 'err', text: `Invalid primary server "${srv}" — expected host:port (e.g. 139.255.196.202:53).` });
        return;
      }
    }
    const pollSec = Number(komdigiCfg.poll_interval_seconds);
    if (!Number.isInteger(pollSec) || pollSec < 10) {
      setFeedback({ kind: 'err', text: 'Poll interval must be an integer >= 10 seconds.' });
      return;
    }
    const payload: KomdigiConfig = {
      enabled: komdigiCfg.enabled,
      zone,
      primary_servers: servers,
      poll_interval_seconds: pollSec,
      mode: komdigiCfg.mode,
    };
    setKomdigiCfg(payload);
    await savePolicy('komdigi_config', payload);
  };

  const handleTriggerManualSync = async () => {
    if (!canMutate || !syncTargetNodeId || syncingRpz) return;
    setSyncingRpz(true);
    setFeedback(null);
    try {
      const res = await api.nodeKomdigiSync(syncTargetNodeId);
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'komdigi.syncSuccess')} (${syncTargetNodeId}): serial ${res.serial}, ${res.domain_count.toLocaleString()} domains (${res.transfer_mode})`,
      });
      await loadNodeKomdigiStates();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Komdigi sync trigger failed',
      });
    } finally {
      setSyncingRpz(false);
    }
  };

  const handleAddBlockRule = (e: FormEvent) => {
    e.preventDefault();
    const dom = normalizeDomain(newBlockDomain);
    if (!isValidDomainName(dom, true)) {
      setFeedback({ kind: 'err', text: `Invalid domain/wildcard "${newBlockDomain}".` });
      return;
    }
    if (newBlockKind === 'cname' && !isValidDomainName(newBlockCname, false)) {
      setFeedback({ kind: 'err', text: 'Valid CNAME target domain is required.' });
      return;
    }
    if (customBlocklist.some((r) => normalizeDomain(r.domain) === dom)) {
      setFeedback({ kind: 'err', text: `Domain "${dom}" is already in Custom Blocklist.` });
      return;
    }
    const action = buildBlockAction(newBlockKind, newBlockCname);
    setCustomBlocklist((prev) => [...prev, { domain: dom, action }]);
    setNewBlockDomain('');
    setNewBlockCname('');
    setFeedback(null);
  };

  const handleBulkFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setBulkContent(text);
      setBulkPreview(null);
      setBulkError(null);
    } catch (err) {
      setBulkError(err instanceof Error ? err.message : 'Failed to read file');
    } finally {
      e.target.value = '';
    }
  };

  const handleRunBulkPreview = async () => {
    if (!canMutate || bulkAnalyzing) return;
    if (!bulkContent.trim()) {
      setBulkError('Please paste blocklist content or upload a file first.');
      return;
    }
    setBulkAnalyzing(true);
    setBulkError(null);
    try {
      const preview = await api.rpzImportPreview(bulkContent, bulkZoneHint.trim());
      setBulkPreview(preview);
    } catch (err) {
      setBulkError(err instanceof Error ? err.message : 'Preview request failed');
      setBulkPreview(null);
    } finally {
      setBulkAnalyzing(false);
    }
  };

  const handleApplyBulkPreview = () => {
    if (!bulkPreview || bulkPreview.valid_domains.length === 0) return;
    if (bulkApplyKind === 'cname' && !isValidDomainName(bulkApplyCname, false)) {
      setBulkError('Valid CNAME target domain is required for CNAME block action.');
      return;
    }
    const action = buildBlockAction(bulkApplyKind, bulkApplyCname);
    const existing = new Set(customBlocklist.map((r) => normalizeDomain(r.domain)));
    const additions: CustomBlockRuleSpec[] = [];
    for (const d of bulkPreview.valid_domains) {
      const norm = normalizeDomain(d);
      if (norm && !existing.has(norm)) {
        existing.add(norm);
        additions.push({ domain: norm, action });
      }
    }
    setCustomBlocklist((prev) => [...prev, ...additions]);
    setBulkOpen(false);
    setFeedback({
      kind: 'ok',
      text: `Merged ${additions.length.toLocaleString()} new domain(s) into Custom Blocklist draft. Click "${translate(lang, 'policy.saveMarksPending')}" to persist.`,
    });
  };

  const handleAddWhitelist = (e: FormEvent) => {
    e.preventDefault();
    const tokens = parseCsvOrLines(newWlInput).map(normalizeDomain);
    if (tokens.length === 0) return;
    for (const t of tokens) {
      if (!isValidDomainName(t, true)) {
        setFeedback({ kind: 'err', text: `Invalid whitelist domain "${t}".` });
        return;
      }
    }
    const existing = new Set(whitelist.map(normalizeDomain));
    const added: string[] = [];
    for (const t of tokens) {
      if (!existing.has(t)) {
        existing.add(t);
        added.push(t);
      }
    }
    setWhitelist((prev) => [...prev, ...added]);
    setNewWlInput('');
    setFeedback(null);
  };

  const resetOverrideForm = () => {
    setEditingOvIndex(null);
    setOvName('');
    setOvTtl('300');
    setOvAText('');
    setOvAaaaText('');
    setOvCname('');
    setOvTxtText('');
  };

  const handleEditOverride = (idx: number) => {
    const item = localOverrides[idx];
    setEditingOvIndex(idx);
    setOvName(item.name);
    setOvTtl(String(item.ttl));
    setOvAText(item.a.join(', '));
    setOvAaaaText(item.aaaa.join(', '));
    setOvCname(item.cname ?? '');
    setOvTxtText(item.txt.join('\n'));
  };

  const handleSaveOverrideItem = (e: FormEvent) => {
    e.preventDefault();
    const name = normalizeDomain(ovName);
    if (!isValidDomainName(name, false)) {
      setFeedback({ kind: 'err', text: `Invalid override FQDN "${ovName}" (wildcards are not supported).` });
      return;
    }
    const ttl = Number(ovTtl);
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 4294967295) {
      setFeedback({ kind: 'err', text: 'Override TTL must be an integer between 1 and 4294967295.' });
      return;
    }
    const aList = parseCsvOrLines(ovAText);
    for (const ip of aList) {
      if (!isValidIPv4(ip)) {
        setFeedback({ kind: 'err', text: `Invalid IPv4 address "${ip}" in A records.` });
        return;
      }
    }
    const aaaaList = parseCsvOrLines(ovAaaaText);
    for (const ip of aaaaList) {
      if (!isValidIPv6(ip)) {
        setFeedback({ kind: 'err', text: `Invalid IPv6 address "${ip}" in AAAA records.` });
        return;
      }
    }
    const cnameClean = ovCname.trim() ? normalizeDomain(ovCname) : null;
    if (cnameClean && !isValidDomainName(cnameClean, false)) {
      setFeedback({ kind: 'err', text: `Invalid CNAME target "${ovCname}".` });
      return;
    }
    const txtList = ovTxtText
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    const encoder = new TextEncoder();
    for (const txt of txtList) {
      if (encoder.encode(txt).length > 255) {
        setFeedback({ kind: 'err', text: `TXT record "${txt.slice(0, 32)}..." exceeds 255 UTF-8 bytes.` });
        return;
      }
    }

    if (cnameClean && (aList.length > 0 || aaaaList.length > 0 || txtList.length > 0)) {
      setFeedback({
        kind: 'err',
        text: 'CNAME override cannot be combined with A, AAAA, or TXT records.',
      });
      return;
    }

    if (aList.length === 0 && aaaaList.length === 0 && !cnameClean && txtList.length === 0) {
      setFeedback({ kind: 'err', text: 'Specify at least one A, AAAA, CNAME, or TXT record.' });
      return;
    }

    if (localOverrides.some((x, idx) => idx !== editingOvIndex && normalizeDomain(x.name) === name)) {
      setFeedback({
        kind: 'err',
        text: `Local override for "${name}" already exists.`,
      });
      return;
    }

    const entry: LocalOverrideSpec = {
      name,
      ttl,
      a: aList,
      aaaa: aaaaList,
      cname: cnameClean,
      txt: txtList,
    };

    setLocalOverrides((prev) => {
      if (editingOvIndex !== null && editingOvIndex >= 0 && editingOvIndex < prev.length) {
        const next = [...prev];
        next[editingOvIndex] = entry;
        return next;
      }
      return [...prev, entry];
    });
    resetOverrideForm();
    setFeedback(null);
  };

  const filteredBlocklist = useMemo(() => {
    const q = blockFilter.trim().toLowerCase();
    if (!q) return customBlocklist;
    return customBlocklist.filter((r) => r.domain.toLowerCase().includes(q));
  }, [blockFilter, customBlocklist]);

  const filteredWhitelist = useMemo(() => {
    const q = wlFilter.trim().toLowerCase();
    if (!q) return whitelist;
    return whitelist.filter((d) => d.toLowerCase().includes(q));
  }, [whitelist, wlFilter]);

  const filteredOverrides = useMemo(() => {
    const q = ovFilter.trim().toLowerCase();
    if (!q) return localOverrides;
    return localOverrides.filter((o) => o.name.toLowerCase().includes(q));
  }, [localOverrides, ovFilter]);

  const tabs: Array<{ id: KomdigiTab; labelKey: Parameters<typeof translate>[1]; count?: number }> = [
    { id: 'config', labelKey: 'komdigi.tabConfig' },
    { id: 'blocklist', labelKey: 'komdigi.tabBlocklist', count: customBlocklist.length },
    { id: 'whitelist', labelKey: 'komdigi.tabWhitelist', count: whitelist.length },
    { id: 'overrides', labelKey: 'komdigi.tabOverrides', count: localOverrides.length },
  ];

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
            <ShieldAlert className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'komdigi.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'komdigi.helpConfig')} />
          </div>
          <p className="m-0 max-w-2xl text-[14px] leading-[1.47]" style={{ color: 'var(--text-muted)' }}>
            {lang === 'id'
              ? 'Sinkronisasi TrustPositif Komdigi RPZ, blocklist kustom, whitelist global, dan local DNS override.'
              : 'TrustPositif Komdigi RPZ sync, custom blocklists, global whitelist, and local DNS overrides.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!canMutate && (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
          <button
            type="button"
            onClick={() => {
              void loadPolicies();
              void loadNodeKomdigiStates();
            }}
            className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border)',
              color: 'var(--text-primary)',
            }}
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
            <span>{translate(lang, 'shell.refresh')}</span>
          </button>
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

      {loadError && (
        <div
          className="flex items-center gap-2.5 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
            borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {feedback && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[14px] font-mono-tabular"
          style={{
            backgroundColor: feedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
            borderColor:
              feedback.kind === 'ok'
                ? 'color-mix(in srgb, var(--ok) 30%, transparent)'
                : 'color-mix(in srgb, var(--danger) 30%, transparent)',
            color: feedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            {feedback.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span className="break-words">{feedback.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="apple-pressable shrink-0 rounded-full p-1 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Apple Pill Segmented Control */}
      <div className="flex flex-wrap items-center">
        <div
          className="inline-flex flex-wrap items-center gap-1 rounded-full border p-1"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          {tabs.map((t) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-4 py-2 text-[14px] cursor-pointer"
                style={{
                  backgroundColor: active ? 'var(--accent)' : 'transparent',
                  color: active ? 'var(--on-accent)' : 'var(--text-secondary)',
                  fontWeight: active ? 600 : 400,
                }}
              >
                <span>{translate(lang, t.labelKey)}</span>
                {t.count !== undefined && (
                  <span
                    className="rounded-full px-2 py-0.5 text-[11px] font-mono-tabular leading-none"
                    style={{
                      backgroundColor: active ? 'rgba(255, 255, 255, 0.22)' : 'var(--bg-surface-2)',
                      color: active ? 'var(--on-accent)' : 'var(--text-muted)',
                    }}
                  >
                    {t.count}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab 1: Komdigi RPZ & Sync */}
      {tab === 'config' && (
        <div className="space-y-6">
          <form
            onSubmit={(e) => void handleSaveKomdigiConfig(e)}
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2.5">
                <span className="text-[17px] font-semibold tracking-[-0.02em]">komdigi_config</span>
                {policyMeta('komdigi_config') && (
                  <span className="font-mono-tabular text-[12px]" style={{ color: 'var(--text-muted)' }}>
                    v{policyMeta('komdigi_config')?.version} · {policyMeta('komdigi_config')?.updated_by}
                  </span>
                )}
              </div>
              {canMutate && (
                <button
                  type="button"
                  onClick={handleApplyOfficialPreset}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--accent)',
                    color: 'var(--accent)',
                  }}
                >
                  <Sparkles className="h-4 w-4" />
                  <span>{translate(lang, 'komdigi.applyPreset')}</span>
                </button>
              )}
            </div>

            <div className="p-6 space-y-6">
              <label className="inline-flex items-center gap-2.5 text-[14px] font-normal cursor-pointer">
                <input
                  type="checkbox"
                  disabled={!canMutate}
                  checked={komdigiCfg.enabled}
                  onChange={(e) => setKomdigiCfg((p) => ({ ...p, enabled: e.target.checked }))}
                  className="h-4 w-4 accent-[#0066cc] cursor-pointer"
                />
                <span>{translate(lang, 'komdigi.enabled')}</span>
              </label>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
                <div>
                  <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'komdigi.zone')}
                  </label>
                  <input
                    type="text"
                    disabled={!canMutate}
                    value={komdigiCfg.zone}
                    onChange={(e) => setKomdigiCfg((p) => ({ ...p, zone: e.target.value }))}
                    className={`${inputClass} h-[42px] truncate`}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'komdigi.pollInterval')}
                  </label>
                  <input
                    type="number"
                    min={10}
                    disabled={!canMutate}
                    value={komdigiCfg.poll_interval_seconds}
                    onChange={(e) =>
                      setKomdigiCfg((p) => ({
                        ...p,
                        poll_interval_seconds: Number(e.target.value) || 0,
                      }))
                    }
                    className={`${inputClass} h-[42px] truncate`}
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'komdigi.syncMode')}
                  </label>
                  <select
                    disabled={!canMutate}
                    value={komdigiCfg.mode}
                    onChange={(e) =>
                      setKomdigiCfg((p) => ({
                        ...p,
                        mode: e.target.value === 'cluster_mirror' ? 'cluster_mirror' : 'direct_pull',
                      }))
                    }
                    className={`${inputClass} h-[42px] truncate`}
                    style={inputStyle}
                  >
                    <option value="direct_pull">{translate(lang, 'komdigi.modeDirect')}</option>
                    <option value="cluster_mirror">{translate(lang, 'komdigi.modeMirror')}</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'komdigi.primaries')}
                </label>
                <textarea
                  rows={2}
                  disabled={!canMutate}
                  value={primariesText}
                  onChange={(e) => setPrimariesText(e.target.value)}
                  className={inputClass}
                  style={inputStyle}
                />
                <div className="mt-1.5 text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'komdigi.primariesHint')}
                </div>
              </div>

              {canMutate && (
                <div
                  className="flex justify-end border-t pt-5"
                  style={{ borderColor: 'var(--divider-soft)' }}
                >
                  <button
                    type="submit"
                    disabled={savingKey !== null}
                    className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                  >
                    <Save className="h-4 w-4" />
                    <span>
                      {savingKey === 'komdigi_config'
                        ? translate(lang, 'policy.saving')
                        : translate(lang, 'policy.saveMarksPending')}
                    </span>
                  </button>
                </div>
              )}
            </div>
          </form>

          {/* Node Komdigi Sync Status & Manual Trigger */}
          <div
            className="overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
          >
            <div
              className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'komdigi.syncStatusTitle')}
              </span>
              {canMutate && onlineNodes.length > 0 && (
                <div className="flex flex-wrap items-center gap-2.5">
                  <select
                    aria-label={translate(lang, 'komdigi.targetNode')}
                    value={syncTargetNodeId}
                    onChange={(e) => setSyncTargetNodeId(e.target.value)}
                    className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                    style={inputStyle}
                  >
                    {onlineNodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>
                        {n.name} ({n.role})
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    disabled={syncingRpz || !syncTargetNodeId}
                    onClick={() => void handleTriggerManualSync()}
                    className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                  >
                    <RefreshCw className={`h-4 w-4 ${syncingRpz ? 'animate-spin' : ''}`} />
                    <span>
                      {syncingRpz
                        ? translate(lang, 'komdigi.syncingNode')
                        : translate(lang, 'komdigi.triggerSync')}
                    </span>
                  </button>
                </div>
              )}
            </div>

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
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colNode')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colSerial')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colDomains')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colMode')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colLastSync')}</th>
                      <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.colError')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                    {onlineNodes.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-8 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
                          {translate(lang, 'common.noData')}
                        </td>
                      </tr>
                    ) : (
                      onlineNodes.map((n) => {
                        const st = komdigiStates[n.node_id];
                        const stErr = komdigiStateErrors[n.node_id];
                        return (
                          <tr key={n.node_id} style={{ borderColor: 'var(--divider-soft)' }}>
                            <td className="px-4 py-3 font-semibold">
                              {n.name}{' '}
                              <span className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                                ({n.role})
                              </span>
                            </td>
                            <td className="px-4 py-3">{st ? st.soa_serial : '-'}</td>
                            <td className="px-4 py-3">{st ? st.domain_count.toLocaleString() : '-'}</td>
                            <td className="px-4 py-3">{st?.last_sync_mode || '-'}</td>
                            <td className="px-4 py-3">{st ? formatTs(st.last_sync_at) : '-'}</td>
                            <td
                              className="px-4 py-3 text-[12px]"
                              style={{ color: st?.last_error || stErr ? 'var(--danger)' : 'var(--text-muted)' }}
                            >
                              {stErr || st?.last_error || '-'}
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
        </div>
      )}

      {/* Tab 2: Custom Blocklist */}
      {tab === 'blocklist' && (
        <div
          className="overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex items-center gap-2.5">
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                custom_blocklist ({customBlocklist.length})
              </span>
              {policyMeta('custom_blocklist') && (
                <span className="font-mono-tabular text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  v{policyMeta('custom_blocklist')?.version}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              {canMutate && (
                <button
                  type="button"
                  onClick={() => {
                    setBulkError(null);
                    setBulkOpen(true);
                  }}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3.5 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--divider-soft)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <FileUp className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                  <span>{translate(lang, 'komdigi.bulkImportBtn')}</span>
                </button>
              )}
              {canMutate && (
                <button
                  type="button"
                  disabled={savingKey !== null}
                  onClick={() => void savePolicy('custom_blocklist', customBlocklist)}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <Save className="h-4 w-4" />
                  <span>
                    {savingKey === 'custom_blocklist'
                      ? translate(lang, 'policy.saving')
                      : translate(lang, 'policy.saveMarksPending')}
                  </span>
                </button>
              )}
            </div>
          </div>

          <div className="p-6 space-y-6">
            {canMutate && (
              <form
                onSubmit={handleAddBlockRule}
                className="grid grid-cols-1 md:grid-cols-12 gap-3.5 items-end rounded-[18px] border p-5"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="md:col-span-5">
                  <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'komdigi.addRuleDomain')}
                  </label>
                  <input
                    type="text"
                    value={newBlockDomain}
                    onChange={(e) => setNewBlockDomain(e.target.value)}
                    placeholder="evil.test / *.tracker.test"
                    className={inputClass}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  />
                </div>
                <div className="md:col-span-3">
                  <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'komdigi.ruleAction')}
                  </label>
                  <select
                    value={newBlockKind}
                    onChange={(e) => setNewBlockKind(e.target.value as ActionKind)}
                    className={inputClass}
                    style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                  >
                    <option value="default">{translate(lang, 'komdigi.actionDefault')}</option>
                    <option value="block_page_redirect">{translate(lang, 'komdigi.actionRedirect')}</option>
                    <option value="nx_domain">{translate(lang, 'komdigi.actionNxdomain')}</option>
                    <option value="no_data">{translate(lang, 'komdigi.actionNodata')}</option>
                    <option value="cname">{translate(lang, 'komdigi.actionCname')}</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  {newBlockKind === 'cname' && (
                    <>
                      <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                        {translate(lang, 'komdigi.cnameTarget')}
                      </label>
                      <input
                        type="text"
                        value={newBlockCname}
                        onChange={(e) => setNewBlockCname(e.target.value)}
                        placeholder="safe.isp.net.id"
                        className={inputClass}
                        style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                      />
                    </>
                  )}
                </div>
                <div className="md:col-span-2">
                  <button
                    type="submit"
                    className="apple-pressable inline-flex w-full items-center justify-center gap-1.5 rounded-full border px-4 py-2 text-[14px] font-normal cursor-pointer"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      borderColor: 'var(--accent)',
                      color: 'var(--accent)',
                    }}
                  >
                    <Plus className="h-4 w-4" />
                    <span>{translate(lang, 'komdigi.addRule')}</span>
                  </button>
                </div>
              </form>
            )}

            <div className="relative">
              <Search
                className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4"
                style={{ color: 'var(--text-muted)' }}
              />
              <input
                type="text"
                value={blockFilter}
                onChange={(e) => setBlockFilter(e.target.value)}
                placeholder={translate(lang, 'komdigi.searchDomain')}
                className="h-11 w-full rounded-full border pl-10 pr-4 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              />
            </div>

            <div
              className="max-h-96 overflow-y-auto rounded-[18px] border"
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
                    <th className="px-4 py-3 font-semibold">Domain</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'komdigi.ruleAction')}</th>
                    {canMutate && (
                      <th className="px-4 py-3 text-right font-semibold">{translate(lang, 'common.actions')}</th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  {filteredBlocklist.length === 0 ? (
                    <tr>
                      <td
                        colSpan={canMutate ? 3 : 2}
                        className="px-4 py-8 text-center text-[14px]"
                        style={{ color: 'var(--text-muted)' }}
                      >
                        {translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    filteredBlocklist.slice(0, 500).map((rule) => (
                      <tr key={rule.domain} style={{ borderColor: 'var(--divider-soft)' }}>
                        <td className="px-4 py-3 font-semibold">{rule.domain}</td>
                        <td className="px-4 py-3">
                          <StatusBadge variant={rule.action ? 'warn' : 'neutral'}>
                            {formatBlockAction(rule.action, translate(lang, 'komdigi.actionDefault'))}
                          </StatusBadge>
                        </td>
                        {canMutate && (
                          <td className="px-4 py-3 text-right">
                            <button
                              type="button"
                              aria-label={`${translate(lang, 'common.delete')} ${rule.domain}`}
                              onClick={() =>
                                setCustomBlocklist((prev) => prev.filter((x) => x.domain !== rule.domain))
                              }
                              className="apple-pressable inline-flex items-center gap-1 rounded-[11px] border px-2.5 py-1.5 text-[12px] hover:opacity-80 cursor-pointer"
                              style={{
                                backgroundColor: 'var(--bg-surface-2)',
                                borderColor: 'var(--divider-soft)',
                                color: 'var(--danger)',
                              }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            {filteredBlocklist.length > 500 && (
              <div className="text-[12px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                Showing first 500 of {filteredBlocklist.length.toLocaleString()} matching entries.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Global Whitelist */}
      {tab === 'whitelist' && (
        <div
          className="overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex items-center gap-2.5">
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                whitelist ({whitelist.length})
              </span>
              <HelpTip lang={lang} text={translate(lang, 'komdigi.helpWhitelist')} />
              {policyMeta('whitelist') && (
                <span className="font-mono-tabular text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  v{policyMeta('whitelist')?.version}
                </span>
              )}
            </div>
            {canMutate && (
              <button
                type="button"
                disabled={savingKey !== null}
                onClick={() => void savePolicy('whitelist', whitelist)}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <Save className="h-4 w-4" />
                <span>
                  {savingKey === 'whitelist'
                    ? translate(lang, 'policy.saving')
                    : translate(lang, 'policy.saveMarksPending')}
                </span>
              </button>
            )}
          </div>

          <div className="p-6 space-y-6">
            {canMutate && (
              <form
                onSubmit={handleAddWhitelist}
                className="flex flex-col sm:flex-row gap-3 rounded-[18px] border p-5"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <input
                  type="text"
                  value={newWlInput}
                  onChange={(e) => setNewWlInput(e.target.value)}
                  placeholder={translate(lang, 'komdigi.whitelistAddPlaceholder')}
                  className="flex-1 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                  style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                />
                <button
                  type="submit"
                  className="apple-pressable inline-flex items-center justify-center gap-1.5 rounded-full border px-5 py-2 text-[14px] font-normal cursor-pointer shrink-0"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--accent)',
                    color: 'var(--accent)',
                  }}
                >
                  <Plus className="h-4 w-4" />
                  <span>{translate(lang, 'komdigi.addWhitelist')}</span>
                </button>
              </form>
            )}

            <div className="relative">
              <Search
                className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4"
                style={{ color: 'var(--text-muted)' }}
              />
              <input
                type="text"
                value={wlFilter}
                onChange={(e) => setWlFilter(e.target.value)}
                placeholder={translate(lang, 'komdigi.searchDomain')}
                className="h-11 w-full rounded-full border pl-10 pr-4 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              />
            </div>

            <div
              className="max-h-96 overflow-y-auto rounded-[18px] border divide-y"
              style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
            >
              {filteredWhitelist.length === 0 ? (
                <div className="px-4 py-8 text-center text-[14px] font-mono-tabular" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'common.noData')}
                </div>
              ) : (
                filteredWhitelist.map((dom) => (
                  <div
                    key={dom}
                    className="flex items-center justify-between px-5 py-3 text-[14px] font-mono-tabular"
                    style={{ borderColor: 'var(--divider-soft)' }}
                  >
                    <span>{dom}</span>
                    {canMutate && (
                      <button
                        type="button"
                        onClick={() => setWhitelist((prev) => prev.filter((x) => x !== dom))}
                        className="apple-pressable rounded-[11px] border px-2.5 py-1.5 text-[12px] hover:opacity-80 cursor-pointer"
                        style={{
                          backgroundColor: 'var(--bg-surface-2)',
                          borderColor: 'var(--divider-soft)',
                          color: 'var(--danger)',
                        }}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: Local Overrides */}
      {tab === 'overrides' && (
        <div
          className="overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex items-center gap-2.5">
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                local_overrides ({localOverrides.length})
              </span>
              <HelpTip lang={lang} text={translate(lang, 'komdigi.helpOverrides')} />
              {policyMeta('local_overrides') && (
                <span className="font-mono-tabular text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  v{policyMeta('local_overrides')?.version}
                </span>
              )}
            </div>
            {canMutate && (
              <button
                type="button"
                disabled={savingKey !== null}
                onClick={() => void savePolicy('local_overrides', localOverrides)}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <Save className="h-4 w-4" />
                <span>
                  {savingKey === 'local_overrides'
                    ? translate(lang, 'policy.saving')
                    : translate(lang, 'policy.saveMarksPending')}
                </span>
              </button>
            )}
          </div>

          <div className="p-6 space-y-6">
            {canMutate && (
              <form
                onSubmit={handleSaveOverrideItem}
                className="rounded-[18px] border p-5 space-y-4"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
              >
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                  <div className="md:col-span-2">
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideName')}
                    </label>
                    <input
                      type="text"
                      value={ovName}
                      onChange={(e) => setOvName(e.target.value)}
                      placeholder="portal.isp.internal"
                      className={inputClass}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                  <div>
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideTtl')}
                    </label>
                    <input
                      type="number"
                      min={1}
                      value={ovTtl}
                      onChange={(e) => setOvTtl(e.target.value)}
                      className={inputClass}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                  <div>
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideCname')}
                    </label>
                    <input
                      type="text"
                      disabled={Boolean(ovAText.trim() || ovAaaaText.trim() || ovTxtText.trim())}
                      value={ovCname}
                      onChange={(e) => setOvCname(e.target.value)}
                      placeholder="cdn.isp.internal"
                      className={`${inputClass} disabled:opacity-50`}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideA')}
                    </label>
                    <input
                      type="text"
                      disabled={Boolean(ovCname.trim())}
                      value={ovAText}
                      onChange={(e) => setOvAText(e.target.value)}
                      placeholder="10.10.10.5, 10.10.10.6"
                      className={`${inputClass} disabled:opacity-50`}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                  <div>
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideAaaa')}
                    </label>
                    <input
                      type="text"
                      disabled={Boolean(ovCname.trim())}
                      value={ovAaaaText}
                      onChange={(e) => setOvAaaaText(e.target.value)}
                      placeholder="2001:db8::5"
                      className={`${inputClass} disabled:opacity-50`}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                  <div>
                    <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.overrideTxt')}
                    </label>
                    <textarea
                      rows={2}
                      disabled={Boolean(ovCname.trim())}
                      value={ovTxtText}
                      onChange={(e) => setOvTxtText(e.target.value)}
                      placeholder="v=spf1 ~all"
                      className={`${inputClass} disabled:opacity-50`}
                      style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-end gap-2.5 pt-1">
                  {editingOvIndex !== null && (
                    <button
                      type="button"
                      onClick={resetOverrideForm}
                      className="apple-pressable rounded-[11px] border px-3.5 py-2 text-[14px] font-normal cursor-pointer"
                      style={{
                        backgroundColor: 'var(--bg-surface)',
                        borderColor: 'var(--divider-soft)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {translate(lang, 'common.cancel')}
                    </button>
                  )}
                  <button
                    type="submit"
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-5 py-2 text-[14px] font-normal cursor-pointer"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      borderColor: 'var(--accent)',
                      color: 'var(--accent)',
                    }}
                  >
                    <Plus className="h-4 w-4" />
                    <span>
                      {editingOvIndex !== null
                        ? translate(lang, 'komdigi.updateOverride')
                        : translate(lang, 'komdigi.addOverride')}
                    </span>
                  </button>
                </div>
              </form>
            )}

            <div className="relative">
              <Search
                className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4"
                style={{ color: 'var(--text-muted)' }}
              />
              <input
                type="text"
                value={ovFilter}
                onChange={(e) => setOvFilter(e.target.value)}
                placeholder={translate(lang, 'komdigi.searchDomain')}
                className="h-11 w-full rounded-full border pl-10 pr-4 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              />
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
                    <th className="px-4 py-3 font-semibold">Name</th>
                    <th className="px-4 py-3 font-semibold">TTL</th>
                    <th className="px-4 py-3 font-semibold">A</th>
                    <th className="px-4 py-3 font-semibold">AAAA</th>
                    <th className="px-4 py-3 font-semibold">CNAME</th>
                    <th className="px-4 py-3 font-semibold">TXT</th>
                    {canMutate && (
                      <th className="px-4 py-3 text-right font-semibold">{translate(lang, 'common.actions')}</th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  {filteredOverrides.length === 0 ? (
                    <tr>
                      <td
                        colSpan={canMutate ? 7 : 6}
                        className="px-4 py-8 text-center text-[14px]"
                        style={{ color: 'var(--text-muted)' }}
                      >
                        {translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    filteredOverrides.map((ov) => {
                      const origIdx = localOverrides.indexOf(ov);
                      return (
                        <tr key={ov.name} style={{ borderColor: 'var(--divider-soft)' }}>
                          <td className="px-4 py-3 font-semibold">{ov.name}</td>
                          <td className="px-4 py-3">{ov.ttl}</td>
                          <td className="px-4 py-3">{ov.a.join(', ') || '-'}</td>
                          <td className="px-4 py-3">{ov.aaaa.join(', ') || '-'}</td>
                          <td className="px-4 py-3">{ov.cname || '-'}</td>
                          <td className="px-4 py-3">{ov.txt.length ? ov.txt.join(' | ') : '-'}</td>
                          {canMutate && (
                            <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => handleEditOverride(origIdx)}
                                className="apple-pressable rounded-full border px-3 py-1 text-[12px] font-normal cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--bg-surface)',
                                  borderColor: 'var(--accent)',
                                  color: 'var(--accent)',
                                }}
                              >
                                {translate(lang, 'subnets.editBtn')}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  if (editingOvIndex === origIdx) {
                                    resetOverrideForm();
                                  } else if (editingOvIndex !== null && origIdx < editingOvIndex) {
                                    setEditingOvIndex(editingOvIndex - 1);
                                  }
                                  setLocalOverrides((prev) => prev.filter((_, i) => i !== origIdx));
                                }}
                                className="apple-pressable rounded-[11px] border px-2.5 py-1.5 text-[12px] cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--bg-surface-2)',
                                  borderColor: 'var(--divider-soft)',
                                  color: 'var(--danger)',
                                }}
                              >
                                <Trash2 className="h-3.5 w-3.5 inline" />
                              </button>
                            </td>
                          )}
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

      {/* Bulk Blocklist Import Preview Modal */}
      {bulkOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4"
          onClick={() => setBulkOpen(false)}
        >
          <div
            className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2.5">
                <ListFilter className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                <span className="text-[17px] font-semibold tracking-[-0.02em]">
                  {translate(lang, 'komdigi.bulkModalTitle')}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setBulkOpen(false)}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5 text-[14px]">
              <p className="m-0 text-[14px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'komdigi.bulkHelp')}
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <label
                  className="apple-pressable inline-flex items-center gap-2 rounded-[11px] border px-3.5 py-2 text-[14px] font-normal cursor-pointer hover:opacity-85"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--divider-soft)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Upload className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                  <span>{translate(lang, 'komdigi.bulkUploadFile')}</span>
                  <input
                    type="file"
                    accept=".txt,.hosts,.zone,.rpz,.list,.db"
                    onChange={(e) => void handleBulkFileUpload(e)}
                    className="hidden"
                  />
                </label>

                <input
                  type="text"
                  value={bulkZoneHint}
                  onChange={(e) => setBulkZoneHint(e.target.value)}
                  placeholder={translate(lang, 'komdigi.bulkZoneHint')}
                  className="flex-1 min-w-48 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                  style={inputStyle}
                />
              </div>

              <textarea
                rows={7}
                value={bulkContent}
                onChange={(e) => setBulkContent(e.target.value)}
                placeholder={translate(lang, 'komdigi.bulkContentPlaceholder')}
                className="w-full rounded-[11px] border p-3.5 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              />

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={bulkAnalyzing}
                  onClick={() => void handleRunBulkPreview()}
                  className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <Search className="h-4 w-4" />
                  <span>
                    {bulkAnalyzing
                      ? translate(lang, 'komdigi.bulkAnalyzing')
                      : translate(lang, 'komdigi.bulkPreviewRun')}
                  </span>
                </button>
              </div>

              {bulkError && (
                <div
                  className="rounded-[18px] border px-5 py-3.5 text-[13px] font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  {bulkError}
                </div>
              )}

              {bulkPreview && (
                <div
                  className="rounded-[18px] border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--divider-soft)' }}
                >
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono-tabular">
                    <div
                      className="rounded-[14px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'komdigi.bulkFormat')}
                      </div>
                      <div className="mt-1 text-[15px] font-semibold">{bulkPreview.format}</div>
                    </div>
                    <div
                      className="rounded-[14px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'komdigi.bulkValid')}
                      </div>
                      <div className="mt-1 text-[15px] font-semibold" style={{ color: 'var(--ok)' }}>
                        {bulkPreview.valid_domains.length.toLocaleString()}
                      </div>
                    </div>
                    <div
                      className="rounded-[14px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'komdigi.bulkInvalid')}
                      </div>
                      <div className="mt-1 text-[15px] font-semibold" style={{ color: 'var(--warn)' }}>
                        {bulkPreview.invalid_count.toLocaleString()}
                      </div>
                    </div>
                    <div
                      className="rounded-[14px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'komdigi.bulkDuplicate')}
                      </div>
                      <div className="mt-1 text-[15px] font-semibold">
                        {bulkPreview.duplicate_count.toLocaleString()}
                      </div>
                    </div>
                  </div>

                  {bulkPreview.valid_domains.length > 0 && (
                    <>
                      <div>
                        <div className="mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                          {translate(lang, 'komdigi.bulkSamplePreview')}
                        </div>
                        <pre
                          className="m-0 max-h-36 overflow-auto rounded-[11px] border p-3 text-[12px] font-mono-tabular"
                          style={{
                            backgroundColor: 'var(--bg-inset)',
                            borderColor: 'var(--border)',
                            color: 'var(--text-primary)',
                          }}
                        >
                          {bulkPreview.valid_domains.slice(0, 100).join('\n')}
                        </pre>
                      </div>

                      <div
                        className="flex flex-wrap items-end justify-between gap-3 border-t pt-4"
                        style={{ borderColor: 'var(--divider-soft)' }}
                      >
                        <div className="flex flex-wrap items-center gap-3">
                          <div>
                            <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                              {translate(lang, 'komdigi.bulkApplyAction')}
                            </label>
                            <select
                              value={bulkApplyKind}
                              onChange={(e) => setBulkApplyKind(e.target.value as ActionKind)}
                              className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                              style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                            >
                              <option value="default">{translate(lang, 'komdigi.actionDefault')}</option>
                              <option value="block_page_redirect">{translate(lang, 'komdigi.actionRedirect')}</option>
                              <option value="nx_domain">{translate(lang, 'komdigi.actionNxdomain')}</option>
                              <option value="no_data">{translate(lang, 'komdigi.actionNodata')}</option>
                              <option value="cname">{translate(lang, 'komdigi.actionCname')}</option>
                            </select>
                          </div>
                          {bulkApplyKind === 'cname' && (
                            <div>
                              <label className="block mb-1.5 text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                                {translate(lang, 'komdigi.cnameTarget')}
                              </label>
                              <input
                                type="text"
                                value={bulkApplyCname}
                                onChange={(e) => setBulkApplyCname(e.target.value)}
                                className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                                style={{ ...inputStyle, backgroundColor: 'var(--bg-surface)' }}
                              />
                            </div>
                          )}
                        </div>

                        <button
                          type="button"
                          onClick={handleApplyBulkPreview}
                          className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                          style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                        >
                          <CheckCircle2 className="h-4 w-4" />
                          <span>{translate(lang, 'komdigi.bulkApplyBtn')}</span>
                        </button>
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
