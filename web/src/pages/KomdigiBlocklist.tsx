import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { CheckCircle2, FileUp, Plus, RefreshCw, Save, Search, Sparkles, Trash2, Upload } from 'lucide-react';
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
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, Select, TextArea, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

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

  const tabOptions: Array<{ value: KomdigiTab; label: string }> = [
    { value: 'config', label: translate(lang, 'komdigi.tabConfig') },
    { value: 'blocklist', label: `${translate(lang, 'komdigi.tabBlocklist')} (${customBlocklist.length})` },
    { value: 'whitelist', label: `${translate(lang, 'komdigi.tabWhitelist')} (${whitelist.length})` },
    { value: 'overrides', label: `${translate(lang, 'komdigi.tabOverrides')} (${localOverrides.length})` },
  ];

  const stateList = onlineNodes.map((n) => komdigiStates[n.node_id]).filter((st): st is KomdigiSyncState => Boolean(st));
  const richest = stateList.reduce<KomdigiSyncState | null>((best, st) => (!best || st.domain_count > best.domain_count ? st : best), null);
  const latestSync = stateList.reduce<KomdigiSyncState | null>((best, st) => (!best || st.last_sync_at > best.last_sync_at ? st : best), null);
  const nodesWithError = onlineNodes.filter((n) => komdigiStates[n.node_id]?.last_error || komdigiStateErrors[n.node_id]).length;

  const actionOptions = (
    <>
      <option value="default">{translate(lang, 'komdigi.actionDefault')}</option>
      <option value="block_page_redirect">{translate(lang, 'komdigi.actionRedirect')}</option>
      <option value="nx_domain">{translate(lang, 'komdigi.actionNxdomain')}</option>
      <option value="no_data">{translate(lang, 'komdigi.actionNodata')}</option>
      <option value="cname">{translate(lang, 'komdigi.actionCname')}</option>
    </>
  );

  const versionTag = (key: string) => {
    const meta = policyMeta(key);
    if (!meta) return null;
    return (
      <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
        v{meta.version}
        {meta.updated_by && meta.updated_by.length <= 32 ? ` · ${meta.updated_by}` : ''}
      </span>
    );
  };

  const saveButton = (key: string, payload: unknown) =>
    canMutate ? (
      <Button icon={Save} size="sm" loading={savingKey === key} disabled={savingKey !== null} onClick={() => void savePolicy(key, payload)}>
        {savingKey === key ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
      </Button>
    ) : null;

  const syncColumns: Column<(typeof onlineNodes)[number]>[] = [
    {
      key: 'node',
      header: translate(lang, 'komdigi.colNode'),
      render: (n) => (
        <div>
          <div className="font-semibold">{n.name}</div>
          <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
            {n.role}
          </div>
        </div>
      ),
    },
    { key: 'serial', header: translate(lang, 'komdigi.colSerial'), mono: true, render: (n) => komdigiStates[n.node_id]?.soa_serial ?? '-' },
    {
      key: 'domains',
      header: translate(lang, 'komdigi.colDomains'),
      align: 'right',
      render: (n) => {
        const st = komdigiStates[n.node_id];
        return st ? st.domain_count.toLocaleString() : '-';
      },
    },
    { key: 'mode', header: translate(lang, 'komdigi.colMode'), mono: true, render: (n) => komdigiStates[n.node_id]?.last_sync_mode || '-' },
    {
      key: 'last',
      header: translate(lang, 'komdigi.colLastSync'),
      mono: true,
      render: (n) => {
        const st = komdigiStates[n.node_id];
        return st ? formatTs(st.last_sync_at) : '-';
      },
    },
    {
      key: 'error',
      header: translate(lang, 'komdigi.colError'),
      wrap: true,
      render: (n) => {
        const err = komdigiStateErrors[n.node_id] || komdigiStates[n.node_id]?.last_error;
        return (
          <span className="font-mono-tabular text-caption" style={{ color: err ? 'var(--danger)' : 'var(--text-muted)' }}>
            {err || '-'}
          </span>
        );
      },
    },
  ];

  const blockColumns: Column<CustomBlockRuleSpec>[] = [
    { key: 'domain', header: 'Domain', mono: true, render: (rule) => <span className="font-semibold">{rule.domain}</span> },
    {
      key: 'action',
      header: translate(lang, 'komdigi.ruleAction'),
      render: (rule) => (
        <StatusBadge variant={rule.action ? 'warn' : 'neutral'}>
          {formatBlockAction(rule.action, translate(lang, 'komdigi.actionDefault'))}
        </StatusBadge>
      ),
    },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (rule: CustomBlockRuleSpec) => (
              <IconButton
                icon={Trash2}
                label={`${translate(lang, 'common.delete')} ${rule.domain}`}
                onClick={() => setCustomBlocklist((prev) => prev.filter((x) => x.domain !== rule.domain))}
              />
            ),
          },
        ]
      : []),
  ];

  const whitelistColumns: Column<string>[] = [
    { key: 'domain', header: 'Domain', mono: true, render: (dom) => dom },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (dom: string) => (
              <IconButton
                icon={Trash2}
                label={`${translate(lang, 'common.delete')} ${dom}`}
                onClick={() => setWhitelist((prev) => prev.filter((x) => x !== dom))}
              />
            ),
          },
        ]
      : []),
  ];

  const overrideColumns: Column<LocalOverrideSpec>[] = [
    { key: 'name', header: 'Name', mono: true, render: (ov) => <span className="font-semibold">{ov.name}</span> },
    { key: 'ttl', header: 'TTL', mono: true, align: 'right', render: (ov) => ov.ttl },
    { key: 'a', header: 'A', mono: true, wrap: true, render: (ov) => ov.a.join(', ') || '-' },
    { key: 'aaaa', header: 'AAAA', mono: true, wrap: true, render: (ov) => ov.aaaa.join(', ') || '-' },
    { key: 'cname', header: 'CNAME', mono: true, wrap: true, render: (ov) => ov.cname || '-' },
    { key: 'txt', header: 'TXT', mono: true, wrap: true, render: (ov) => (ov.txt.length ? ov.txt.join(' | ') : '-') },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (ov: LocalOverrideSpec) => {
              const origIdx = localOverrides.indexOf(ov);
              return (
                <div className="inline-flex items-center gap-2">
                  <Button variant="quiet" size="sm" onClick={() => handleEditOverride(origIdx)}>
                    {translate(lang, 'subnets.editBtn')}
                  </Button>
                  <IconButton
                    icon={Trash2}
                    label={`${translate(lang, 'common.delete')} ${ov.name}`}
                    onClick={() => {
                      if (editingOvIndex === origIdx) {
                        resetOverrideForm();
                      } else if (editingOvIndex !== null && origIdx < editingOvIndex) {
                        setEditingOvIndex(editingOvIndex - 1);
                      }
                      setLocalOverrides((prev) => prev.filter((_, i) => i !== origIdx));
                    }}
                  />
                </div>
              );
            },
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'komdigi.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button
              variant="secondary"
              icon={RefreshCw}
              loading={loading}
              onClick={() => {
                void loadPolicies();
                void loadNodeKomdigiStates();
              }}
            >
              {translate(lang, 'shell.refresh')}
            </Button>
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

      {loadError && (
        <Notice tone="danger">
          <span className="font-mono-tabular">{loadError}</span>
        </Notice>
      )}

      {feedback && (
        <Notice
          tone={feedback.kind === 'ok' ? 'ok' : 'danger'}
          onDismiss={() => setFeedback(null)}
          dismissLabel={translate(lang, 'common.close')}
        >
          <span className="font-mono-tabular">{feedback.text}</span>
        </Notice>
      )}

      <StatStrip
        items={[
          {
            label: translate(lang, 'komdigi.statRpzDomains'),
            value: richest ? richest.domain_count.toLocaleString() : '-',
            sub: richest ? `${komdigiCfg.zone} · ${translate(lang, 'komdigi.colSerial')} ${richest.soa_serial}` : komdigiCfg.zone,
          },
          {
            label: translate(lang, 'komdigi.statLastSync'),
            value: latestSync && latestSync.last_sync_at ? new Date(latestSync.last_sync_at * 1000).toLocaleTimeString([], { hour12: false }) : translate(lang, 'komdigi.statNever'),
            sub: latestSync && latestSync.last_sync_at ? `${new Date(latestSync.last_sync_at * 1000).toLocaleDateString()} · ${latestSync.last_sync_mode || '-'}` : undefined,
          },
          {
            label: translate(lang, 'komdigi.statSyncErrors'),
            value: nodesWithError,
            tone: nodesWithError > 0 ? 'danger' : 'ok',
            sub: `${stateList.length}/${onlineNodes.length} ${translate(lang, 'komdigi.statNodesReporting')}`,
          },
          {
            label: translate(lang, 'komdigi.statRules'),
            value: customBlocklist.length.toLocaleString(),
            sub: `${translate(lang, 'komdigi.tabWhitelist')}: ${whitelist.length} · ${translate(lang, 'komdigi.tabOverrides')}: ${localOverrides.length}`,
          },
        ]}
      />

      <Segmented ariaLabel={translate(lang, 'komdigi.title')} options={tabOptions} value={tab} onChange={setTab} />

      {tab === 'config' && (
        <>
          <form onSubmit={(e) => void handleSaveKomdigiConfig(e)}>
            <Panel
              title="komdigi_config"
              description={versionTag('komdigi_config')}
              actions={
                <>
                  <HelpTip lang={lang} text={translate(lang, 'komdigi.helpConfig')} align="right" />
                  {canMutate && (
                    <Button variant="secondary" size="sm" icon={Sparkles} onClick={handleApplyOfficialPreset}>
                      {translate(lang, 'komdigi.applyPreset')}
                    </Button>
                  )}
                </>
              }
            >
              <div className="space-y-5">
                <label className="inline-flex cursor-pointer items-center gap-2.5 text-body">
                  <input
                    type="checkbox"
                    disabled={!canMutate}
                    checked={komdigiCfg.enabled}
                    onChange={(e) => setKomdigiCfg((p) => ({ ...p, enabled: e.target.checked }))}
                    className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                  />
                  <span>{translate(lang, 'komdigi.enabled')}</span>
                </label>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <Field label={translate(lang, 'komdigi.zone')} htmlFor="kd-zone">
                    <TextInput
                      id="kd-zone"
                      type="text"
                      disabled={!canMutate}
                      value={komdigiCfg.zone}
                      onChange={(e) => setKomdigiCfg((p) => ({ ...p, zone: e.target.value }))}
                    />
                  </Field>
                  <Field label={translate(lang, 'komdigi.pollInterval')} htmlFor="kd-poll">
                    <TextInput
                      id="kd-poll"
                      type="number"
                      min={10}
                      disabled={!canMutate}
                      value={komdigiCfg.poll_interval_seconds}
                      onChange={(e) => setKomdigiCfg((p) => ({ ...p, poll_interval_seconds: Number(e.target.value) || 0 }))}
                    />
                  </Field>
                  <Field label={translate(lang, 'komdigi.syncMode')} htmlFor="kd-mode">
                    <Select
                      id="kd-mode"
                      disabled={!canMutate}
                      value={komdigiCfg.mode}
                      onChange={(e) =>
                        setKomdigiCfg((p) => ({ ...p, mode: e.target.value === 'cluster_mirror' ? 'cluster_mirror' : 'direct_pull' }))
                      }
                    >
                      <option value="direct_pull">{translate(lang, 'komdigi.modeDirect')}</option>
                      <option value="cluster_mirror">{translate(lang, 'komdigi.modeMirror')}</option>
                    </Select>
                  </Field>
                </div>

                <Field label={translate(lang, 'komdigi.primaries')} htmlFor="kd-primaries" hint={translate(lang, 'komdigi.primariesHint')}>
                  <TextArea
                    id="kd-primaries"
                    rows={2}
                    disabled={!canMutate}
                    value={primariesText}
                    onChange={(e) => setPrimariesText(e.target.value)}
                  />
                </Field>

                {canMutate && (
                  <div className="flex justify-end border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
                    <Button type="submit" icon={Save} loading={savingKey === 'komdigi_config'} disabled={savingKey !== null}>
                      {savingKey === 'komdigi_config' ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
                    </Button>
                  </div>
                )}
              </div>
            </Panel>
          </form>

          <Panel
            flush
            title={translate(lang, 'komdigi.syncStatusTitle')}
            actions={
              canMutate && onlineNodes.length > 0 ? (
                <>
                  <div className="w-[220px]">
                    <Select
                      aria-label={translate(lang, 'komdigi.targetNode')}
                      value={syncTargetNodeId}
                      onChange={(e) => setSyncTargetNodeId(e.target.value)}
                    >
                      {onlineNodes.map((n) => (
                        <option key={n.node_id} value={n.node_id}>
                          {n.name} ({n.role})
                        </option>
                      ))}
                    </Select>
                  </div>
                  <Button icon={RefreshCw} loading={syncingRpz} disabled={!syncTargetNodeId} onClick={() => void handleTriggerManualSync()}>
                    {syncingRpz ? translate(lang, 'komdigi.syncingNode') : translate(lang, 'komdigi.triggerSync')}
                  </Button>
                </>
              ) : undefined
            }
          >
            <DataTable
              caption={translate(lang, 'komdigi.syncStatusTitle')}
              columns={syncColumns}
              rows={onlineNodes}
              rowKey={(n) => n.node_id}
              empty={{ title: translate(lang, 'komdigi.emptySync'), hint: translate(lang, 'komdigi.emptySyncHint') }}
            />
          </Panel>
        </>
      )}

      {tab === 'blocklist' && (
        <Panel
          flush
          title={`custom_blocklist (${customBlocklist.length})`}
          description={versionTag('custom_blocklist')}
          actions={
            canMutate ? (
              <>
                <Button
                  variant="quiet"
                  size="sm"
                  icon={FileUp}
                  onClick={() => {
                    setBulkError(null);
                    setBulkOpen(true);
                  }}
                >
                  {translate(lang, 'komdigi.bulkImportBtn')}
                </Button>
                {saveButton('custom_blocklist', customBlocklist)}
              </>
            ) : undefined
          }
        >
          {canMutate && (
            <form
              onSubmit={handleAddBlockRule}
              className="grid grid-cols-1 items-end gap-3 border-b px-5 py-4 md:grid-cols-12"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="md:col-span-5">
                <Field label={translate(lang, 'komdigi.addRuleDomain')} htmlFor="kd-new-domain">
                  <TextInput
                    id="kd-new-domain"
                    type="text"
                    value={newBlockDomain}
                    onChange={(e) => setNewBlockDomain(e.target.value)}
                    placeholder="evil.test / *.tracker.test"
                  />
                </Field>
              </div>
              <div className="md:col-span-3">
                <Field label={translate(lang, 'komdigi.ruleAction')} htmlFor="kd-new-kind">
                  <Select id="kd-new-kind" value={newBlockKind} onChange={(e) => setNewBlockKind(e.target.value as ActionKind)}>
                    {actionOptions}
                  </Select>
                </Field>
              </div>
              <div className="md:col-span-2">
                {newBlockKind === 'cname' && (
                  <Field label={translate(lang, 'komdigi.cnameTarget')} htmlFor="kd-new-cname">
                    <TextInput
                      id="kd-new-cname"
                      type="text"
                      value={newBlockCname}
                      onChange={(e) => setNewBlockCname(e.target.value)}
                      placeholder="safe.isp.net.id"
                    />
                  </Field>
                )}
              </div>
              <div className="md:col-span-2">
                <Button type="submit" variant="secondary" icon={Plus} fullWidth>
                  {translate(lang, 'komdigi.addRule')}
                </Button>
              </div>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'komdigi.searchDomain')}
              value={blockFilter}
              onChange={(e) => setBlockFilter(e.target.value)}
              placeholder={translate(lang, 'komdigi.searchDomain')}
            />
          </div>

          <div className="max-h-[28rem] overflow-y-auto">
            <DataTable
              caption="custom_blocklist"
              columns={blockColumns}
              rows={filteredBlocklist.slice(0, 500)}
              rowKey={(rule) => rule.domain}
              empty={{ title: translate(lang, 'komdigi.emptyBlocklist'), hint: translate(lang, 'komdigi.emptyBlocklistHint') }}
            />
          </div>
          {filteredBlocklist.length > 500 && (
            <div className="border-t px-5 py-3 text-caption tabular-nums" style={{ borderColor: 'var(--divider-soft)', color: 'var(--text-muted)' }}>
              Showing first 500 of {filteredBlocklist.length.toLocaleString()} matching entries.
            </div>
          )}
        </Panel>
      )}

      {tab === 'whitelist' && (
        <Panel
          flush
          title={`whitelist (${whitelist.length})`}
          description={versionTag('whitelist')}
          actions={
            <>
              <HelpTip lang={lang} text={translate(lang, 'komdigi.helpWhitelist')} align="right" />
              {saveButton('whitelist', whitelist)}
            </>
          }
        >
          {canMutate && (
            <form
              onSubmit={handleAddWhitelist}
              className="flex flex-col gap-3 border-b px-5 py-4 sm:flex-row"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex-1">
                <TextInput
                  type="text"
                  aria-label={translate(lang, 'komdigi.whitelistAddPlaceholder')}
                  value={newWlInput}
                  onChange={(e) => setNewWlInput(e.target.value)}
                  placeholder={translate(lang, 'komdigi.whitelistAddPlaceholder')}
                />
              </div>
              <Button type="submit" variant="secondary" icon={Plus}>
                {translate(lang, 'komdigi.addWhitelist')}
              </Button>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'komdigi.searchDomain')}
              value={wlFilter}
              onChange={(e) => setWlFilter(e.target.value)}
              placeholder={translate(lang, 'komdigi.searchDomain')}
            />
          </div>

          <div className="max-h-[28rem] overflow-y-auto">
            <DataTable
              caption="whitelist"
              columns={whitelistColumns}
              rows={filteredWhitelist}
              rowKey={(dom) => dom}
              empty={{ title: translate(lang, 'komdigi.emptyWhitelist'), hint: translate(lang, 'komdigi.emptyWhitelistHint') }}
            />
          </div>
        </Panel>
      )}

      {tab === 'overrides' && (
        <Panel
          flush
          title={`local_overrides (${localOverrides.length})`}
          description={versionTag('local_overrides')}
          actions={
            <>
              <HelpTip lang={lang} text={translate(lang, 'komdigi.helpOverrides')} align="right" />
              {saveButton('local_overrides', localOverrides)}
            </>
          }
        >
          {canMutate && (
            <form onSubmit={handleSaveOverrideItem} className="space-y-4 border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
                <div className="md:col-span-2">
                  <Field label={translate(lang, 'komdigi.overrideName')} htmlFor="kd-ov-name">
                    <TextInput id="kd-ov-name" type="text" value={ovName} onChange={(e) => setOvName(e.target.value)} placeholder="portal.isp.internal" />
                  </Field>
                </div>
                <Field label={translate(lang, 'komdigi.overrideTtl')} htmlFor="kd-ov-ttl">
                  <TextInput id="kd-ov-ttl" type="number" min={1} value={ovTtl} onChange={(e) => setOvTtl(e.target.value)} />
                </Field>
                <Field label={translate(lang, 'komdigi.overrideCname')} htmlFor="kd-ov-cname">
                  <TextInput
                    id="kd-ov-cname"
                    type="text"
                    disabled={Boolean(ovAText.trim() || ovAaaaText.trim() || ovTxtText.trim())}
                    value={ovCname}
                    onChange={(e) => setOvCname(e.target.value)}
                    placeholder="cdn.isp.internal"
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <Field label={translate(lang, 'komdigi.overrideA')} htmlFor="kd-ov-a">
                  <TextInput
                    id="kd-ov-a"
                    type="text"
                    disabled={Boolean(ovCname.trim())}
                    value={ovAText}
                    onChange={(e) => setOvAText(e.target.value)}
                    placeholder="10.10.10.5, 10.10.10.6"
                  />
                </Field>
                <Field label={translate(lang, 'komdigi.overrideAaaa')} htmlFor="kd-ov-aaaa">
                  <TextInput
                    id="kd-ov-aaaa"
                    type="text"
                    disabled={Boolean(ovCname.trim())}
                    value={ovAaaaText}
                    onChange={(e) => setOvAaaaText(e.target.value)}
                    placeholder="2001:db8::5"
                  />
                </Field>
                <Field label={translate(lang, 'komdigi.overrideTxt')} htmlFor="kd-ov-txt">
                  <TextArea
                    id="kd-ov-txt"
                    rows={1}
                    disabled={Boolean(ovCname.trim())}
                    value={ovTxtText}
                    onChange={(e) => setOvTxtText(e.target.value)}
                    placeholder="v=spf1 ~all"
                  />
                </Field>
              </div>

              <div className="flex items-center justify-end gap-2.5">
                {editingOvIndex !== null && (
                  <Button variant="quiet" onClick={resetOverrideForm}>
                    {translate(lang, 'common.cancel')}
                  </Button>
                )}
                <Button type="submit" variant="secondary" icon={Plus}>
                  {editingOvIndex !== null ? translate(lang, 'komdigi.updateOverride') : translate(lang, 'komdigi.addOverride')}
                </Button>
              </div>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'komdigi.searchDomain')}
              value={ovFilter}
              onChange={(e) => setOvFilter(e.target.value)}
              placeholder={translate(lang, 'komdigi.searchDomain')}
            />
          </div>

          <DataTable
            caption="local_overrides"
            columns={overrideColumns}
            rows={filteredOverrides}
            rowKey={(ov) => ov.name}
            empty={{ title: translate(lang, 'komdigi.emptyOverrides'), hint: translate(lang, 'komdigi.emptyOverridesHint') }}
          />
        </Panel>
      )}

      {bulkOpen && (
        <Modal
          size="lg"
          title={translate(lang, 'komdigi.bulkModalTitle')}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setBulkOpen(false)}
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'komdigi.bulkHelp')}
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <label className="apple-pressable inline-flex h-[30px] shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
              <Upload className="h-4 w-4" aria-hidden="true" />
              <span>{translate(lang, 'komdigi.bulkUploadFile')}</span>
              <input type="file" accept=".txt,.hosts,.zone,.rpz,.list,.db" onChange={(e) => void handleBulkFileUpload(e)} className="hidden" />
            </label>
            <div className="min-w-48 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, 'komdigi.bulkZoneHint')}
                value={bulkZoneHint}
                onChange={(e) => setBulkZoneHint(e.target.value)}
                placeholder={translate(lang, 'komdigi.bulkZoneHint')}
              />
            </div>
          </div>

          <TextArea
            rows={7}
            aria-label={translate(lang, 'komdigi.bulkContentPlaceholder')}
            value={bulkContent}
            onChange={(e) => setBulkContent(e.target.value)}
            placeholder={translate(lang, 'komdigi.bulkContentPlaceholder')}
          />

          <div className="flex justify-end">
            <Button icon={Search} loading={bulkAnalyzing} onClick={() => void handleRunBulkPreview()}>
              {bulkAnalyzing ? translate(lang, 'komdigi.bulkAnalyzing') : translate(lang, 'komdigi.bulkPreviewRun')}
            </Button>
          </div>

          {bulkError && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{bulkError}</span>
            </Notice>
          )}

          {bulkPreview && (
            <div className="space-y-4">
              <StatStrip
                items={[
                  { label: translate(lang, 'komdigi.bulkFormat'), value: <span className="text-lead">{bulkPreview.format}</span> },
                  { label: translate(lang, 'komdigi.bulkValid'), value: bulkPreview.valid_domains.length.toLocaleString(), tone: 'ok' },
                  {
                    label: translate(lang, 'komdigi.bulkInvalid'),
                    value: bulkPreview.invalid_count.toLocaleString(),
                    tone: bulkPreview.invalid_count > 0 ? 'warn' : 'default',
                  },
                  { label: translate(lang, 'komdigi.bulkDuplicate'), value: bulkPreview.duplicate_count.toLocaleString() },
                ]}
              />

              {bulkPreview.valid_domains.length > 0 && (
                <>
                  <div className="space-y-1.5">
                    <div className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.bulkSamplePreview')}
                    </div>
                    <pre
                      className="m-0 max-h-36 overflow-auto rounded-ctl border p-3 font-mono-tabular text-caption"
                      style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                    >
                      {bulkPreview.valid_domains.slice(0, 100).join('\n')}
                    </pre>
                  </div>

                  <div className="flex flex-wrap items-end justify-between gap-3 border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
                    <div className="flex flex-wrap items-end gap-3">
                      <div className="w-64">
                        <Field label={translate(lang, 'komdigi.bulkApplyAction')} htmlFor="kd-bulk-kind">
                          <Select id="kd-bulk-kind" value={bulkApplyKind} onChange={(e) => setBulkApplyKind(e.target.value as ActionKind)}>
                            {actionOptions}
                          </Select>
                        </Field>
                      </div>
                      {bulkApplyKind === 'cname' && (
                        <div className="w-56">
                          <Field label={translate(lang, 'komdigi.cnameTarget')} htmlFor="kd-bulk-cname">
                            <TextInput id="kd-bulk-cname" type="text" value={bulkApplyCname} onChange={(e) => setBulkApplyCname(e.target.value)} />
                          </Field>
                        </div>
                      )}
                    </div>
                    <Button icon={CheckCircle2} onClick={handleApplyBulkPreview}>
                      {translate(lang, 'komdigi.bulkApplyBtn')}
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}
