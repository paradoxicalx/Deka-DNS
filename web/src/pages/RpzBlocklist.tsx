import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { CheckCircle2, FileUp, Pencil, Plus, RefreshCw, Save, Search, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import {
  SAFESEARCH_PRESETS,
  buildPresetOverrides,
  mergeLocalOverrides,
  type SafeSearchPreset,
} from '../lib/safesearchPresets';
import {
  findAndParsePolicy,
  formatBlockAction,
  isValidDomainName,
  isValidHostPort,
  isValidIPv4,
  isValidIPv6,
  isValidRpzZoneName,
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
  LocalOverrideSpec,
  OverrideImportPreview,
  Peer,
  RpzLegacyConfig,
  RpzSource,
  RpzSourcesResponse,
  RpzSourceStatus,
  RpzSyncState,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { CheckboxField, Field, Select, TextArea, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

type RpzTab = 'config' | 'blocklist' | 'whitelist' | 'overrides';
type ActionKind = 'default' | 'block_page_redirect' | 'nx_domain' | 'no_data' | 'cname';

interface RpzBlocklistProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

const MAX_SOURCES = 16;
const MAX_SOURCE_SERVERS = 8;
const MIN_POLL_SECONDS = 30;
const MAX_POLL_SECONDS = 7 * 24 * 3600;
const DEFAULT_POLL_SECONDS = 300;

interface SourceDraft {
  /** Index in the draft list, or -1 while adding a new source. */
  index: number;
  id: string;
  idTouched: boolean;
  name: string;
  zone: string;
  serversText: string;
  poll: string;
  mode: RpzSource['mode'];
  enabled: boolean;
  allowShrink: boolean;
}

function emptyDraft(): SourceDraft {
  return {
    index: -1,
    id: '',
    idTouched: false,
    name: '',
    zone: '',
    serversText: '',
    poll: String(DEFAULT_POLL_SECONDS),
    mode: 'direct_pull',
    enabled: true,
    allowShrink: false,
  };
}

function draftFromSource(src: RpzSource, index: number): SourceDraft {
  return {
    index,
    id: src.id,
    idTouched: true,
    name: src.name,
    zone: src.zone,
    serversText: src.servers.join('\n'),
    poll: String(src.poll_interval_seconds),
    mode: src.mode,
    enabled: src.enabled,
    allowShrink: Boolean(src.allow_large_shrink),
  };
}

/** Turns a display name into a safe source id: lowercase letters, digits, "-", "_" and inner ".". */
function slugifySourceId(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/^[.-]+|[.]+$/g, '')
    .slice(0, 48)
    .replace(/\.+$/, '');
}

function isValidSourceId(id: string): boolean {
  return id.length > 0 && id.length <= 48 && /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(id);
}

/** Mirrors the server-side checks so mistakes show up before the policy is saved. */
function sourceFromDraft(
  draft: SourceDraft,
  others: ReadonlyArray<RpzSource>,
): { source: RpzSource } | { error: 'rpz.errId' | 'rpz.errIdTaken' | 'rpz.errName' | 'rpz.errZone' | 'rpz.errServers' | 'rpz.errInterval' | 'rpz.errLimit' } {
  const id = draft.id.trim();
  if (!isValidSourceId(id)) return { error: 'rpz.errId' };
  if (others.some((o) => o.id === id)) return { error: 'rpz.errIdTaken' };
  if (draft.index < 0 && others.length >= MAX_SOURCES) return { error: 'rpz.errLimit' };
  const name = draft.name.trim();
  if (name.length > 80) return { error: 'rpz.errName' };
  if (!isValidRpzZoneName(draft.zone)) return { error: 'rpz.errZone' };
  const poll = Number(draft.poll);
  if (!Number.isInteger(poll) || poll < MIN_POLL_SECONDS || poll > MAX_POLL_SECONDS) return { error: 'rpz.errInterval' };
  const servers = draft.mode === 'direct_pull' ? parseCsvOrLines(draft.serversText) : [];
  if (draft.mode === 'direct_pull') {
    if (servers.length === 0 || servers.length > MAX_SOURCE_SERVERS || !servers.every((srv) => isValidHostPort(srv))) {
      return { error: 'rpz.errServers' };
    }
  }
  const source: RpzSource = {
    id,
    name: name || id,
    zone: normalizeDomain(draft.zone),
    servers,
    poll_interval_seconds: poll,
    mode: draft.mode,
    enabled: draft.enabled,
  };
  if (draft.allowShrink) source.allow_large_shrink = true;
  return { source };
}

/** Reads the single-source policy older versions stored, so an existing list still shows up. */
function sourceFromLegacy(cfg: RpzLegacyConfig): RpzSource {
  const zone = normalizeDomain(cfg.zone || '');
  const source: RpzSource = {
    id: zone,
    name: zone,
    zone,
    servers: Array.isArray(cfg.primary_servers) ? cfg.primary_servers : [],
    poll_interval_seconds: cfg.poll_interval_seconds > 0 ? cfg.poll_interval_seconds : DEFAULT_POLL_SECONDS,
    mode: cfg.mode === 'cluster_mirror' ? 'cluster_mirror' : 'direct_pull',
    enabled: Boolean(cfg.enabled),
  };
  if (cfg.allow_large_shrink) source.allow_large_shrink = true;
  return source;
}

/** The saved list: the rpz_sources policy, or the earlier single-source policy read as one source. */
function parseSavedSources(list: ClusterPolicy[]): { sources: RpzSource[]; fromLegacy: boolean; version: number } {
  const parsed = findAndParsePolicy<RpzSource[]>(list, 'rpz_sources', []);
  if (parsed.present) {
    return { sources: Array.isArray(parsed.value) ? parsed.value : [], fromLegacy: false, version: parsed.version };
  }
  const legacy = findAndParsePolicy<RpzLegacyConfig | null>(list, 'komdigi_config', null);
  if (legacy.present && legacy.value && typeof legacy.value === 'object') {
    return { sources: [sourceFromLegacy(legacy.value)], fromLegacy: true, version: legacy.version };
  }
  return { sources: [], fromLegacy: false, version: 0 };
}

interface SourceAggregate {
  reporting: number;
  errorNodes: number;
  pendingNodes: number;
  domains: number;
  serial: number;
  lastSyncAt: number;
  firstError: string;
}

function aggregateSource(id: string, byNode: Record<string, RpzSourcesResponse>): SourceAggregate {
  const agg: SourceAggregate = { reporting: 0, errorNodes: 0, pendingNodes: 0, domains: 0, serial: 0, lastSyncAt: 0, firstError: '' };
  for (const resp of Object.values(byNode)) {
    const row: RpzSourceStatus | undefined = resp.sources.find((r) => r.source.id === id);
    if (!row) {
      agg.pendingNodes += 1;
      continue;
    }
    if (!row.applied) agg.pendingNodes += 1;
    const st: RpzSyncState | null = row.state;
    if (!st) continue;
    agg.reporting += 1;
    if (st.last_error) {
      agg.errorNodes += 1;
      if (!agg.firstError) agg.firstError = st.last_error;
    }
    if (st.domain_count > agg.domains) {
      agg.domains = st.domain_count;
      agg.serial = st.soa_serial;
    }
    if (st.last_sync_at > agg.lastSyncAt) agg.lastSyncAt = st.last_sync_at;
  }
  return agg;
}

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

export function RpzBlocklist({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: RpzBlocklistProps) {
  const canMutate = user.role !== 'viewer';
  const [tab, setTab] = useState<RpzTab>('config');

  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // RPZ sources state
  const [sources, setSources] = useState<RpzSource[]>([]);
  const [nodeRpz, setNodeRpz] = useState<Record<string, RpzSourcesResponse>>({});
  const [nodeRpzErrors, setNodeRpzErrors] = useState<Record<string, string>>({});
  const [draft, setDraft] = useState<SourceDraft | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [syncTargetNodeId, setSyncTargetNodeId] = useState<string>('');
  const [syncSourceId, setSyncSourceId] = useState<string>('');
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
  const [bulkZoneHint, setBulkZoneHint] = useState('');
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

  // Override Bulk Import modal state
  const [ovBulkOpen, setOvBulkOpen] = useState(false);
  const [ovBulkContent, setOvBulkContent] = useState('');
  const [ovBulkZoneHint, setOvBulkZoneHint] = useState('');
  const [ovBulkDefaultTtl, setOvBulkDefaultTtl] = useState('300');
  const [ovBulkAnalyzing, setOvBulkAnalyzing] = useState(false);
  const [ovBulkPreview, setOvBulkPreview] = useState<OverrideImportPreview | null>(null);
  const [ovBulkError, setOvBulkError] = useState<string | null>(null);
  const [ovBulkIncludeWhitelist, setOvBulkIncludeWhitelist] = useState(true);

  const loadSeqRef = useRef(0);
  const statusSeqRef = useRef(0);

  const onlineNodes = useMemo(() => overview?.nodes ?? [], [overview]);
  const onlineNodeIdsKey = useMemo(
    () => onlineNodes.map((n) => n.node_id).sort().join(','),
    [onlineNodes],
  );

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

      setSources(parseSavedSources(list).sources);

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

  const loadNodeRpzStates = useCallback(async () => {
    const seq = ++statusSeqRef.current;
    const targetIds = onlineNodeIdsKey ? onlineNodeIdsKey.split(',') : [];
    if (targetIds.length === 0) {
      setNodeRpz({});
      setNodeRpzErrors({});
      return;
    }
    const settled = await Promise.allSettled(
      targetIds.map(async (nodeId) => {
        const resp = await api.nodeRpzSources(nodeId);
        return [nodeId, resp] as const;
      }),
    );
    if (statusSeqRef.current !== seq) return;
    const nextStates: Record<string, RpzSourcesResponse> = {};
    const nextErrs: Record<string, string> = {};
    settled.forEach((res, idx) => {
      const nodeId = targetIds[idx];
      if (res.status === 'fulfilled') {
        nextStates[res.value[0]] = res.value[1];
      } else {
        nextErrs[nodeId] = res.reason instanceof Error ? res.reason.message : 'Status unavailable';
      }
    });
    setNodeRpz(nextStates);
    setNodeRpzErrors(nextErrs);
  }, [onlineNodeIdsKey]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  useEffect(() => {
    void loadNodeRpzStates();
  }, [loadNodeRpzStates]);

  useEffect(() => {
    if (!bulkOpen && !ovBulkOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setBulkOpen(false);
        setOvBulkOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [bulkOpen, ovBulkOpen]);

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

  const saved = useMemo(() => parseSavedSources(policies), [policies]);
  const dirty = JSON.stringify(sources) !== JSON.stringify(saved.sources);

  const openAddSource = () => {
    setDraftError(null);
    setDraft(emptyDraft());
  };

  const openEditSource = (index: number) => {
    setDraftError(null);
    setDraft(draftFromSource(sources[index], index));
  };

  const handleDraftSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!draft) return;
    const others = sources.filter((_, i) => i !== draft.index);
    const result = sourceFromDraft(draft, others);
    if ('error' in result) {
      setDraftError(translate(lang, result.error));
      return;
    }
    setSources((prev) => {
      if (draft.index >= 0 && draft.index < prev.length) {
        const next = [...prev];
        next[draft.index] = result.source;
        return next;
      }
      return [...prev, result.source];
    });
    setDraft(null);
    setDraftError(null);
    setFeedback(null);
  };

  const handleRemoveSource = (index: number) => {
    setSources((prev) => prev.filter((_, i) => i !== index));
    setFeedback({ kind: 'ok', text: translate(lang, 'rpz.removeConfirmNote') });
  };

  const handleTriggerManualSync = async (sourceId?: string) => {
    if (!canMutate || !syncTargetNodeId || syncingRpz) return;
    setSyncingRpz(true);
    setFeedback(null);
    try {
      const res = await api.nodeRpzSync(syncTargetNodeId, sourceId);
      const failed = res.results.filter((r) => r.error);
      const domains = res.results.reduce((sum, r) => sum + r.domain_count, 0);
      setFeedback({
        kind: failed.length > 0 ? 'err' : 'ok',
        text:
          failed.length > 0
            ? `${translate(lang, 'rpz.syncFailedSome')} (${syncTargetNodeId}): ${failed.map((r) => `${r.source_id}: ${r.error}`).join('; ')}`
            : `${translate(lang, 'rpz.syncSuccess')} (${syncTargetNodeId}): ${res.results.length} source(s), ${domains.toLocaleString()} domains`,
      });
      await loadNodeRpzStates();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : '';
      setFeedback({
        kind: 'err',
        text: code === 'SOURCE_NOT_FOUND' ? translate(lang, 'rpz.notApplied') : err instanceof Error ? err.message : 'RPZ sync failed',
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

  const handleApplySafeSearchPreset = (preset: SafeSearchPreset) => {
    if (!canMutate) return;
    const { next, added, skipped } = mergeLocalOverrides(localOverrides, buildPresetOverrides(preset));
    setLocalOverrides(next);
    setFeedback({
      kind: 'ok',
      text: `${preset.cnameTarget}: +${added.toLocaleString()} added${skipped > 0 ? ` (${skipped.toLocaleString()} already present)` : ''}. Click "${translate(lang, 'policy.saveMarksPending')}" to persist.`,
    });
  };

  const handleOvBulkFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setOvBulkContent(text);
      setOvBulkPreview(null);
      setOvBulkError(null);
    } catch (err) {
      setOvBulkError(err instanceof Error ? err.message : 'Failed to read file');
    } finally {
      e.target.value = '';
    }
  };

  const handleRunOvBulkPreview = async () => {
    if (!canMutate || ovBulkAnalyzing) return;
    if (!ovBulkContent.trim()) {
      setOvBulkError('Please paste BIND9 RPZ content or upload a file first.');
      return;
    }
    const ttl = Number(ovBulkDefaultTtl);
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 4294967295) {
      setOvBulkError('Default TTL must be an integer between 1 and 4294967295.');
      return;
    }
    setOvBulkAnalyzing(true);
    setOvBulkError(null);
    try {
      const preview = await api.previewOverrideImport(ovBulkContent, ovBulkZoneHint.trim(), ttl);
      setOvBulkPreview(preview);
    } catch (err) {
      setOvBulkError(err instanceof Error ? err.message : 'Override preview request failed');
      setOvBulkPreview(null);
    } finally {
      setOvBulkAnalyzing(false);
    }
  };

  const handleApplyOvBulkPreview = () => {
    if (!ovBulkPreview) return;
    const { next, added, skipped } = mergeLocalOverrides(localOverrides, ovBulkPreview.overrides);
    setLocalOverrides(next);

    let wlAdded = 0;
    if (ovBulkIncludeWhitelist && ovBulkPreview.whitelist_domains.length > 0) {
      const existingWl = new Set(whitelist.map(normalizeDomain));
      const newWl: string[] = [];
      for (const dom of ovBulkPreview.whitelist_domains) {
        const norm = normalizeDomain(dom);
        if (norm && !existingWl.has(norm)) {
          existingWl.add(norm);
          newWl.push(norm);
        }
      }
      wlAdded = newWl.length;
      if (newWl.length > 0) {
        setWhitelist((prev) => [...prev, ...newWl]);
      }
    }

    setOvBulkOpen(false);
    const wlNote = wlAdded > 0 ? ` and +${wlAdded.toLocaleString()} whitelist domain(s) (remember to save whitelist too)` : '';
    setFeedback({
      kind: 'ok',
      text: `Merged ${added.toLocaleString()} override(s)${skipped > 0 ? ` (${skipped.toLocaleString()} skipped)` : ''}${wlNote}. Click "${translate(lang, 'policy.saveMarksPending')}" to persist.`,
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

  const tabOptions: Array<{ value: RpzTab; label: string }> = [
    { value: 'config', label: translate(lang, 'rpz.tabConfig') },
    { value: 'blocklist', label: `${translate(lang, 'rpz.tabBlocklist')} (${customBlocklist.length})` },
    { value: 'whitelist', label: `${translate(lang, 'rpz.tabWhitelist')} (${whitelist.length})` },
    { value: 'overrides', label: `${translate(lang, 'rpz.tabOverrides')} (${localOverrides.length})` },
  ];

  const aggregates = useMemo(() => {
    const out: Record<string, SourceAggregate> = {};
    for (const src of sources) out[src.id] = aggregateSource(src.id, nodeRpz);
    return out;
  }, [sources, nodeRpz]);
  const enabledCount = sources.filter((src) => src.enabled).length;
  const totalDomains = sources.reduce((sum, src) => sum + (aggregates[src.id]?.domains ?? 0), 0);
  const latestSyncAt = sources.reduce((max, src) => Math.max(max, aggregates[src.id]?.lastSyncAt ?? 0), 0);
  const nodesWithError = onlineNodes.filter(
    (n) => nodeRpzErrors[n.node_id] || nodeRpz[n.node_id]?.sources.some((row) => row.state?.last_error),
  ).length;
  const nodesReporting = onlineNodes.filter((n) => nodeRpz[n.node_id]).length;
  const savedById = useMemo(() => new Map(saved.sources.map((src) => [src.id, JSON.stringify(src)])), [saved]);

  const actionOptions = (
    <>
      <option value="default">{translate(lang, 'rpz.actionDefault')}</option>
      <option value="block_page_redirect">{translate(lang, 'rpz.actionRedirect')}</option>
      <option value="nx_domain">{translate(lang, 'rpz.actionNxdomain')}</option>
      <option value="no_data">{translate(lang, 'rpz.actionNodata')}</option>
      <option value="cname">{translate(lang, 'rpz.actionCname')}</option>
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
      header: translate(lang, 'rpz.colNode'),
      render: (n) => (
        <div>
          <div className="font-semibold">{n.name}</div>
          <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
            {n.role}
          </div>
        </div>
      ),
    },
    {
      key: 'sources',
      header: translate(lang, 'rpz.statSources'),
      mono: true,
      render: (n) => {
        const resp = nodeRpz[n.node_id];
        if (!resp) return '-';
        const running = resp.sources.filter((row) => row.applied && row.source.enabled).length;
        return `${running}/${resp.sources.filter((row) => row.source.enabled).length}`;
      },
    },
    {
      key: 'domains',
      header: translate(lang, 'rpz.colDomains'),
      align: 'right',
      render: (n) => {
        const resp = nodeRpz[n.node_id];
        if (!resp) return '-';
        return resp.sources.reduce((sum, row) => sum + (row.state?.domain_count ?? 0), 0).toLocaleString();
      },
    },
    {
      key: 'last',
      header: translate(lang, 'rpz.colLastSync'),
      mono: true,
      render: (n) => {
        const resp = nodeRpz[n.node_id];
        const last = resp ? resp.sources.reduce((max, row) => Math.max(max, row.state?.last_sync_at ?? 0), 0) : 0;
        return formatTs(last);
      },
    },
    {
      key: 'status',
      header: translate(lang, 'rpz.colStatus'),
      render: (n) => {
        if (nodeRpzErrors[n.node_id]) return <StatusBadge variant="danger">{translate(lang, 'rpz.statusError')}</StatusBadge>;
        const resp = nodeRpz[n.node_id];
        if (!resp) return '-';
        if (resp.sources.some((row) => row.state?.last_error)) return <StatusBadge variant="danger">{translate(lang, 'rpz.statusError')}</StatusBadge>;
        if (resp.pending_apply) return <StatusBadge variant="warn">{translate(lang, 'rpz.statusPending')}</StatusBadge>;
        return <StatusBadge variant="ok">{translate(lang, 'rpz.statusOk')}</StatusBadge>;
      },
    },
    {
      key: 'error',
      header: translate(lang, 'rpz.colError'),
      wrap: true,
      render: (n) => {
        const resp = nodeRpz[n.node_id];
        const failing = resp?.sources.find((row) => row.state?.last_error);
        const err = nodeRpzErrors[n.node_id] || (failing ? `${failing.source.name || failing.source.id}: ${failing.state?.last_error}` : '');
        return (
          <span className="font-mono-tabular text-caption" style={{ color: err ? 'var(--danger)' : 'var(--text-muted)' }}>
            {err || '-'}
          </span>
        );
      },
    },
  ];

  const sourceColumns: Column<RpzSource>[] = [
    {
      key: 'source',
      header: translate(lang, 'rpz.colSource'),
      render: (src) => (
        <div>
          <div className="font-semibold">{src.name || src.id}</div>
          <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {src.zone} · {src.id}
          </div>
        </div>
      ),
    },
    {
      key: 'mode',
      header: translate(lang, 'rpz.colMode'),
      mono: true,
      render: (src) => src.mode,
    },
    {
      key: 'servers',
      header: translate(lang, 'rpz.colServers'),
      mono: true,
      wrap: true,
      render: (src) => (src.mode === 'cluster_mirror' ? translate(lang, 'rpz.mirrorServers') : src.servers.join(', ')),
    },
    { key: 'poll', header: translate(lang, 'rpz.colPoll'), mono: true, align: 'right', render: (src) => `${src.poll_interval_seconds}s` },
    {
      key: 'domains',
      header: translate(lang, 'rpz.colDomains'),
      align: 'right',
      render: (src) => {
        const agg = aggregates[src.id];
        return agg && agg.reporting > 0 ? agg.domains.toLocaleString() : '-';
      },
    },
    {
      key: 'status',
      header: translate(lang, 'rpz.colStatus'),
      render: (src) => {
        const agg = aggregates[src.id];
        if (!src.enabled) return <StatusBadge variant="neutral">{translate(lang, 'rpz.statusOff')}</StatusBadge>;
        if (savedById.get(src.id) !== JSON.stringify(src)) return <StatusBadge variant="warn">{translate(lang, 'rpz.unsaved')}</StatusBadge>;
        if (agg && agg.errorNodes > 0) {
          return (
            <StatusBadge variant="danger">
              {translate(lang, 'rpz.statusError')}: {agg.errorNodes}
            </StatusBadge>
          );
        }
        if (agg && agg.pendingNodes > 0) return <StatusBadge variant="warn">{translate(lang, 'rpz.statusPending')}</StatusBadge>;
        if (!agg || agg.lastSyncAt === 0) return <StatusBadge variant="neutral">{translate(lang, 'rpz.statusNever')}</StatusBadge>;
        return <StatusBadge variant="ok">{translate(lang, 'rpz.statusOk')}</StatusBadge>;
      },
    },
    { key: 'last', header: translate(lang, 'rpz.colLastSync'), mono: true, render: (src) => formatTs(aggregates[src.id]?.lastSyncAt ?? 0) },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (src: RpzSource) => {
              const index = sources.indexOf(src);
              return (
                <div className="inline-flex items-center gap-1">
                  <IconButton
                    icon={RefreshCw}
                    label={`${translate(lang, 'rpz.srcSync')}: ${src.name || src.id}`}
                    disabled={syncingRpz || !src.enabled || !syncTargetNodeId}
                    onClick={() => void handleTriggerManualSync(src.id)}
                  />
                  <IconButton icon={Pencil} label={`${translate(lang, 'rpz.srcEdit')}: ${src.name || src.id}`} onClick={() => openEditSource(index)} />
                  <IconButton icon={Trash2} label={`${translate(lang, 'rpz.srcRemove')}: ${src.name || src.id}`} onClick={() => handleRemoveSource(index)} />
                </div>
              );
            },
          },
        ]
      : []),
  ];

  const blockColumns: Column<CustomBlockRuleSpec>[] = [
    { key: 'domain', header: 'Domain', mono: true, render: (rule) => <span className="font-semibold">{rule.domain}</span> },
    {
      key: 'action',
      header: translate(lang, 'rpz.ruleAction'),
      render: (rule) => (
        <StatusBadge variant={rule.action ? 'warn' : 'neutral'}>
          {formatBlockAction(rule.action, translate(lang, 'rpz.actionDefault'))}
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
        description={translate(lang, 'rpz.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button
              variant="secondary"
              icon={RefreshCw}
              loading={loading}
              onClick={() => {
                void loadPolicies();
                void loadNodeRpzStates();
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
            label: translate(lang, 'rpz.statSources'),
            value: sources.length,
            sub: `${enabledCount} ${translate(lang, 'rpz.enabled').toLowerCase()} · ${sources.length - enabledCount} ${translate(lang, 'rpz.statusOff').toLowerCase()}`,
          },
          {
            label: translate(lang, 'rpz.statRpzDomains'),
            value: totalDomains > 0 ? totalDomains.toLocaleString() : '-',
            sub: latestSyncAt ? `${translate(lang, 'rpz.statLastSync')}: ${formatTs(latestSyncAt)}` : translate(lang, 'rpz.statNever'),
          },
          {
            label: translate(lang, 'rpz.statSyncErrors'),
            value: nodesWithError,
            tone: nodesWithError > 0 ? 'danger' : 'ok',
            sub: `${nodesReporting}/${onlineNodes.length} ${translate(lang, 'rpz.statNodesReporting')}`,
          },
          {
            label: translate(lang, 'rpz.statRules'),
            value: customBlocklist.length.toLocaleString(),
            sub: `${translate(lang, 'rpz.tabWhitelist')}: ${whitelist.length} · ${translate(lang, 'rpz.tabOverrides')}: ${localOverrides.length}`,
          },
        ]}
      />

      <Segmented ariaLabel={translate(lang, 'rpz.title')} options={tabOptions} value={tab} onChange={setTab} />

      {tab === 'config' && (
        <>
          {saved.fromLegacy && <Notice tone="info">{translate(lang, 'rpz.legacyNote')}</Notice>}

          <Panel
            flush
            title={translate(lang, 'rpz.tabConfig')}
            description={versionTag('rpz_sources')}
            actions={
              <>
                <HelpTip lang={lang} text={translate(lang, 'rpz.helpConfig')} align="right" />
                {dirty && <StatusBadge variant="warn">{translate(lang, 'rpz.unsaved')}</StatusBadge>}
                {canMutate && (
                  <>
                    <Button variant="secondary" size="sm" icon={Plus} onClick={openAddSource} disabled={sources.length >= MAX_SOURCES}>
                      {translate(lang, 'rpz.srcAdd')}
                    </Button>
                    <Button
                      size="sm"
                      icon={Save}
                      loading={savingKey === 'rpz_sources'}
                      disabled={!dirty || savingKey !== null}
                      onClick={() => void savePolicy('rpz_sources', sources)}
                    >
                      {savingKey === 'rpz_sources' ? translate(lang, 'policy.saving') : translate(lang, 'rpz.saveSources')}
                    </Button>
                  </>
                )}
              </>
            }
          >
            <DataTable
              caption={translate(lang, 'rpz.tabConfig')}
              columns={sourceColumns}
              rows={sources}
              rowKey={(src) => src.id}
              loading={loading}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{
                title: translate(lang, 'rpz.srcEmpty'),
                hint: translate(lang, 'rpz.srcEmptyHint'),
                action: canMutate ? (
                  <Button size="sm" icon={Plus} onClick={openAddSource}>
                    {translate(lang, 'rpz.srcAdd')}
                  </Button>
                ) : undefined,
              }}
            />
          </Panel>

          <Panel
            flush
            title={translate(lang, 'rpz.syncStatusTitle')}
            actions={
              canMutate && onlineNodes.length > 0 ? (
                <>
                  <div className="w-[200px]">
                    <Select aria-label={translate(lang, 'rpz.targetNode')} value={syncTargetNodeId} onChange={(e) => setSyncTargetNodeId(e.target.value)}>
                      {onlineNodes.map((n) => (
                        <option key={n.node_id} value={n.node_id}>
                          {n.name} ({n.role})
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-[200px]">
                    <Select aria-label={translate(lang, 'rpz.syncSource')} value={syncSourceId} onChange={(e) => setSyncSourceId(e.target.value)}>
                      <option value="">{translate(lang, 'rpz.allSources')}</option>
                      {saved.sources
                        .filter((src) => src.enabled)
                        .map((src) => (
                          <option key={src.id} value={src.id}>
                            {src.name || src.id}
                          </option>
                        ))}
                    </Select>
                  </div>
                  <Button icon={RefreshCw} loading={syncingRpz} disabled={!syncTargetNodeId} onClick={() => void handleTriggerManualSync(syncSourceId || undefined)}>
                    {syncingRpz ? translate(lang, 'rpz.syncingNode') : translate(lang, 'rpz.triggerSync')}
                  </Button>
                </>
              ) : undefined
            }
          >
            <DataTable
              caption={translate(lang, 'rpz.syncStatusTitle')}
              columns={syncColumns}
              rows={onlineNodes}
              rowKey={(n) => n.node_id}
              empty={{ title: translate(lang, 'rpz.emptySync'), hint: translate(lang, 'rpz.emptySyncHint') }}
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
                  {translate(lang, 'rpz.bulkImportBtn')}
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
                <Field label={translate(lang, 'rpz.addRuleDomain')} htmlFor="kd-new-domain" lang={lang} help={translate(lang, 'help.rpzAddDomain')}>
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
                <Field label={translate(lang, 'rpz.ruleAction')} htmlFor="kd-new-kind" lang={lang} help={translate(lang, 'help.rpzRuleAction')}>
                  <Select id="kd-new-kind" value={newBlockKind} onChange={(e) => setNewBlockKind(e.target.value as ActionKind)}>
                    {actionOptions}
                  </Select>
                </Field>
              </div>
              <div className="md:col-span-2">
                {newBlockKind === 'cname' && (
                  <Field label={translate(lang, 'rpz.cnameTarget')} htmlFor="kd-new-cname" lang={lang} help={translate(lang, 'help.rpzCnameTarget')}>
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
                  {translate(lang, 'rpz.addRule')}
                </Button>
              </div>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'rpz.searchDomain')}
              value={blockFilter}
              onChange={(e) => setBlockFilter(e.target.value)}
              placeholder={translate(lang, 'rpz.searchDomain')}
            />
          </div>

          <div className="max-h-[28rem] overflow-y-auto">
            <DataTable
              caption="custom_blocklist"
              columns={blockColumns}
              rows={filteredBlocklist.slice(0, 500)}
              rowKey={(rule) => rule.domain}
              empty={{ title: translate(lang, 'rpz.emptyBlocklist'), hint: translate(lang, 'rpz.emptyBlocklistHint') }}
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
              <HelpTip lang={lang} text={translate(lang, 'rpz.helpWhitelist')} align="right" />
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
                  aria-label={translate(lang, 'rpz.whitelistAddPlaceholder')}
                  value={newWlInput}
                  onChange={(e) => setNewWlInput(e.target.value)}
                  placeholder={translate(lang, 'rpz.whitelistAddPlaceholder')}
                />
              </div>
              <Button type="submit" variant="secondary" icon={Plus}>
                {translate(lang, 'rpz.addWhitelist')}
              </Button>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'rpz.searchDomain')}
              value={wlFilter}
              onChange={(e) => setWlFilter(e.target.value)}
              placeholder={translate(lang, 'rpz.searchDomain')}
            />
          </div>

          <div className="max-h-[28rem] overflow-y-auto">
            <DataTable
              caption="whitelist"
              columns={whitelistColumns}
              rows={filteredWhitelist}
              rowKey={(dom) => dom}
              empty={{ title: translate(lang, 'rpz.emptyWhitelist'), hint: translate(lang, 'rpz.emptyWhitelistHint') }}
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
              <HelpTip lang={lang} text={translate(lang, 'rpz.helpOverrides')} align="right" />
              {canMutate && (
                <Button
                  variant="secondary"
                  icon={Upload}
                  onClick={() => {
                    setOvBulkPreview(null);
                    setOvBulkError(null);
                    setOvBulkOpen(true);
                  }}
                >
                  {translate(lang, 'rpz.ovBulkImportBtn')}
                </Button>
              )}
              {saveButton('local_overrides', localOverrides)}
            </>
          }
        >
          {canMutate && (
            <div
              className="flex flex-wrap items-center gap-2 border-b px-5 py-3"
              style={{ borderColor: 'var(--divider-soft)', backgroundColor: 'var(--bg-subtle)' }}
            >
              <span className="inline-flex items-center gap-1.5 text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                {translate(lang, 'rpz.safesearchPresets')}
              </span>
              <HelpTip lang={lang} text={translate(lang, 'rpz.helpSafesearchPresets')} />
              {SAFESEARCH_PRESETS.map((preset) => {
                const labelKey =
                  preset.id === 'google_safesearch'
                    ? 'rpz.presetGoogle'
                    : preset.id === 'youtube_restricted'
                      ? 'rpz.presetYoutube'
                      : preset.id === 'bing_strict'
                        ? 'rpz.presetBing'
                        : 'rpz.presetDuckDuckGo';
                return (
                  <Button
                    key={preset.id}
                    variant="secondary"
                    size="sm"
                    icon={Plus}
                    onClick={() => handleApplySafeSearchPreset(preset)}
                  >
                    {translate(lang, labelKey)}
                  </Button>
                );
              })}
            </div>
          )}
          {canMutate && (
            <form onSubmit={handleSaveOverrideItem} className="space-y-4 border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
                <div className="md:col-span-2">
                  <Field label={translate(lang, 'rpz.overrideName')} htmlFor="kd-ov-name" lang={lang} help={translate(lang, 'help.rpzOverrideName')}>
                    <TextInput id="kd-ov-name" type="text" value={ovName} onChange={(e) => setOvName(e.target.value)} placeholder="portal.isp.internal" />
                  </Field>
                </div>
                <Field label={translate(lang, 'rpz.overrideTtl')} htmlFor="kd-ov-ttl" lang={lang} help={translate(lang, 'help.rpzOverrideTtl')}>
                  <TextInput id="kd-ov-ttl" type="number" min={1} value={ovTtl} onChange={(e) => setOvTtl(e.target.value)} />
                </Field>
                <Field label={translate(lang, 'rpz.overrideCname')} htmlFor="kd-ov-cname" lang={lang} help={translate(lang, 'help.rpzOverrideCname')}>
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
                <Field label={translate(lang, 'rpz.overrideA')} htmlFor="kd-ov-a" lang={lang} help={translate(lang, 'help.rpzOverrideA')}>
                  <TextInput
                    id="kd-ov-a"
                    type="text"
                    disabled={Boolean(ovCname.trim())}
                    value={ovAText}
                    onChange={(e) => setOvAText(e.target.value)}
                    placeholder="10.10.10.5, 10.10.10.6"
                  />
                </Field>
                <Field label={translate(lang, 'rpz.overrideAaaa')} htmlFor="kd-ov-aaaa" lang={lang} help={translate(lang, 'help.rpzOverrideAaaa')}>
                  <TextInput
                    id="kd-ov-aaaa"
                    type="text"
                    disabled={Boolean(ovCname.trim())}
                    value={ovAaaaText}
                    onChange={(e) => setOvAaaaText(e.target.value)}
                    placeholder="2001:db8::5"
                  />
                </Field>
                <Field label={translate(lang, 'rpz.overrideTxt')} htmlFor="kd-ov-txt" lang={lang} help={translate(lang, 'help.rpzOverrideTxt')}>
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
                  {editingOvIndex !== null ? translate(lang, 'rpz.updateOverride') : translate(lang, 'rpz.addOverride')}
                </Button>
              </div>
            </form>
          )}

          <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
            <TextInput
              type="text"
              aria-label={translate(lang, 'rpz.searchDomain')}
              value={ovFilter}
              onChange={(e) => setOvFilter(e.target.value)}
              placeholder={translate(lang, 'rpz.searchDomain')}
            />
          </div>

          <DataTable
            caption="local_overrides"
            columns={overrideColumns}
            rows={filteredOverrides}
            rowKey={(ov) => ov.name}
            empty={{ title: translate(lang, 'rpz.emptyOverrides'), hint: translate(lang, 'rpz.emptyOverridesHint') }}
          />
        </Panel>
      )}

      {draft && (
        <Modal
          size="md"
          title={translate(lang, draft.index >= 0 ? 'rpz.srcEdit' : 'rpz.srcAdd')}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setDraft(null)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setDraft(null)}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button type="submit" form="rpz-source-form" icon={Save}>
                {translate(lang, draft.index >= 0 ? 'common.save' : 'rpz.srcAdd')}
              </Button>
            </>
          }
        >
          <form id="rpz-source-form" onSubmit={handleDraftSubmit} className="space-y-4">
            {draftError && <Notice tone="danger">{draftError}</Notice>}
            <div className="grid grid-cols-1 items-start gap-4 sm:grid-cols-2">
              <Field label={translate(lang, 'rpz.srcName')} htmlFor="rpz-name" hint={translate(lang, 'rpz.srcNameHint')} lang={lang} help={translate(lang, 'help.rpzSrcName')}>
                <TextInput
                  id="rpz-name"
                  type="text"
                  value={draft.name}
                  onChange={(e) =>
                    setDraft((d) => (d ? { ...d, name: e.target.value, id: d.idTouched ? d.id : slugifySourceId(e.target.value) } : d))
                  }
                />
              </Field>
              <Field label={translate(lang, 'rpz.srcId')} htmlFor="rpz-id" hint={translate(lang, 'rpz.srcIdHint')} lang={lang} help={translate(lang, 'help.rpzSrcId')}>
                <TextInput
                  id="rpz-id"
                  type="text"
                  disabled={draft.index >= 0}
                  value={draft.id}
                  onChange={(e) => setDraft((d) => (d ? { ...d, id: e.target.value.toLowerCase(), idTouched: true } : d))}
                />
              </Field>
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field label={translate(lang, 'rpz.zone')} htmlFor="rpz-zone" lang={lang} help={translate(lang, 'help.rpzZone')}>
                <TextInput id="rpz-zone" type="text" value={draft.zone} onChange={(e) => setDraft((d) => (d ? { ...d, zone: e.target.value } : d))} />
              </Field>
              <Field label={translate(lang, 'rpz.pollInterval')} htmlFor="rpz-poll" lang={lang} help={translate(lang, 'help.rpzPoll')}>
                <TextInput
                  id="rpz-poll"
                  type="number"
                  min={MIN_POLL_SECONDS}
                  value={draft.poll}
                  onChange={(e) => setDraft((d) => (d ? { ...d, poll: e.target.value } : d))}
                />
              </Field>
            </div>
            <Field label={translate(lang, 'rpz.syncMode')} htmlFor="rpz-mode" lang={lang} help={translate(lang, 'help.rpzMode')}>
              <Select
                id="rpz-mode"
                value={draft.mode}
                onChange={(e) => setDraft((d) => (d ? { ...d, mode: e.target.value === 'cluster_mirror' ? 'cluster_mirror' : 'direct_pull' } : d))}
              >
                <option value="direct_pull">{translate(lang, 'rpz.modeDirect')}</option>
                <option value="cluster_mirror">{translate(lang, 'rpz.modeMirror')}</option>
              </Select>
            </Field>
            {draft.mode === 'direct_pull' && (
              <Field label={translate(lang, 'rpz.primaries')} htmlFor="rpz-servers" hint={translate(lang, 'rpz.primariesHint')} lang={lang} help={translate(lang, 'help.rpzPrimaries')}>
                <TextArea
                  id="rpz-servers"
                  rows={3}
                  value={draft.serversText}
                  onChange={(e) => setDraft((d) => (d ? { ...d, serversText: e.target.value } : d))}
                />
              </Field>
            )}
            <CheckboxField
              label={translate(lang, 'rpz.enabled')}
              checked={draft.enabled}
              onChange={(checked) => setDraft((d) => (d ? { ...d, enabled: checked } : d))}
              lang={lang}
              help={translate(lang, 'help.rpzEnabled')}
            />
            <div className="space-y-1">
              <CheckboxField
                label={translate(lang, 'rpz.srcAllowShrink')}
                checked={draft.allowShrink}
                onChange={(checked) => setDraft((d) => (d ? { ...d, allowShrink: checked } : d))}
                lang={lang}
                help={translate(lang, 'rpz.srcAllowShrinkHint')}
              />
              <p className="m-0 pl-[26px] text-caption" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'rpz.srcAllowShrinkHint')}
              </p>
            </div>
          </form>
        </Modal>
      )}

      {bulkOpen && (
        <Modal
          size="lg"
          title={translate(lang, 'rpz.bulkModalTitle')}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setBulkOpen(false)}
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'rpz.bulkHelp')}
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <label className="apple-pressable inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
              <Upload className="h-4 w-4" aria-hidden="true" />
              <span>{translate(lang, 'rpz.bulkUploadFile')}</span>
              <input type="file" accept=".txt,.hosts,.zone,.rpz,.list,.db" onChange={(e) => void handleBulkFileUpload(e)} className="hidden" />
            </label>
            <div className="min-w-48 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, 'rpz.bulkZoneHint')}
                value={bulkZoneHint}
                onChange={(e) => setBulkZoneHint(e.target.value)}
                placeholder={translate(lang, 'rpz.bulkZoneHint')}
              />
            </div>
          </div>

          <TextArea
            rows={7}
            aria-label={translate(lang, 'rpz.bulkContentPlaceholder')}
            value={bulkContent}
            onChange={(e) => setBulkContent(e.target.value)}
            placeholder={translate(lang, 'rpz.bulkContentPlaceholder')}
          />

          <div className="flex justify-end">
            <Button icon={Search} loading={bulkAnalyzing} onClick={() => void handleRunBulkPreview()}>
              {bulkAnalyzing ? translate(lang, 'rpz.bulkAnalyzing') : translate(lang, 'rpz.bulkPreviewRun')}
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
                  { label: translate(lang, 'rpz.bulkFormat'), value: <span className="text-lead">{bulkPreview.format}</span> },
                  { label: translate(lang, 'rpz.bulkValid'), value: bulkPreview.valid_domains.length.toLocaleString(), tone: 'ok' },
                  {
                    label: translate(lang, 'rpz.bulkInvalid'),
                    value: bulkPreview.invalid_count.toLocaleString(),
                    tone: bulkPreview.invalid_count > 0 ? 'warn' : 'default',
                  },
                  { label: translate(lang, 'rpz.bulkDuplicate'), value: bulkPreview.duplicate_count.toLocaleString() },
                ]}
              />

              {bulkPreview.valid_domains.length > 0 && (
                <>
                  <div className="space-y-1.5">
                    <div className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'rpz.bulkSamplePreview')}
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
                        <Field label={translate(lang, 'rpz.bulkApplyAction')} htmlFor="kd-bulk-kind">
                          <Select id="kd-bulk-kind" value={bulkApplyKind} onChange={(e) => setBulkApplyKind(e.target.value as ActionKind)}>
                            {actionOptions}
                          </Select>
                        </Field>
                      </div>
                      {bulkApplyKind === 'cname' && (
                        <div className="w-56">
                          <Field label={translate(lang, 'rpz.cnameTarget')} htmlFor="kd-bulk-cname">
                            <TextInput id="kd-bulk-cname" type="text" value={bulkApplyCname} onChange={(e) => setBulkApplyCname(e.target.value)} />
                          </Field>
                        </div>
                      )}
                    </div>
                    <Button icon={CheckCircle2} onClick={handleApplyBulkPreview}>
                      {translate(lang, 'rpz.bulkApplyBtn')}
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
        </Modal>
      )}

      {ovBulkOpen && (
        <Modal
          size="lg"
          title={translate(lang, 'rpz.ovBulkModalTitle')}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setOvBulkOpen(false)}
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'rpz.ovBulkHelp')}
          </p>

          <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-4">
            <div>
              <label className="apple-pressable inline-flex h-[34px] w-full cursor-pointer items-center justify-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
                <Upload className="h-4 w-4" aria-hidden="true" />
                <span>{translate(lang, 'rpz.bulkUploadFile')}</span>
                <input
                  type="file"
                  accept=".txt,.hosts,.zone,.rpz,.list,.db"
                  onChange={(e) => void handleOvBulkFileUpload(e)}
                  className="hidden"
                />
              </label>
            </div>
            <div className="sm:col-span-2">
              <Field label={translate(lang, 'rpz.bulkZoneHint')} htmlFor="kd-ov-bulk-zone" lang={lang} help={translate(lang, 'help.rpzOvZoneHint')}>
                <TextInput
                  id="kd-ov-bulk-zone"
                  type="text"
                  value={ovBulkZoneHint}
                  onChange={(e) => setOvBulkZoneHint(e.target.value)}
                  placeholder="forcesafesearch"
                />
              </Field>
            </div>
            <Field label={translate(lang, 'rpz.ovBulkDefaultTtl')} htmlFor="kd-ov-bulk-ttl" lang={lang} help={translate(lang, 'help.rpzOvDefaultTtl')}>
              <TextInput
                id="kd-ov-bulk-ttl"
                type="number"
                min={1}
                value={ovBulkDefaultTtl}
                onChange={(e) => setOvBulkDefaultTtl(e.target.value)}
              />
            </Field>
          </div>

          <TextArea
            rows={7}
            aria-label={translate(lang, 'rpz.bulkContentPlaceholder')}
            value={ovBulkContent}
            onChange={(e) => setOvBulkContent(e.target.value)}
            placeholder="google.com CNAME forcesafesearch.google.com.&#10;*.reddit.com. CNAME rpz-passthru."
          />

          <div className="flex justify-end">
            <Button icon={Search} loading={ovBulkAnalyzing} onClick={() => void handleRunOvBulkPreview()}>
              {ovBulkAnalyzing ? translate(lang, 'rpz.bulkAnalyzing') : translate(lang, 'rpz.bulkPreviewRun')}
            </Button>
          </div>

          {ovBulkError && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{ovBulkError}</span>
            </Notice>
          )}

          {ovBulkPreview && (
            <div className="space-y-4">
              <StatStrip
                items={[
                  { label: translate(lang, 'rpz.ovBulkOverrides'), value: ovBulkPreview.overrides.length.toLocaleString(), tone: 'ok' },
                  { label: translate(lang, 'rpz.ovBulkPassthru'), value: ovBulkPreview.whitelist_domains.length.toLocaleString() },
                  { label: translate(lang, 'rpz.bulkDuplicate'), value: ovBulkPreview.duplicate_count.toLocaleString() },
                  {
                    label: translate(lang, 'rpz.bulkInvalid'),
                    value: ovBulkPreview.invalid_count.toLocaleString(),
                    tone: ovBulkPreview.invalid_count > 0 ? 'warn' : 'default',
                  },
                  { label: translate(lang, 'rpz.ovBulkSkippedMeta'), value: ovBulkPreview.skipped_meta_count.toLocaleString() },
                ]}
              />

              {ovBulkPreview.overrides.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'rpz.ovBulkSamplePreview')}
                  </div>
                  <pre
                    className="m-0 max-h-36 overflow-auto rounded-ctl border p-3 font-mono-tabular text-caption"
                    style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                  >
                    {ovBulkPreview.overrides
                      .slice(0, 100)
                      .map((ov) => {
                        if (ov.cname) return `${ov.name} (${ov.ttl}s) -> CNAME ${ov.cname}`;
                        const parts = [
                          ...(ov.a.length ? [`A=${ov.a.join(',')}`] : []),
                          ...(ov.aaaa.length ? [`AAAA=${ov.aaaa.join(',')}`] : []),
                          ...(ov.txt.length ? [`TXT=${ov.txt.join('|')}`] : []),
                        ];
                        return `${ov.name} (${ov.ttl}s) -> ${parts.join(' ')}`;
                      })
                      .join('\n')}
                  </pre>
                </div>
              )}

              {(ovBulkPreview.overrides.length > 0 || ovBulkPreview.whitelist_domains.length > 0) && (
                <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
                  <div>
                    {ovBulkPreview.whitelist_domains.length > 0 && (
                      <CheckboxField
                        label={translate(lang, 'rpz.ovBulkIncludeWhitelist')}
                        lang={lang}
                        help={translate(lang, 'help.rpzOvIncludeWhitelist')}
                        checked={ovBulkIncludeWhitelist}
                        onChange={(checked) => setOvBulkIncludeWhitelist(checked)}
                      />
                    )}
                  </div>
                  <Button icon={CheckCircle2} onClick={handleApplyOvBulkPreview}>
                    {translate(lang, 'rpz.ovBulkApplyBtn')}
                  </Button>
                </div>
              )}
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}
