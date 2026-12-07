import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Network,
  Plus,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import {
  findAndParsePolicy,
  formatBlockAction,
  isValidDomainName,
  isValidIPv4,
  isValidIPv6,
  normalizeDomain,
  parseCIDR,
  parseCsvOrLines,
} from '../lib/policyHelpers';
import type {
  AuthMeResponse,
  BlockAction,
  ClusterOverview,
  ClusterPolicy,
  Peer,
  RrlConfig,
  SubnetPolicySpec,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';

type ActionKind = 'block_page_redirect' | 'nx_domain' | 'no_data' | 'cname';

interface ClientSubnetsProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

const DEFAULT_RRL: RrlConfig = {
  enabled: false,
  per_ip_qps: 100,
  per_prefix_qps: 1000,
  burst: 50,
  slip_ratio: 2,
  ipv4_prefix_len: 24,
  ipv6_prefix_len: 56,
};

function actionToKind(action: BlockAction): ActionKind {
  if (typeof action === 'string') return action;
  return 'cname';
}

function actionToCname(action: BlockAction): string {
  if (typeof action === 'object' && action !== null && 'cname' in action) return action.cname;
  return '';
}

export function ClientSubnets({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: ClientSubnetsProps) {
  const canMutate = user.role !== 'viewer';

  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);
  const [subnets, setSubnets] = useState<SubnetPolicySpec[]>([]);
  const [rrlEnabled, setRrlEnabled] = useState(DEFAULT_RRL.enabled);
  const [rrlPerIpText, setRrlPerIpText] = useState(String(DEFAULT_RRL.per_ip_qps));
  const [rrlPerPrefixText, setRrlPerPrefixText] = useState(String(DEFAULT_RRL.per_prefix_qps));
  const [rrlBurstText, setRrlBurstText] = useState(String(DEFAULT_RRL.burst));
  const [rrlSlipText, setRrlSlipText] = useState(String(DEFAULT_RRL.slip_ratio));
  const [rrlV4PrefixText, setRrlV4PrefixText] = useState(String(DEFAULT_RRL.ipv4_prefix_len));
  const [rrlV6PrefixText, setRrlV6PrefixText] = useState(String(DEFAULT_RRL.ipv6_prefix_len));

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Subnet form state
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [cidr, setCidr] = useState('');
  const [groupName, setGroupName] = useState('');
  const [policyProfile, setPolicyProfile] = useState('0');
  const [allowRecursion, setAllowRecursion] = useState(true);
  const [filteringEnabled, setFilteringEnabled] = useState(true);
  const [blockKind, setBlockKind] = useState<ActionKind>('block_page_redirect');
  const [blockCname, setBlockCname] = useState('');
  const [blockIpv4, setBlockIpv4] = useState('');
  const [blockIpv6, setBlockIpv6] = useState('');
  const [whitelistText, setWhitelistText] = useState('');

  const loadSeqRef = useRef(0);

  const loadPolicies = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const list = await api.listPolicies();
      if (loadSeqRef.current !== seq) return;
      setPolicies(list);

      const spParsed = findAndParsePolicy<SubnetPolicySpec[]>(list, 'subnet_policies', []);
      setSubnets(Array.isArray(spParsed.value) ? spParsed.value : []);

      const rrlParsed = findAndParsePolicy<RrlConfig>(list, 'rrl', DEFAULT_RRL);
      setRrlEnabled(Boolean(rrlParsed.value.enabled));
      setRrlPerIpText(String(rrlParsed.value.per_ip_qps ?? DEFAULT_RRL.per_ip_qps));
      setRrlPerPrefixText(String(rrlParsed.value.per_prefix_qps ?? DEFAULT_RRL.per_prefix_qps));
      setRrlBurstText(String(rrlParsed.value.burst ?? DEFAULT_RRL.burst));
      setRrlSlipText(String(rrlParsed.value.slip_ratio ?? DEFAULT_RRL.slip_ratio));
      setRrlV4PrefixText(String(rrlParsed.value.ipv4_prefix_len ?? DEFAULT_RRL.ipv4_prefix_len));
      setRrlV6PrefixText(String(rrlParsed.value.ipv6_prefix_len ?? DEFAULT_RRL.ipv6_prefix_len));
    } catch (err) {
      if (loadSeqRef.current !== seq) return;
      setLoadError(err instanceof Error ? err.message : 'Failed to load policies');
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const policyMeta = (key: string) => policies.find((p) => p.key === key);

  const resetForm = () => {
    setEditingIndex(null);
    setCidr('');
    setGroupName('');
    setPolicyProfile('0');
    setAllowRecursion(true);
    setFilteringEnabled(true);
    setBlockKind('block_page_redirect');
    setBlockCname('');
    setBlockIpv4('');
    setBlockIpv6('');
    setWhitelistText('');
  };

  const handleEditSubnet = (idx: number) => {
    const s = subnets[idx];
    setEditingIndex(idx);
    setCidr(s.cidr);
    setGroupName(s.group_name);
    setPolicyProfile(String(s.policy_profile ?? 0));
    setAllowRecursion(Boolean(s.allow_recursion));
    setFilteringEnabled(Boolean(s.filtering_enabled));
    setBlockKind(actionToKind(s.block_action));
    setBlockCname(actionToCname(s.block_action));
    setBlockIpv4(s.block_ipv4 ?? '');
    setBlockIpv6(s.block_ipv6 ?? '');
    setWhitelistText((s.whitelist_domains ?? []).join(', '));
  };

  const handleSaveSubnetItem = (e: FormEvent) => {
    e.preventDefault();
    const cleanCidr = cidr.trim();
    const parsed = parseCIDR(cleanCidr);
    if (!parsed.valid) {
      setFeedback({ kind: 'err', text: `Invalid CIDR "${cidr}". Expected e.g. 10.10.0.0/16 or 2001:db8::/48.` });
      return;
    }
    const cleanGroup = groupName.trim();
    if (!cleanGroup) {
      setFeedback({ kind: 'err', text: 'Subnet group label is required.' });
      return;
    }
    const profileNum = Number(policyProfile);
    if (!Number.isInteger(profileNum) || profileNum < 0 || profileNum > 65535) {
      setFeedback({ kind: 'err', text: 'Policy profile ID must be an integer between 0 and 65535.' });
      return;
    }

    let action: BlockAction;
    if (blockKind === 'cname') {
      const target = normalizeDomain(blockCname);
      if (!isValidDomainName(target, false)) {
        setFeedback({ kind: 'err', text: 'Valid CNAME target domain is required.' });
        return;
      }
      action = { cname: target };
    } else {
      action = blockKind;
    }

    const v4Clean = blockIpv4.trim() || null;
    if (v4Clean && !isValidIPv4(v4Clean)) {
      setFeedback({ kind: 'err', text: `Invalid Block Page IPv4 "${v4Clean}".` });
      return;
    }
    const v6Clean = blockIpv6.trim() || null;
    if (v6Clean && !isValidIPv6(v6Clean)) {
      setFeedback({ kind: 'err', text: `Invalid Block Page IPv6 "${v6Clean}".` });
      return;
    }

    const wlDomains = Array.from(new Set(parseCsvOrLines(whitelistText).map(normalizeDomain)));
    for (const d of wlDomains) {
      if (!isValidDomainName(d, true)) {
        setFeedback({ kind: 'err', text: `Invalid subnet whitelist domain "${d}".` });
        return;
      }
    }

    const duplicateIdx = subnets.findIndex((s, i) => i !== editingIndex && s.cidr.trim() === cleanCidr);
    if (duplicateIdx >= 0) {
      setFeedback({ kind: 'err', text: `CIDR "${cleanCidr}" already exists in the subnet list.` });
      return;
    }

    const entry: SubnetPolicySpec = {
      cidr: cleanCidr,
      group_name: cleanGroup,
      policy_profile: profileNum,
      allow_recursion: allowRecursion,
      filtering_enabled: filteringEnabled,
      block_action: action,
      block_ipv4: v4Clean,
      block_ipv6: v6Clean,
      whitelist_domains: wlDomains,
    };

    setSubnets((prev) => {
      if (editingIndex !== null && editingIndex >= 0 && editingIndex < prev.length) {
        const next = [...prev];
        next[editingIndex] = entry;
        return next;
      }
      return [...prev, entry];
    });
    resetForm();
    setFeedback(null);
  };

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

  const handleSaveRrl = async (e: FormEvent) => {
    e.preventDefault();
    const parseNonNegU32 = (raw: string): number | null => {
      const s = raw.trim();
      if (!/^\d+$/.test(s)) return null;
      const n = Number(s);
      return Number.isInteger(n) && n >= 0 && n <= 4294967295 ? n : null;
    };
    const perIp = parseNonNegU32(rrlPerIpText);
    const perPrefix = parseNonNegU32(rrlPerPrefixText);
    const burst = parseNonNegU32(rrlBurstText);
    const slip = parseNonNegU32(rrlSlipText);
    if (perIp === null || perPrefix === null || burst === null || slip === null) {
      setFeedback({
        kind: 'err',
        text: 'RRL QPS, burst, and slip ratio must be integers between 0 and 4294967295.',
      });
      return;
    }

    const v4Len = /^\d+$/.test(rrlV4PrefixText.trim()) ? Number(rrlV4PrefixText.trim()) : -1;
    if (!Number.isInteger(v4Len) || v4Len < 1 || v4Len > 32) {
      setFeedback({ kind: 'err', text: 'RRL IPv4 prefix length must be an integer between 1 and 32.' });
      return;
    }
    const v6Len = /^\d+$/.test(rrlV6PrefixText.trim()) ? Number(rrlV6PrefixText.trim()) : -1;
    if (!Number.isInteger(v6Len) || v6Len < 1 || v6Len > 128) {
      setFeedback({ kind: 'err', text: 'RRL IPv6 prefix length must be an integer between 1 and 128.' });
      return;
    }

    const payload: RrlConfig = {
      enabled: rrlEnabled,
      per_ip_qps: perIp,
      per_prefix_qps: perPrefix,
      burst,
      slip_ratio: slip,
      ipv4_prefix_len: v4Len,
      ipv6_prefix_len: v6Len,
    };
    await savePolicy('rrl', payload);
  };

  return (
    <div className="space-y-3">
      {/* Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-2">
          <Network className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
          <h1 className="m-0 text-sm font-bold">{translate(lang, 'subnets.title')}</h1>
          <HelpTip lang={lang} text={translate(lang, 'subnets.helpZeroOpenResolver')} />
        </div>

        <div className="flex items-center gap-2">
          {!canMutate && (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
          <button
            type="button"
            onClick={() => void loadPolicies()}
            className="inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs hover:opacity-85 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface-2)',
              borderColor: 'var(--border)',
              color: 'var(--text-secondary)',
            }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{translate(lang, 'shell.refresh')}</span>
          </button>
        </div>
      </div>

      {/* Zero Open Resolver Security Notice */}
      <div
        className="flex items-start gap-2.5 rounded border px-3.5 py-2.5 text-xs"
        style={{
          backgroundColor: 'var(--info-soft)',
          borderColor: 'color-mix(in srgb, var(--info) 35%, transparent)',
          color: 'var(--text-primary)',
        }}
      >
        <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--info)' }} />
        <div>
          <div className="font-semibold" style={{ color: 'var(--info)' }}>
            {translate(lang, 'subnets.securityNoticeTitle')}
          </div>
          <div className="mt-0.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'subnets.securityNoticeDesc')}
          </div>
        </div>
      </div>

      {!canMutate && (
        <div
          className="rounded border px-3.5 py-2 text-xs"
          style={{
            backgroundColor: 'var(--bg-surface-2)',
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
          className="flex items-center gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {feedback && (
        <div
          className="flex items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: feedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
            borderColor:
              feedback.kind === 'ok'
                ? 'color-mix(in srgb, var(--ok) 35%, transparent)'
                : 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: feedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <div className="flex items-center gap-2">
            {feedback.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span>{feedback.text}</span>
          </div>
          <button type="button" onClick={() => setFeedback(null)} className="cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Subnet ACL Card */}
      <div
        className="rounded border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2 text-xs font-semibold">
            <span>{translate(lang, 'subnets.listTitle')} ({subnets.length})</span>
            {policyMeta('subnet_policies') && (
              <span className="font-mono-tabular text-[11px]" style={{ color: 'var(--text-muted)' }}>
                v{policyMeta('subnet_policies')?.version}
              </span>
            )}
          </div>
          {canMutate && (
            <button
              type="button"
              disabled={savingKey !== null}
              onClick={() => void savePolicy('subnet_policies', subnets)}
              className="inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-semibold disabled:opacity-50 cursor-pointer"
              style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
            >
              <Save className="h-3.5 w-3.5" />
              <span>
                {savingKey === 'subnet_policies'
                  ? translate(lang, 'policy.saving')
                  : translate(lang, 'policy.saveMarksPending')}
              </span>
            </button>
          )}
        </div>

        <div className="p-3.5 space-y-3">
          {canMutate && (
            <form
              onSubmit={handleSaveSubnetItem}
              className="rounded border p-3 space-y-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.cidr')}
                  </label>
                  <input
                    type="text"
                    value={cidr}
                    onChange={(e) => setCidr(e.target.value)}
                    placeholder="10.10.0.0/16"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>
                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.groupName')}
                  </label>
                  <input
                    type="text"
                    value={groupName}
                    onChange={(e) => setGroupName(e.target.value)}
                    placeholder="PPPoE-Residential"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>
                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.policyProfile')}
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    value={policyProfile}
                    onChange={(e) => setPolicyProfile(e.target.value)}
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>
                <div className="flex flex-col justify-end gap-1.5 pb-1">
                  <label className="flex items-center gap-2 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowRecursion}
                      onChange={(e) => setAllowRecursion(e.target.checked)}
                    />
                    <span>{translate(lang, 'subnets.allowRecursion')}</span>
                  </label>
                  <label className="flex items-center gap-2 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={filteringEnabled}
                      onChange={(e) => setFilteringEnabled(e.target.checked)}
                    />
                    <span>{translate(lang, 'subnets.filteringEnabled')}</span>
                  </label>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.blockAction')}
                  </label>
                  <select
                    value={blockKind}
                    onChange={(e) => setBlockKind(e.target.value as ActionKind)}
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <option value="block_page_redirect">block_page_redirect</option>
                    <option value="nx_domain">nx_domain</option>
                    <option value="no_data">no_data</option>
                    <option value="cname">cname</option>
                  </select>
                </div>

                {blockKind === 'cname' && (
                  <div>
                    <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      {translate(lang, 'komdigi.cnameTarget')}
                    </label>
                    <input
                      type="text"
                      value={blockCname}
                      onChange={(e) => setBlockCname(e.target.value)}
                      placeholder="safe.isp.net.id"
                      className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                      style={{
                        backgroundColor: 'var(--bg-inset)',
                        borderColor: 'var(--border)',
                        color: 'var(--text-primary)',
                      }}
                    />
                  </div>
                )}

                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.blockIpv4')}
                  </label>
                  <input
                    type="text"
                    value={blockIpv4}
                    onChange={(e) => setBlockIpv4(e.target.value)}
                    placeholder="103.180.196.10"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>

                <div>
                  <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    {translate(lang, 'subnets.blockIpv6')}
                  </label>
                  <input
                    type="text"
                    value={blockIpv6}
                    onChange={(e) => setBlockIpv6(e.target.value)}
                    placeholder="(blank = AAAA/HTTPS NODATA)"
                    className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                    style={{
                      backgroundColor: 'var(--bg-inset)',
                      borderColor: 'var(--border)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>
              </div>

              <div>
                <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'subnets.whitelistDomains')}
                </label>
                <input
                  type="text"
                  value={whitelistText}
                  onChange={(e) => setWhitelistText(e.target.value)}
                  placeholder="portal.isp.net.id, *.billing.local"
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--bg-inset)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-primary)',
                  }}
                />
              </div>

              <div className="flex items-center justify-end gap-2">
                {editingIndex !== null && (
                  <button
                    type="button"
                    onClick={resetForm}
                    className="rounded border px-2.5 py-1 text-xs cursor-pointer"
                    style={{ borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
                  >
                    {translate(lang, 'common.cancel')}
                  </button>
                )}
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded border px-3 py-1 text-xs font-semibold cursor-pointer"
                  style={{
                    backgroundColor: 'var(--accent-soft)',
                    borderColor: 'color-mix(in srgb, var(--accent) 40%, transparent)',
                    color: 'var(--accent)',
                  }}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>
                    {editingIndex !== null ? translate(lang, 'common.save') : translate(lang, 'subnets.addBtn')}
                  </span>
                </button>
              </div>
            </form>
          )}

          <div className="overflow-x-auto rounded border" style={{ borderColor: 'var(--border)' }}>
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr
                  className="border-b text-[11px] uppercase"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-muted)',
                  }}
                >
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colCidr')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colGroup')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colRecursion')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colFiltering')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colAction')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colRedirectIp')}</th>
                  <th className="px-3 py-2 font-semibold">{translate(lang, 'subnets.colWhitelist')}</th>
                  {canMutate && <th className="px-3 py-2 text-right font-semibold">{translate(lang, 'common.actions')}</th>}
                </tr>
              </thead>
              <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                {subnets.length === 0 ? (
                  <tr>
                    <td colSpan={canMutate ? 8 : 7} className="px-3 py-4 text-center" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'common.noData')}
                    </td>
                  </tr>
                ) : (
                  subnets.map((s, idx) => (
                    <tr key={s.cidr} style={{ borderColor: 'var(--border)' }}>
                      <td className="px-3 py-2 font-semibold">{s.cidr}</td>
                      <td className="px-3 py-2">
                        {s.group_name}{' '}
                        <span className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                          #{s.policy_profile}
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge variant={s.allow_recursion ? 'ok' : 'danger'} dot>
                          {translate(lang, s.allow_recursion ? 'subnets.allowed' : 'subnets.refused')}
                        </StatusBadge>
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge variant={s.filtering_enabled ? 'info' : 'neutral'}>
                          {translate(lang, s.filtering_enabled ? 'subnets.active' : 'subnets.bypassed')}
                        </StatusBadge>
                      </td>
                      <td className="px-3 py-2">{formatBlockAction(s.block_action, 'block_page_redirect')}</td>
                      <td className="px-3 py-2 text-[11px]">
                        {s.block_ipv4 || s.block_ipv6
                          ? [s.block_ipv4, s.block_ipv6].filter(Boolean).join(' / ')
                          : '-'}
                      </td>
                      <td className="px-3 py-2 text-[11px]">
                        {s.whitelist_domains?.length ? `${s.whitelist_domains.length} domain(s)` : '-'}
                      </td>
                      {canMutate && (
                        <td className="px-3 py-2 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => handleEditSubnet(idx)}
                            className="rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                            style={{ borderColor: 'var(--border)', color: 'var(--accent)' }}
                          >
                            {translate(lang, 'subnets.editBtn')}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              if (editingIndex === idx) {
                                resetForm();
                              } else if (editingIndex !== null && idx < editingIndex) {
                                setEditingIndex(editingIndex - 1);
                              }
                              setSubnets((prev) => prev.filter((_, i) => i !== idx));
                            }}
                            className="rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                            style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                          >
                            <Trash2 className="h-3 w-3 inline" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Ingress RRL Policy Card */}
      <form
        onSubmit={(e) => void handleSaveRrl(e)}
        className="rounded border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2 text-xs font-semibold">
            <span>{translate(lang, 'subnets.rrlTitle')}</span>
            <HelpTip lang={lang} text={translate(lang, 'subnets.rrlHelp')} />
            {policyMeta('rrl') && (
              <span className="font-mono-tabular text-[11px]" style={{ color: 'var(--text-muted)' }}>
                v{policyMeta('rrl')?.version}
              </span>
            )}
          </div>
          {canMutate && (
            <button
              type="submit"
              disabled={savingKey !== null}
              className="inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-semibold disabled:opacity-50 cursor-pointer"
              style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
            >
              <Save className="h-3.5 w-3.5" />
              <span>
                {savingKey === 'rrl'
                  ? translate(lang, 'policy.saving')
                  : translate(lang, 'policy.saveMarksPending')}
              </span>
            </button>
          )}
        </div>

        <div className="p-3.5 space-y-3">
          <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
            <input
              type="checkbox"
              disabled={!canMutate}
              checked={rrlEnabled}
              onChange={(e) => setRrlEnabled(e.target.checked)}
            />
            <span>{translate(lang, 'subnets.rrlEnabled')}</span>
          </label>

          <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5">
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlPerIpQps')}
              </label>
              <input
                type="number"
                min={0}
                disabled={!canMutate}
                value={rrlPerIpText}
                onChange={(e) => setRrlPerIpText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlPerPrefixQps')}
              </label>
              <input
                type="number"
                min={0}
                disabled={!canMutate}
                value={rrlPerPrefixText}
                onChange={(e) => setRrlPerPrefixText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlBurst')}
              </label>
              <input
                type="number"
                min={0}
                disabled={!canMutate}
                value={rrlBurstText}
                onChange={(e) => setRrlBurstText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlSlipRatio')}
              </label>
              <input
                type="number"
                min={0}
                disabled={!canMutate}
                value={rrlSlipText}
                onChange={(e) => setRrlSlipText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlV4Prefix')}
              </label>
              <input
                type="number"
                min={1}
                max={32}
                disabled={!canMutate}
                value={rrlV4PrefixText}
                onChange={(e) => setRrlV4PrefixText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
            <div>
              <label className="block mb-1 text-[11px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'subnets.rrlV6Prefix')}
              </label>
              <input
                type="number"
                min={1}
                max={128}
                disabled={!canMutate}
                value={rrlV6PrefixText}
                onChange={(e) => setRrlV6PrefixText(e.target.value)}
                className="w-full rounded border px-2 py-1.5 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>
          </div>
        </div>
      </form>
    </div>
  );
}
