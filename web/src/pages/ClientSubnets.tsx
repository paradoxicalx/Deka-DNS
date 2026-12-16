import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Plus, RefreshCw, Save, Trash2 } from 'lucide-react';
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
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, Select, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { StatStrip } from '../components/ui/StatStrip';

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

  const recursionAllowed = subnets.filter((sn) => sn.allow_recursion).length;
  const filteringActive = subnets.filter((sn) => sn.filtering_enabled).length;
  const subnetMeta = policyMeta('subnet_policies');

  const checkbox = (label: string, checked: boolean, onChange: (v: boolean) => void, disabled = false) => (
    <label className="inline-flex cursor-pointer items-center gap-2.5 text-body">
      <input
        type="checkbox"
        disabled={disabled}
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
      />
      <span>{label}</span>
    </label>
  );

  const subnetColumns: Column<SubnetPolicySpec>[] = [
    { key: 'cidr', header: translate(lang, 'subnets.colCidr'), mono: true, render: (sn) => <span className="font-semibold">{sn.cidr}</span> },
    {
      key: 'group',
      header: translate(lang, 'subnets.colGroup'),
      render: (sn) => (
        <div>
          <div>{sn.group_name}</div>
          <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            #{sn.policy_profile}
          </div>
        </div>
      ),
    },
    {
      key: 'recursion',
      header: translate(lang, 'subnets.colRecursion'),
      render: (sn) => (
        <StatusBadge variant={sn.allow_recursion ? 'ok' : 'danger'} dot>
          {translate(lang, sn.allow_recursion ? 'subnets.allowed' : 'subnets.refused')}
        </StatusBadge>
      ),
    },
    {
      key: 'filtering',
      header: translate(lang, 'subnets.colFiltering'),
      render: (sn) => (
        <StatusBadge variant={sn.filtering_enabled ? 'info' : 'warn'}>
          {translate(lang, sn.filtering_enabled ? 'subnets.active' : 'subnets.bypassed')}
        </StatusBadge>
      ),
    },
    {
      key: 'action',
      header: translate(lang, 'subnets.colAction'),
      render: (sn) => (
        <div>
          <div className="font-mono-tabular text-label">{formatBlockAction(sn.block_action, 'block_page_redirect')}</div>
          {(sn.block_ipv4 || sn.block_ipv6) && (
            <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
              {[sn.block_ipv4, sn.block_ipv6].filter(Boolean).join(' / ')}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'whitelist',
      header: translate(lang, 'subnets.colWhitelist'),
      align: 'right',
      render: (sn) => (sn.whitelist_domains?.length ? `${sn.whitelist_domains.length} domain(s)` : '-'),
    },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (sn: SubnetPolicySpec) => {
              const idx = subnets.indexOf(sn);
              return (
                <div className="inline-flex items-center gap-2">
                  <Button variant="quiet" size="sm" onClick={() => handleEditSubnet(idx)}>
                    {translate(lang, 'subnets.editBtn')}
                  </Button>
                  <IconButton
                    icon={Trash2}
                    label={`${translate(lang, 'common.delete')} ${sn.cidr}`}
                    onClick={() => {
                      if (editingIndex === idx) {
                        resetForm();
                      } else if (editingIndex !== null && idx < editingIndex) {
                        setEditingIndex(editingIndex - 1);
                      }
                      setSubnets((prev) => prev.filter((_, i) => i !== idx));
                    }}
                  />
                </div>
              );
            },
          },
        ]
      : []),
  ];

  const rrlFields: Array<{ id: string; label: string; value: string; set: (v: string) => void; min: number; max?: number }> = [
    { id: 'rrl-ip', label: translate(lang, 'subnets.rrlPerIpQps'), value: rrlPerIpText, set: setRrlPerIpText, min: 0 },
    { id: 'rrl-prefix', label: translate(lang, 'subnets.rrlPerPrefixQps'), value: rrlPerPrefixText, set: setRrlPerPrefixText, min: 0 },
    { id: 'rrl-burst', label: translate(lang, 'subnets.rrlBurst'), value: rrlBurstText, set: setRrlBurstText, min: 0 },
    { id: 'rrl-slip', label: translate(lang, 'subnets.rrlSlipRatio'), value: rrlSlipText, set: setRrlSlipText, min: 0 },
    { id: 'rrl-v4', label: translate(lang, 'subnets.rrlV4Prefix'), value: rrlV4PrefixText, set: setRrlV4PrefixText, min: 1, max: 32 },
    { id: 'rrl-v6', label: translate(lang, 'subnets.rrlV6Prefix'), value: rrlV6PrefixText, set: setRrlV6PrefixText, min: 1, max: 128 },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'subnets.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button variant="secondary" icon={RefreshCw} loading={loading} onClick={() => void loadPolicies()}>
              {translate(lang, 'shell.refresh')}
            </Button>
          </>
        }
      />

      <Notice tone="info" title={translate(lang, 'subnets.securityNoticeTitle')}>
        {translate(lang, 'subnets.securityNoticeDesc')}
      </Notice>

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
            label: translate(lang, 'subnets.statEntries'),
            value: subnets.length.toLocaleString(),
            tone: subnets.length === 0 ? 'warn' : 'default',
            sub: subnetMeta ? `subnet_policies v${subnetMeta.version}` : 'subnet_policies',
          },
          {
            label: translate(lang, 'subnets.statRecursion'),
            value: recursionAllowed.toLocaleString(),
            unit: `/ ${subnets.length.toLocaleString()}`,
            sub: `${subnets.length - recursionAllowed} ${translate(lang, 'subnets.refused').toLowerCase()}`,
          },
          {
            label: translate(lang, 'subnets.statFiltering'),
            value: filteringActive.toLocaleString(),
            unit: `/ ${subnets.length.toLocaleString()}`,
            tone: filteringActive < subnets.length ? 'warn' : 'default',
            sub: `${subnets.length - filteringActive} ${translate(lang, 'subnets.bypassed').toLowerCase()}`,
          },
        ]}
      />

      <Panel
        flush
        title={`${translate(lang, 'subnets.listTitle')} (${subnets.length})`}
        actions={
          canMutate ? (
            <Button
              size="sm"
              icon={Save}
              loading={savingKey === 'subnet_policies'}
              disabled={savingKey !== null}
              onClick={() => void savePolicy('subnet_policies', subnets)}
            >
              {savingKey === 'subnet_policies' ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
            </Button>
          ) : undefined
        }
      >
        {canMutate && (
          <form onSubmit={handleSaveSubnetItem} className="space-y-4 border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
              <Field label={translate(lang, 'subnets.cidr')} htmlFor="sn-cidr">
                <TextInput id="sn-cidr" type="text" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="10.10.0.0/16" />
              </Field>
              <Field label={translate(lang, 'subnets.groupName')} htmlFor="sn-group">
                <TextInput id="sn-group" type="text" value={groupName} onChange={(e) => setGroupName(e.target.value)} placeholder="PPPoE-Residential" />
              </Field>
              <Field label={translate(lang, 'subnets.policyProfile')} htmlFor="sn-profile">
                <TextInput
                  id="sn-profile"
                  type="number"
                  min={0}
                  max={65535}
                  value={policyProfile}
                  onChange={(e) => setPolicyProfile(e.target.value)}
                />
              </Field>
              <div className="flex flex-col justify-end gap-2 pb-1.5">
                {checkbox(translate(lang, 'subnets.allowRecursion'), allowRecursion, setAllowRecursion)}
                {checkbox(translate(lang, 'subnets.filteringEnabled'), filteringEnabled, setFilteringEnabled)}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
              <Field label={translate(lang, 'subnets.blockAction')} htmlFor="sn-kind">
                <Select id="sn-kind" value={blockKind} onChange={(e) => setBlockKind(e.target.value as ActionKind)}>
                  <option value="block_page_redirect">block_page_redirect</option>
                  <option value="nx_domain">nx_domain</option>
                  <option value="no_data">no_data</option>
                  <option value="cname">cname</option>
                </Select>
              </Field>
              {blockKind === 'cname' && (
                <Field label={translate(lang, 'komdigi.cnameTarget')} htmlFor="sn-cname">
                  <TextInput id="sn-cname" type="text" value={blockCname} onChange={(e) => setBlockCname(e.target.value)} placeholder="safe.isp.net.id" />
                </Field>
              )}
              <Field label={translate(lang, 'subnets.blockIpv4')} htmlFor="sn-v4">
                <TextInput id="sn-v4" type="text" value={blockIpv4} onChange={(e) => setBlockIpv4(e.target.value)} placeholder="103.180.196.10" />
              </Field>
              <Field label={translate(lang, 'subnets.blockIpv6')} htmlFor="sn-v6">
                <TextInput id="sn-v6" type="text" value={blockIpv6} onChange={(e) => setBlockIpv6(e.target.value)} placeholder="(blank = AAAA/HTTPS NODATA)" />
              </Field>
            </div>

            <Field label={translate(lang, 'subnets.whitelistDomains')} htmlFor="sn-whitelist">
              <TextInput
                id="sn-whitelist"
                type="text"
                value={whitelistText}
                onChange={(e) => setWhitelistText(e.target.value)}
                placeholder="portal.isp.net.id, *.billing.local"
              />
            </Field>

            <div className="flex items-center justify-end gap-2.5">
              {editingIndex !== null && (
                <Button variant="quiet" onClick={resetForm}>
                  {translate(lang, 'common.cancel')}
                </Button>
              )}
              <Button type="submit" variant="secondary" icon={Plus}>
                {editingIndex !== null ? translate(lang, 'common.save') : translate(lang, 'subnets.addBtn')}
              </Button>
            </div>
          </form>
        )}

        <DataTable
          caption={translate(lang, 'subnets.listTitle')}
          columns={subnetColumns}
          rows={subnets}
          rowKey={(sn) => sn.cidr}
          loading={loading}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{ title: translate(lang, 'subnets.emptyList'), hint: translate(lang, 'subnets.emptyListHint') }}
        />
      </Panel>

      <form id="rrl-form" onSubmit={(e) => void handleSaveRrl(e)}>
        <Panel
          title={translate(lang, 'subnets.rrlTitle')}
          description={policyMeta('rrl') ? <span className="font-mono-tabular">rrl v{policyMeta('rrl')?.version}</span> : undefined}
          actions={
            <>
              <HelpTip lang={lang} text={translate(lang, 'subnets.rrlHelp')} align="right" />
              {canMutate && (
                <Button type="submit" size="sm" icon={Save} loading={savingKey === 'rrl'} disabled={savingKey !== null}>
                  {savingKey === 'rrl' ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
                </Button>
              )}
            </>
          }
        >
          <div className="space-y-5">
            {checkbox(translate(lang, 'subnets.rrlEnabled'), rrlEnabled, setRrlEnabled, !canMutate)}
            <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
              {rrlFields.map((f) => (
                <Field key={f.id} label={f.label} htmlFor={f.id}>
                  <TextInput
                    id={f.id}
                    type="number"
                    min={f.min}
                    max={f.max}
                    disabled={!canMutate}
                    value={f.value}
                    onChange={(e) => f.set(e.target.value)}
                  />
                </Field>
              ))}
            </div>
          </div>
        </Panel>
      </form>
    </div>
  );
}
