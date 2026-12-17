import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Plus, RefreshCw, Save, ShieldPlus, Trash2 } from 'lucide-react';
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
  ClusterRefusedClientsResponse,
  Peer,
  RefusedClientStat,
  RrlConfig,
  SubnetPolicySpec,
  UnreachablePeer,
} from '../lib/types';
import { HorizontalBarChart } from '../components/AnalyticsCharts';
import { HelpTip } from '../components/HelpTip';
import type { Theme } from '../components/Shell';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { CheckboxField, Field, Select, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

type ActionKind = 'block_page_redirect' | 'nx_domain' | 'no_data' | 'cname';
type SubnetsTab = 'subnets' | 'refused' | 'rrl';
type RefusedRange = '24h' | '7d' | '30d';

interface ClientSubnetsProps {
  lang: Lang;
  theme: Theme;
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

function expandIPv6ToGroups(ip: string): string[] | null {
  const clean = ip.trim().split('%')[0];
  if (!clean.includes(':')) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && missing < 0) return null;
  const groups = [...left, ...Array.from({ length: Math.max(0, missing) }, () => '0'), ...right];
  if (groups.length !== 8) return null;
  return groups.map((g) => g.padStart(4, '0').toLowerCase());
}

function ipToAllowCidrs(rawIp: string): { hostCidr: string; netCidr: string; isV6: boolean } | null {
  const ip = rawIp.trim();
  if (isValidIPv4(ip)) {
    const octets = ip.split('.');
    return {
      hostCidr: `${ip}/32`,
      netCidr: `${octets[0]}.${octets[1]}.${octets[2]}.0/24`,
      isV6: false,
    };
  }
  const groups = expandIPv6ToGroups(ip);
  if (groups) {
    return {
      hostCidr: `${ip}/128`,
      netCidr: `${groups.slice(0, 4).join(':')}::/64`,
      isV6: true,
    };
  }
  return null;
}

function formatTs(ts: number): string {
  if (!ts) return '-';
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return String(ts);
  }
}

export function ClientSubnets({
  lang,
  theme,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: ClientSubnetsProps) {
  const canMutate = user.role !== 'viewer';
  const [tab, setTab] = useState<SubnetsTab>('subnets');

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

  // Refused client IPs tab state
  const [refusedRange, setRefusedRange] = useState<RefusedRange>('24h');
  const [refusedScope, setRefusedScope] = useState<'cluster' | string>('cluster');
  const [refusedSearchInput, setRefusedSearchInput] = useState('');
  const [refusedSearch, setRefusedSearch] = useState('');
  const [refusedClients, setRefusedClients] = useState<RefusedClientStat[]>([]);
  const [refusedUnreachable, setRefusedUnreachable] = useState<UnreachablePeer[]>([]);
  const [refusedLoading, setRefusedLoading] = useState(false);
  const [refusedError, setRefusedError] = useState<string | null>(null);

  const loadSeqRef = useRef(0);

  const nodeOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of peers) map.set(p.node_id, p.name || p.node_id);
    for (const n of overview?.nodes ?? []) map.set(n.node_id, n.name || n.node_id);
    return Array.from(map.entries())
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [overview, peers]);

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

  const loadRefusedClients = useCallback(async () => {
    if (!canMutate) return;
    setRefusedLoading(true);
    setRefusedError(null);
    const now = Math.floor(Date.now() / 1000);
    const secs = refusedRange === '24h' ? 86400 : refusedRange === '7d' ? 7 * 86400 : 30 * 86400;
    try {
      const params = {
        from: now - secs,
        to: now,
        search: refusedSearch || undefined,
        limit: 100,
        offset: 0,
      };
      const res =
        refusedScope === 'cluster'
          ? await api.clusterTelemetryRefusedClients(params)
          : await api.nodeTelemetryRefusedClients(refusedScope, params);
      setRefusedClients(res.clients ?? []);
      setRefusedUnreachable('unreachable' in res ? ((res as ClusterRefusedClientsResponse).unreachable ?? []) : []);
    } catch (err) {
      setRefusedError(err instanceof Error ? err.message : String(err));
    } finally {
      setRefusedLoading(false);
    }
  }, [canMutate, refusedRange, refusedScope, refusedSearch]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  useEffect(() => {
    if (tab === 'refused') {
      void loadRefusedClients();
    }
  }, [tab, loadRefusedClients]);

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

  const savePolicy = async (key: string, payload: unknown, customOkMsg?: string) => {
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
        text: customOkMsg ?? `${translate(lang, 'policy.savedPending')} (${key} → v${updated.version})`,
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

  const handleQuickAllowCidr = async (targetCidr: string) => {
    if (!canMutate || savingKey) return;
    const existingIdx = subnets.findIndex((s) => s.cidr.trim() === targetCidr);
    let nextSubnets: SubnetPolicySpec[];
    if (existingIdx >= 0) {
      if (subnets[existingIdx].allow_recursion) {
        setFeedback({ kind: 'ok', text: `${targetCidr}: ${translate(lang, 'subnets.refusedAlreadyCovered')}` });
        return;
      }
      nextSubnets = subnets.map((s, i) => (i === existingIdx ? { ...s, allow_recursion: true } : s));
    } else {
      const entry: SubnetPolicySpec = {
        cidr: targetCidr,
        group_name: 'Client-Subnet',
        policy_profile: 0,
        allow_recursion: true,
        filtering_enabled: true,
        block_action: 'block_page_redirect',
        block_ipv4: null,
        block_ipv6: null,
        whitelist_domains: [],
      };
      nextSubnets = [...subnets, entry];
    }
    setSubnets(nextSubnets);
    await savePolicy('subnet_policies', nextSubnets, `${targetCidr}: ${translate(lang, 'subnets.refusedAllowedMsg')}`);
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

  const subnetColumns: Column<SubnetPolicySpec>[] = [
    {
      key: 'cidr',
      header: translate(lang, 'subnets.colCidr'),
      help: translate(lang, 'help.subnetsCidr'),
      mono: true,
      render: (sn) => <span className="font-semibold">{sn.cidr}</span>,
    },
    {
      key: 'group',
      header: translate(lang, 'subnets.colGroup'),
      help: translate(lang, 'help.subnetsGroup'),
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
      help: translate(lang, 'help.subnetsAllowRecursion'),
      render: (sn) => (
        <StatusBadge variant={sn.allow_recursion ? 'ok' : 'danger'} dot>
          {translate(lang, sn.allow_recursion ? 'subnets.allowed' : 'subnets.refused')}
        </StatusBadge>
      ),
    },
    {
      key: 'filtering',
      header: translate(lang, 'subnets.colFiltering'),
      help: translate(lang, 'help.subnetsFilteringEnabled'),
      render: (sn) => (
        <StatusBadge variant={sn.filtering_enabled ? 'info' : 'warn'}>
          {translate(lang, sn.filtering_enabled ? 'subnets.active' : 'subnets.bypassed')}
        </StatusBadge>
      ),
    },
    {
      key: 'action',
      header: translate(lang, 'subnets.colAction'),
      help: translate(lang, 'help.subnetsBlockAction'),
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
      help: translate(lang, 'help.subnetsWhitelist'),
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

  const refusedColumns: Column<RefusedClientStat>[] = [
    {
      key: 'ip',
      header: translate(lang, 'subnets.refusedColIp'),
      help: translate(lang, 'help.subnetsRefusedIp'),
      mono: true,
      render: (c) => <span className="font-semibold">{c.client_ip}</span>,
    },
    {
      key: 'hits',
      header: translate(lang, 'subnets.refusedColHits'),
      help: translate(lang, 'help.subnetsRefusedHits'),
      align: 'right',
      mono: true,
      render: (c) => (
        <span className="font-semibold" style={{ color: 'var(--danger)' }}>
          {c.refused_count.toLocaleString()}
        </span>
      ),
    },
    {
      key: 'lastSeen',
      header: translate(lang, 'subnets.refusedColLastSeen'),
      help: translate(lang, 'help.subnetsRefusedLastSeen'),
      mono: true,
      render: (c) => formatTs(c.last_seen_ts),
    },
    {
      key: 'domain',
      header: translate(lang, 'subnets.refusedColDomain'),
      help: translate(lang, 'help.subnetsRefusedDomain'),
      mono: true,
      render: (c) => c.sample_domain || '-',
    },
    {
      key: 'rule',
      header: translate(lang, 'subnets.refusedColSubnet'),
      help: translate(lang, 'help.subnetsRefusedRule'),
      render: (c) => (
        <StatusBadge variant="neutral">
          {c.subnet_group || '(unlisted)'}
        </StatusBadge>
      ),
    },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'subnets.refusedColActions'),
            help: translate(lang, 'help.subnetsRefusedActions'),
            align: 'right' as const,
            render: (c: RefusedClientStat) => {
              const cidrs = ipToAllowCidrs(c.client_ip);
              if (!cidrs) return '-';
              const busy = savingKey === 'subnet_policies';
              return (
                <div className="inline-flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={ShieldPlus}
                    disabled={busy}
                    onClick={() => void handleQuickAllowCidr(cidrs.hostCidr)}
                  >
                    {translate(lang, cidrs.isV6 ? 'subnets.refusedAllow128' : 'subnets.refusedAllow32')}
                  </Button>
                  <Button
                    size="sm"
                    variant="quiet"
                    disabled={busy}
                    onClick={() => void handleQuickAllowCidr(cidrs.netCidr)}
                  >
                    {translate(lang, cidrs.isV6 ? 'subnets.refusedAllow64' : 'subnets.refusedAllow24')}
                  </Button>
                </div>
              );
            },
          },
        ]
      : []),
  ];

  const rrlFields: Array<{ id: string; label: string; help: string; value: string; set: (v: string) => void; min: number; max?: number }> = [
    { id: 'rrl-ip', label: translate(lang, 'subnets.rrlPerIpQps'), help: translate(lang, 'help.subnetsRrlPerIp'), value: rrlPerIpText, set: setRrlPerIpText, min: 0 },
    { id: 'rrl-prefix', label: translate(lang, 'subnets.rrlPerPrefixQps'), help: translate(lang, 'help.subnetsRrlPerPrefix'), value: rrlPerPrefixText, set: setRrlPerPrefixText, min: 0 },
    { id: 'rrl-burst', label: translate(lang, 'subnets.rrlBurst'), help: translate(lang, 'help.subnetsRrlBurst'), value: rrlBurstText, set: setRrlBurstText, min: 0 },
    { id: 'rrl-slip', label: translate(lang, 'subnets.rrlSlipRatio'), help: translate(lang, 'help.subnetsRrlSlip'), value: rrlSlipText, set: setRrlSlipText, min: 0 },
    { id: 'rrl-v4', label: translate(lang, 'subnets.rrlV4Prefix'), help: translate(lang, 'help.subnetsRrlV4Prefix'), value: rrlV4PrefixText, set: setRrlV4PrefixText, min: 1, max: 32 },
    { id: 'rrl-v6', label: translate(lang, 'subnets.rrlV6Prefix'), help: translate(lang, 'help.subnetsRrlV6Prefix'), value: rrlV6PrefixText, set: setRrlV6PrefixText, min: 1, max: 128 },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'subnets.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button
              variant="secondary"
              icon={RefreshCw}
              loading={tab === 'refused' ? refusedLoading : loading}
              onClick={() => void (tab === 'refused' ? loadRefusedClients() : loadPolicies())}
            >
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
        lang={lang}
        items={[
          {
            label: translate(lang, 'subnets.statEntries'),
            value: subnets.length.toLocaleString(),
            tone: subnets.length === 0 ? 'warn' : 'default',
            sub: subnetMeta ? `subnet_policies v${subnetMeta.version}` : 'subnet_policies',
            help: translate(lang, 'help.subnetsStatEntries'),
          },
          {
            label: translate(lang, 'subnets.statRecursion'),
            value: recursionAllowed.toLocaleString(),
            unit: `/ ${subnets.length.toLocaleString()}`,
            sub: `${subnets.length - recursionAllowed} ${translate(lang, 'subnets.refused').toLowerCase()}`,
            help: translate(lang, 'help.subnetsStatRecursion'),
          },
          {
            label: translate(lang, 'subnets.statFiltering'),
            value: filteringActive.toLocaleString(),
            unit: `/ ${subnets.length.toLocaleString()}`,
            tone: filteringActive < subnets.length ? 'warn' : 'default',
            sub: `${subnets.length - filteringActive} ${translate(lang, 'subnets.bypassed').toLowerCase()}`,
            help: translate(lang, 'help.subnetsStatFiltering'),
          },
        ]}
      />

      <Segmented
        ariaLabel={translate(lang, 'subnets.title')}
        options={[
          { value: 'subnets', label: translate(lang, 'subnets.tabSubnets') },
          { value: 'refused', label: translate(lang, 'subnets.tabRefused') },
          { value: 'rrl', label: translate(lang, 'subnets.tabRrl') },
        ]}
        value={tab}
        onChange={(v) => setTab(v as SubnetsTab)}
      />

      {tab === 'subnets' && (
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
                <Field label={translate(lang, 'subnets.cidr')} htmlFor="sn-cidr" lang={lang} help={translate(lang, 'help.subnetsCidr')}>
                  <TextInput id="sn-cidr" type="text" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="10.10.0.0/16" />
                </Field>
                <Field label={translate(lang, 'subnets.groupName')} htmlFor="sn-group" lang={lang} help={translate(lang, 'help.subnetsGroup')}>
                  <TextInput id="sn-group" type="text" value={groupName} onChange={(e) => setGroupName(e.target.value)} placeholder="Office-LAN" />
                </Field>
                <Field label={translate(lang, 'subnets.policyProfile')} htmlFor="sn-profile" lang={lang} help={translate(lang, 'help.subnetsProfile')}>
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
                  <CheckboxField
                    label={translate(lang, 'subnets.allowRecursion')}
                    checked={allowRecursion}
                    onChange={setAllowRecursion}
                    lang={lang}
                    help={translate(lang, 'help.subnetsAllowRecursion')}
                  />
                  <CheckboxField
                    label={translate(lang, 'subnets.filteringEnabled')}
                    checked={filteringEnabled}
                    onChange={setFilteringEnabled}
                    lang={lang}
                    help={translate(lang, 'help.subnetsFilteringEnabled')}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
                <Field label={translate(lang, 'subnets.blockAction')} htmlFor="sn-kind" lang={lang} help={translate(lang, 'help.subnetsBlockAction')}>
                  <Select id="sn-kind" value={blockKind} onChange={(e) => setBlockKind(e.target.value as ActionKind)}>
                    <option value="block_page_redirect">block_page_redirect</option>
                    <option value="nx_domain">nx_domain</option>
                    <option value="no_data">no_data</option>
                    <option value="cname">cname</option>
                  </Select>
                </Field>
                {blockKind === 'cname' && (
                  <Field label={translate(lang, 'rpz.cnameTarget')} htmlFor="sn-cname" lang={lang} help={translate(lang, 'help.subnetsCnameTarget')}>
                    <TextInput id="sn-cname" type="text" value={blockCname} onChange={(e) => setBlockCname(e.target.value)} placeholder="safe.isp.net.id" />
                  </Field>
                )}
                <Field label={translate(lang, 'subnets.blockIpv4')} htmlFor="sn-v4" lang={lang} help={translate(lang, 'help.subnetsBlockIpv4')}>
                  <TextInput id="sn-v4" type="text" value={blockIpv4} onChange={(e) => setBlockIpv4(e.target.value)} placeholder="103.180.196.10" />
                </Field>
                <Field label={translate(lang, 'subnets.blockIpv6')} htmlFor="sn-v6" lang={lang} help={translate(lang, 'help.subnetsBlockIpv6')}>
                  <TextInput id="sn-v6" type="text" value={blockIpv6} onChange={(e) => setBlockIpv6(e.target.value)} placeholder="(blank = AAAA/HTTPS NODATA)" />
                </Field>
              </div>

              <Field label={translate(lang, 'subnets.whitelistDomains')} htmlFor="sn-whitelist" lang={lang} help={translate(lang, 'help.subnetsWhitelist')}>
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
            lang={lang}
            caption={translate(lang, 'subnets.listTitle')}
            columns={subnetColumns}
            rows={subnets}
            rowKey={(sn) => sn.cidr}
            loading={loading}
            loadingLabel={translate(lang, 'common.loading')}
            empty={{ title: translate(lang, 'subnets.emptyList'), hint: translate(lang, 'subnets.emptyListHint') }}
          />
        </Panel>
      )}

      {tab === 'refused' && (
        <Panel
          flush
          title={`${translate(lang, 'subnets.tabRefused')} (${refusedClients.length})`}
          description={translate(lang, 'subnets.refusedDesc')}
          actions={
            canMutate ? (
              <div className="flex flex-wrap items-center gap-2">
                <Segmented
                  ariaLabel={translate(lang, 'blocked.statWindow')}
                  options={[
                    { value: '24h', label: translate(lang, 'blocked.range24h') },
                    { value: '7d', label: translate(lang, 'blocked.range7d') },
                    { value: '30d', label: translate(lang, 'blocked.range30d') },
                  ]}
                  value={refusedRange}
                  onChange={(v) => setRefusedRange(v as RefusedRange)}
                />
                <div className="w-40">
                  <Select
                    uiSize="sm"
                    aria-label={translate(lang, 'explorer.scopeCluster')}
                    value={refusedScope}
                    onChange={(e) => setRefusedScope(e.target.value)}
                  >
                    <option value="cluster">{translate(lang, 'explorer.scopeCluster')}</option>
                    {nodeOptions.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name}
                      </option>
                    ))}
                  </Select>
                </div>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    setRefusedSearch(refusedSearchInput.trim());
                  }}
                  className="flex items-center gap-2"
                >
                  <div className="w-48">
                    <TextInput
                      uiSize="sm"
                      type="text"
                      value={refusedSearchInput}
                      onChange={(e) => setRefusedSearchInput(e.target.value)}
                      placeholder={translate(lang, 'subnets.refusedSearchPlaceholder')}
                      aria-label={translate(lang, 'subnets.refusedSearchPlaceholder')}
                    />
                  </div>
                  <Button type="submit" size="sm" variant="secondary">
                    {translate(lang, 'explorer.applyFilters')}
                  </Button>
                </form>
              </div>
            ) : undefined
          }
        >
          {!canMutate ? (
            <div className="p-5">
              <Notice tone="info">{translate(lang, 'subnets.refusedOperatorOnly')}</Notice>
            </div>
          ) : (
            <>
              {refusedUnreachable.length > 0 && (
                <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
                  <Notice tone="warn" title={translate(lang, 'shell.unreachable')}>
                    <span className="font-mono-tabular">
                      {refusedUnreachable.map((u) => `${u.name || u.node_id}: ${u.error}`).join(' · ')}
                    </span>
                  </Notice>
                </div>
              )}
              {refusedError && (
                <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
                  <Notice tone="danger">
                    <span className="font-mono-tabular">{refusedError}</span>
                  </Notice>
                </div>
              )}
              {refusedClients.length > 0 && (
                <div className="border-b p-5" style={{ borderColor: 'var(--divider-soft)' }}>
                  <HorizontalBarChart
                    lang={lang}
                    theme={theme}
                    title={translate(lang, 'subnets.chartTopRefused')}
                    helpTip={translate(lang, 'subnets.chartTopRefusedHelp')}
                    height={Math.max(180, Math.min(refusedClients.length, 10) * 26 + 56)}
                    categories={refusedClients.slice(0, 10).map((c) => c.client_ip)}
                    series={[
                      {
                        name: 'REFUSED',
                        color: '#e8590c',
                        data: refusedClients.slice(0, 10).map((c) => c.refused_count),
                      },
                    ]}
                    loading={refusedLoading}
                  />
                </div>
              )}
              <DataTable
                lang={lang}
                caption={translate(lang, 'subnets.tabRefused')}
                columns={refusedColumns}
                rows={refusedClients}
                rowKey={(c) => c.client_ip}
                loading={refusedLoading}
                loadingLabel={translate(lang, 'common.loading')}
                empty={{ title: translate(lang, 'subnets.refusedEmpty'), hint: translate(lang, 'subnets.refusedEmptyHint') }}
              />
            </>
          )}
        </Panel>
      )}

      {tab === 'rrl' && (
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
              <CheckboxField
                label={translate(lang, 'subnets.rrlEnabled')}
                checked={rrlEnabled}
                onChange={setRrlEnabled}
                disabled={!canMutate}
                lang={lang}
                help={translate(lang, 'help.subnetsRrlEnabled')}
              />
              <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
                {rrlFields.map((f) => (
                  <Field key={f.id} label={f.label} htmlFor={f.id} lang={lang} help={f.help}>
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
      )}
    </div>
  );
}
