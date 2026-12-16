import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { CheckCircle2, FileUp, Plus, RefreshCw, Save, Trash2, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import {
  expandReverseZonesFromCidr,
  findAndParsePolicy,
  isIpInReverseZone,
  isValidDomainName,
  isValidIPv4,
  isValidIPv6,
  normalizeFqdn,
  parseCsvOrLines,
  parseReverseZonePrefix,
  validateAutoPtrTemplate,
} from '../lib/policyHelpers';
import type {
  AuthMeResponse,
  BindImportResult,
  ClusterOverview,
  ClusterPolicy,
  GlueSpec,
  Peer,
  ReverseZoneSpec,
} from '../lib/types';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, TextArea, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

interface ReverseDNSProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

interface GlueDraft {
  name: string;
  ipv4Text: string;
  ipv6Text: string;
}

interface OverrideDraft {
  ip: string;
  target: string;
}

const DEFAULT_V4_AUTO_PTR = '{a}-{b}-{c}-{d}.as149369.deka.net.id.';
const DEFAULT_V6_AUTO_PTR = '{ip-dash}.as149369.deka.net.id.';

function defaultSoaSerial(): number {
  const d = new Date();
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return Number(`${y}${m}${day}01`);
}

export function ReverseDNS({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: ReverseDNSProps) {
  const canMutate = user.role !== 'viewer';

  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);
  const [zones, setZones] = useState<ReverseZoneSpec[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Zone form state
  const [formOpen, setFormOpen] = useState(false);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [inputMode, setInputMode] = useState<'direct' | 'cidr'>('cidr');
  const [zoneName, setZoneName] = useState('');
  const [cidrInput, setCidrInput] = useState('');
  const [ttl, setTtl] = useState('3600');
  const [soaMname, setSoaMname] = useState('ns1.deka.net.id.');
  const [soaRname, setSoaRname] = useState('hostmaster.deka.net.id.');
  const [soaSerial, setSoaSerial] = useState(() => String(defaultSoaSerial()));
  const [soaRefresh, setSoaRefresh] = useState('3600');
  const [soaRetry, setSoaRetry] = useState('900');
  const [soaExpire, setSoaExpire] = useState('604800');
  const [soaMinimum, setSoaMinimum] = useState('300');
  const [nsText, setNsText] = useState('ns1.deka.net.id.\nns2.deka.net.id.');
  const [glueDrafts, setGlueDrafts] = useState<GlueDraft[]>([]);
  const [autoPtrTemplate, setAutoPtrTemplate] = useState(DEFAULT_V4_AUTO_PTR);
  const [overrideDrafts, setOverrideDrafts] = useState<OverrideDraft[]>([]);

  // BIND9 importer modal state
  const [bindOpen, setBindOpen] = useState(false);
  const [bindContent, setBindContent] = useState('');
  const [bindOriginHint, setBindOriginHint] = useState('');
  const [bindParsing, setBindParsing] = useState(false);
  const [bindResult, setBindResult] = useState<BindImportResult | null>(null);
  const [bindError, setBindError] = useState<string | null>(null);

  const loadSeqRef = useRef(0);

  const loadPolicies = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const list = await api.listPolicies();
      if (loadSeqRef.current !== seq) return;
      setPolicies(list);

      const rzParsed = findAndParsePolicy<ReverseZoneSpec[]>(list, 'reverse_zones', []);
      setZones(Array.isArray(rzParsed.value) ? rzParsed.value : []);
    } catch (err) {
      if (loadSeqRef.current !== seq) return;
      setLoadError(err instanceof Error ? err.message : 'Failed to load reverse_zones policy');
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  useEffect(() => {
    if (!bindOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setBindOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [bindOpen]);

  const syncAutoPtrDefaultForTarget = (targetIsV6: boolean) => {
    setAutoPtrTemplate((prev) => {
      if (targetIsV6 && prev === DEFAULT_V4_AUTO_PTR) {
        return DEFAULT_V6_AUTO_PTR;
      }
      if (!targetIsV6 && prev === DEFAULT_V6_AUTO_PTR) {
        return DEFAULT_V4_AUTO_PTR;
      }
      return prev;
    });
  };

  const rzPolicy = policies.find((p) => p.key === 'reverse_zones');

  const resetForm = () => {
    setEditingIndex(null);
    setInputMode('cidr');
    setZoneName('');
    setCidrInput('');
    setTtl('3600');
    setSoaMname('ns1.deka.net.id.');
    setSoaRname('hostmaster.deka.net.id.');
    setSoaSerial(String(defaultSoaSerial()));
    setSoaRefresh('3600');
    setSoaRetry('900');
    setSoaExpire('604800');
    setSoaMinimum('300');
    setNsText('ns1.deka.net.id.\nns2.deka.net.id.');
    setGlueDrafts([]);
    setAutoPtrTemplate(DEFAULT_V4_AUTO_PTR);
    setOverrideDrafts([]);
  };

  const openNewZoneForm = () => {
    resetForm();
    setFormOpen(true);
  };

  const openEditZoneForm = (idx: number) => {
    const z = zones[idx];
    setEditingIndex(idx);
    setInputMode('direct');
    setZoneName(z.zone);
    setCidrInput('');
    setTtl(String(z.ttl));
    setSoaMname(z.soa.mname);
    setSoaRname(z.soa.rname);
    setSoaSerial(String(z.soa.serial));
    setSoaRefresh(String(z.soa.refresh));
    setSoaRetry(String(z.soa.retry));
    setSoaExpire(String(z.soa.expire));
    setSoaMinimum(String(z.soa.minimum));
    setNsText((z.ns_records ?? []).join('\n'));
    setGlueDrafts(
      (z.glue ?? []).map((g) => ({
        name: g.name,
        ipv4Text: (g.ipv4 ?? []).join(', '),
        ipv6Text: (g.ipv6 ?? []).join(', '),
      })),
    );
    setAutoPtrTemplate(z.auto_ptr_template ?? '');
    setOverrideDrafts(
      Object.entries(z.overrides ?? {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([ip, target]) => ({ ip, target })),
    );
    setFormOpen(true);
  };

  const handleApplyZoneForm = (e: FormEvent) => {
    e.preventDefault();
    const parseIntStr = (raw: string): number | null => {
      const s = raw.trim();
      if (!/^\d+$/.test(s)) return null;
      const n = Number(s);
      return Number.isInteger(n) ? n : null;
    };
    const ttlNum = parseIntStr(ttl);
    const serialNum = parseIntStr(soaSerial);
    const refreshNum = parseIntStr(soaRefresh);
    const retryNum = parseIntStr(soaRetry);
    const expireNum = parseIntStr(soaExpire);
    const minNum = parseIntStr(soaMinimum);

    if (
      ttlNum === null || ttlNum < 1 || ttlNum > 4294967295 ||
      serialNum === null || serialNum < 0 || serialNum > 4294967295 ||
      minNum === null || minNum < 0 || minNum > 4294967295
    ) {
      setFeedback({
        kind: 'err',
        text: 'TTL (>= 1), SOA serial (>= 0), and SOA minimum (>= 0) must be integers <= 4294967295.',
      });
      return;
    }

    if (
      refreshNum === null || refreshNum < 1 || refreshNum > 2147483647 ||
      retryNum === null || retryNum < 1 || retryNum > 2147483647 ||
      expireNum === null || expireNum < 1 || expireNum > 2147483647
    ) {
      setFeedback({
        kind: 'err',
        text: 'SOA refresh, retry, and expire must be integers between 1 and 2147483647.',
      });
      return;
    }

    const mname = normalizeFqdn(soaMname);
    const rname = normalizeFqdn(soaRname);
    if (!mname || !isValidDomainName(mname, false)) {
      setFeedback({ kind: 'err', text: `Invalid SOA MNAME FQDN "${soaMname}".` });
      return;
    }
    if (!rname || !isValidDomainName(rname, false)) {
      setFeedback({ kind: 'err', text: `Invalid SOA RNAME FQDN "${soaRname}".` });
      return;
    }

    const nsRecords = Array.from(new Set(parseCsvOrLines(nsText).map(normalizeFqdn).filter(Boolean)));
    for (const ns of nsRecords) {
      if (!isValidDomainName(ns, false)) {
        setFeedback({ kind: 'err', text: `Invalid NS record FQDN "${ns}".` });
        return;
      }
    }

    const glueList: GlueSpec[] = [];
    for (const g of glueDrafts) {
      const gName = normalizeFqdn(g.name);
      if (!gName) continue;
      if (!isValidDomainName(gName, false)) {
        setFeedback({ kind: 'err', text: `Invalid glue nameserver FQDN "${g.name}".` });
        return;
      }
      const v4 = parseCsvOrLines(g.ipv4Text);
      for (const ip of v4) {
        if (!isValidIPv4(ip)) {
          setFeedback({ kind: 'err', text: `Invalid glue IPv4 "${ip}" for ${gName}.` });
          return;
        }
      }
      const v6 = parseCsvOrLines(g.ipv6Text);
      for (const ip of v6) {
        if (!isValidIPv6(ip)) {
          setFeedback({ kind: 'err', text: `Invalid glue IPv6 "${ip}" for ${gName}.` });
          return;
        }
      }
      glueList.push({ name: gName, ipv4: v4, ipv6: v6 });
    }

    const rawOverrides: Record<string, string> = {};
    for (const ov of overrideDrafts) {
      const ip = ov.ip.trim();
      const target = normalizeFqdn(ov.target);
      if (!ip && !target) continue;
      if (!ip) {
        setFeedback({ kind: 'err', text: 'Override IP is required.' });
        return;
      }
      if (!target || !isValidDomainName(target, false)) {
        setFeedback({ kind: 'err', text: `Invalid PTR target FQDN "${ov.target}" for IP ${ip}.` });
        return;
      }
      rawOverrides[ip] = target;
    }

    const tmplTrimmed = autoPtrTemplate.trim();

    if (editingIndex === null && inputMode === 'cidr') {
      try {
        const expanded = expandReverseZonesFromCidr({
          cidr: cidrInput.trim(),
          ttl: ttlNum,
          soa: {
            mname,
            rname,
            serial: serialNum,
            refresh: refreshNum,
            retry: retryNum,
            expire: expireNum,
            minimum: minNum,
          },
          ns_records: nsRecords,
          glue: glueList,
          auto_ptr_template: autoPtrTemplate === '' ? null : tmplTrimmed,
          overrides: rawOverrides,
        });
        setZones((prev) => {
          const next = [...prev];
          for (const z of expanded) {
            const idx = next.findIndex((existing) => normalizeFqdn(existing.zone) === z.zone);
            if (idx >= 0) next[idx] = z;
            else next.push(z);
          }
          return next;
        });
        setFormOpen(false);
        setFeedback({
          kind: 'ok',
          text: `Generated ${expanded.length} reverse zone(s) in draft. Click "${translate(lang, 'policy.saveMarksPending')}" to persist.`,
        });
      } catch (err) {
        setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'CIDR expansion failed' });
      }
      return;
    }

    const cleanZone = normalizeFqdn(zoneName);
    const zoneInfo = parseReverseZonePrefix(cleanZone);
    if (!zoneInfo.valid) {
      setFeedback({
        kind: 'err',
        text: `Invalid reverse zone "${zoneName}". Must be valid octets ending in .in-addr.arpa. or nibbles ending in .ip6.arpa.`,
      });
      return;
    }

    const tmplErr = validateAutoPtrTemplate(autoPtrTemplate, zoneInfo.family === 'v6');
    if (tmplErr) {
      setFeedback({ kind: 'err', text: tmplErr });
      return;
    }
    const normalizedTmpl = tmplTrimmed ? normalizeFqdn(tmplTrimmed) : null;

    const overridesMap: Record<string, string> = {};
    for (const [ip, target] of Object.entries(rawOverrides)) {
      const check = isIpInReverseZone(ip, cleanZone);
      if (!check.ok) {
        setFeedback({ kind: 'err', text: check.error || `Override IP ${ip} is outside ${cleanZone}.` });
        return;
      }
      overridesMap[ip] = target;
    }

    const spec: ReverseZoneSpec = {
      zone: cleanZone,
      ttl: ttlNum,
      soa: {
        mname,
        rname,
        serial: serialNum,
        refresh: refreshNum,
        retry: retryNum,
        expire: expireNum,
        minimum: minNum,
      },
      ns_records: nsRecords,
      glue: glueList,
      auto_ptr_template: normalizedTmpl,
      overrides: overridesMap,
    };

    const dupIdx = zones.findIndex((z, i) => i !== editingIndex && normalizeFqdn(z.zone) === cleanZone);
    if (dupIdx >= 0) {
      setFeedback({ kind: 'err', text: `Reverse zone "${cleanZone}" already exists.` });
      return;
    }

    setZones((prev) => {
      if (editingIndex !== null && editingIndex >= 0 && editingIndex < prev.length) {
        const next = [...prev];
        next[editingIndex] = spec;
        return next;
      }
      return [...prev, spec];
    });
    setFormOpen(false);
    setFeedback(null);
  };

  const handleSaveAllZones = async () => {
    if (!canMutate || saving) return;
    setSaving(true);
    setFeedback(null);
    try {
      const updated = await api.putPolicy('reverse_zones', zones);
      setPolicies((prev) => {
        const idx = prev.findIndex((p) => p.key === 'reverse_zones');
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = updated;
          return copy;
        }
        return [...prev, updated];
      });
      setJustSavedKey('reverse_zones');
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'policy.savedPending')} (reverse_zones → v${updated.version})`,
      });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save reverse_zones',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleBindFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setBindContent(text);
      setBindResult(null);
      setBindError(null);
    } catch (err) {
      setBindError(err instanceof Error ? err.message : 'Failed to read zone file');
    } finally {
      e.target.value = '';
    }
  };

  const handleParseBind = async () => {
    if (!canMutate || bindParsing) return;
    if (!bindContent.trim()) {
      setBindError('Please paste BIND9 reverse zone content or upload a zone file.');
      return;
    }
    setBindParsing(true);
    setBindError(null);
    try {
      const res = await api.reverseImportBind(bindContent, bindOriginHint.trim());
      setBindResult(res);
    } catch (err) {
      setBindError(err instanceof Error ? err.message : 'BIND9 reverse zone parse failed');
      setBindResult(null);
    } finally {
      setBindParsing(false);
    }
  };

  const handleApplyBindResult = () => {
    if (!bindResult) return;
    const imported = bindResult.zone;
    setZones((prev) => {
      const idx = prev.findIndex((z) => normalizeFqdn(z.zone) === normalizeFqdn(imported.zone));
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = imported;
        return next;
      }
      return [...prev, imported];
    });
    setBindOpen(false);
    setFeedback({
      kind: 'ok',
      text: `Imported zone "${imported.zone}" (${bindResult.imported_ptr_count} PTRs) into draft. Click "${translate(lang, 'policy.saveMarksPending')}" to persist.`,
    });
  };

  const zoneFamily = (name: string): 'v4' | 'v6' | 'other' => {
    const n = name.trim().toLowerCase();
    if (n.endsWith('in-addr.arpa') || n.endsWith('in-addr.arpa.')) return 'v4';
    if (n.endsWith('ip6.arpa') || n.endsWith('ip6.arpa.')) return 'v6';
    return 'other';
  };
  const v4Zones = zones.filter((z) => zoneFamily(z.zone) === 'v4').length;
  const v6Zones = zones.filter((z) => zoneFamily(z.zone) === 'v6').length;
  const overrideTotal = zones.reduce((n, z) => n + Object.keys(z.overrides ?? {}).length, 0);
  const templateZones = zones.filter((z) => Boolean(z.auto_ptr_template)).length;
  const closeLabel = translate(lang, 'common.close');
  const closeZoneForm = () => setFormOpen(false);

  const zoneColumns: Column<ReverseZoneSpec>[] = [
    {
      key: 'zone',
      header: 'Zone',
      mono: true,
      wrap: true,
      render: (z) => (
        <div className="space-y-1">
          <div className="font-semibold">{z.zone}</div>
          <StatusBadge variant="ok">AA=1</StatusBadge>
        </div>
      ),
    },
    {
      key: 'ttl',
      header: 'TTL / Serial',
      mono: true,
      render: (z) => (
        <div>
          <div>TTL {z.ttl}s</div>
          <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
            #{z.soa.serial}
          </div>
        </div>
      ),
    },
    {
      key: 'soa',
      header: 'SOA MNAME / NS',
      mono: true,
      wrap: true,
      render: (z) => (
        <div>
          <div>{z.soa.mname}</div>
          <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
            NS: {(z.ns_records ?? []).join(', ') || '-'}
          </div>
        </div>
      ),
    },
    { key: 'tpl', header: 'Auto-PTR Template', mono: true, wrap: true, render: (z) => z.auto_ptr_template || '-' },
    { key: 'ov', header: 'Overrides', align: 'right', render: (z) => `${Object.keys(z.overrides ?? {}).length} PTR` },
    ...(canMutate
      ? [
          {
            key: 'actions',
            header: translate(lang, 'common.actions'),
            align: 'right' as const,
            render: (z: ReverseZoneSpec) => {
              const idx = zones.indexOf(z);
              return (
                <div className="inline-flex items-center gap-2">
                  <Button variant="quiet" size="sm" onClick={() => openEditZoneForm(idx)}>
                    {translate(lang, 'subnets.editBtn')}
                  </Button>
                  <IconButton
                    icon={Trash2}
                    label={`${translate(lang, 'common.delete')} ${z.zone}`}
                    onClick={() => {
                      if (editingIndex === idx) {
                        setFormOpen(false);
                        resetForm();
                      } else if (editingIndex !== null && idx < editingIndex) {
                        setEditingIndex(editingIndex - 1);
                      }
                      setZones((prev) => prev.filter((_, i) => i !== idx));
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
        description={translate(lang, 'reverse.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button variant="secondary" icon={RefreshCw} loading={loading} onClick={() => void loadPolicies()}>
              {translate(lang, 'shell.refresh')}
            </Button>
          </>
        }
      />

      <Notice tone="ok" title={translate(lang, 'reverse.authNoticeTitle')}>
        {translate(lang, 'reverse.helpAuthPtr')}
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
        <Notice tone={feedback.kind === 'ok' ? 'ok' : 'danger'} onDismiss={() => setFeedback(null)} dismissLabel={closeLabel}>
          <span className="font-mono-tabular">{feedback.text}</span>
        </Notice>
      )}

      <StatStrip
        items={[
          {
            label: translate(lang, 'reverse.statZones'),
            value: zones.length.toLocaleString(),
            tone: zones.length === 0 ? 'warn' : 'default',
            sub: rzPolicy ? `reverse_zones v${rzPolicy.version}` : 'reverse_zones',
          },
          { label: translate(lang, 'reverse.statV4'), value: v4Zones.toLocaleString() },
          { label: translate(lang, 'reverse.statV6'), value: v6Zones.toLocaleString() },
          {
            label: translate(lang, 'reverse.statOverrides'),
            value: overrideTotal.toLocaleString(),
            sub: `${templateZones}/${zones.length} ${translate(lang, 'reverse.statTemplates')}`,
          },
        ]}
      />

      <Panel
        flush
        title={`${translate(lang, 'reverse.zonesTitle')} (${zones.length})`}
        actions={
          canMutate ? (
            <>
              <Button
                variant="quiet"
                size="sm"
                icon={FileUp}
                onClick={() => {
                  setBindError(null);
                  setBindOpen(true);
                }}
              >
                {translate(lang, 'reverse.importBindBtn')}
              </Button>
              <Button variant="secondary" size="sm" icon={Plus} onClick={openNewZoneForm}>
                {translate(lang, 'reverse.addZoneBtn')}
              </Button>
              <Button size="sm" icon={Save} loading={saving} onClick={() => void handleSaveAllZones()}>
                {saving ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
              </Button>
            </>
          ) : undefined
        }
      >
        <DataTable
          caption={translate(lang, 'reverse.zonesTitle')}
          columns={zoneColumns}
          rows={zones}
          rowKey={(z) => z.zone}
          loading={loading && zones.length === 0}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{ title: translate(lang, 'reverse.emptyZones'), hint: translate(lang, 'reverse.emptyZonesHint') }}
        />
      </Panel>

      {formOpen && canMutate && (
        <Modal
          size="lg"
          title={editingIndex === null ? translate(lang, 'reverse.addZoneBtn') : `${translate(lang, 'subnets.editBtn')}: ${zoneName}`}
          closeLabel={closeLabel}
          onClose={closeZoneForm}
          footer={
            <>
              <Button variant="quiet" onClick={closeZoneForm}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button type="submit" form="zone-form" icon={CheckCircle2}>
                {translate(lang, 'common.save')}
              </Button>
            </>
          }
        >
          <form id="zone-form" onSubmit={handleApplyZoneForm} className="space-y-5">
            {editingIndex === null && (
              <Segmented
                ariaLabel={translate(lang, 'reverse.addZoneBtn')}
                options={[
                  { value: 'cidr', label: translate(lang, 'reverse.zoneModeCidr') },
                  { value: 'direct', label: translate(lang, 'reverse.zoneModeDirect') },
                ]}
                value={inputMode}
                onChange={setInputMode}
              />
            )}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                {editingIndex === null && inputMode === 'cidr' ? (
                  <Field label={translate(lang, 'reverse.cidrInput')} htmlFor="rz-cidr" lang={lang} help={translate(lang, 'help.reverseCidr')}>
                    <TextInput
                      id="rz-cidr"
                      type="text"
                      value={cidrInput}
                      onChange={(e) => {
                        const val = e.target.value;
                        setCidrInput(val);
                        syncAutoPtrDefaultForTarget(val.includes(':'));
                      }}
                      placeholder="103.180.196.0/22 or 2001:db8:1::/48"
                    />
                  </Field>
                ) : (
                  <Field label={translate(lang, 'reverse.zoneName')} htmlFor="rz-name" lang={lang} help={translate(lang, 'help.reverseZoneName')}>
                    <TextInput
                      id="rz-name"
                      type="text"
                      value={zoneName}
                      onChange={(e) => {
                        const val = e.target.value;
                        setZoneName(val);
                        if (val.trim().toLowerCase().includes('.ip6.arpa')) {
                          syncAutoPtrDefaultForTarget(true);
                        } else if (val.trim().toLowerCase().includes('.in-addr.arpa')) {
                          syncAutoPtrDefaultForTarget(false);
                        }
                      }}
                      placeholder="196.180.103.in-addr.arpa."
                    />
                  </Field>
                )}
              </div>
              <Field label={translate(lang, 'reverse.ttl')} htmlFor="rz-ttl" lang={lang} help={translate(lang, 'help.reverseTtl')}>
                <TextInput id="rz-ttl" type="number" min={1} value={ttl} onChange={(e) => setTtl(e.target.value)} />
              </Field>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Field label={translate(lang, 'reverse.soaMname')} htmlFor="rz-mname" lang={lang} help={translate(lang, 'help.reverseSoaMname')}>
                <TextInput id="rz-mname" type="text" value={soaMname} onChange={(e) => setSoaMname(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.soaRname')} htmlFor="rz-rname" lang={lang} help={translate(lang, 'help.reverseSoaRname')}>
                <TextInput id="rz-rname" type="text" value={soaRname} onChange={(e) => setSoaRname(e.target.value)} />
              </Field>
            </div>

            <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
              <Field label={translate(lang, 'reverse.soaSerial')} htmlFor="rz-serial" lang={lang} help={translate(lang, 'help.reverseSoaSerial')}>
                <TextInput id="rz-serial" type="number" value={soaSerial} onChange={(e) => setSoaSerial(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.soaRefresh')} htmlFor="rz-refresh" lang={lang} help={translate(lang, 'help.reverseSoaRefresh')}>
                <TextInput id="rz-refresh" type="number" value={soaRefresh} onChange={(e) => setSoaRefresh(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.soaRetry')} htmlFor="rz-retry" lang={lang} help={translate(lang, 'help.reverseSoaRetry')}>
                <TextInput id="rz-retry" type="number" value={soaRetry} onChange={(e) => setSoaRetry(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.soaExpire')} htmlFor="rz-expire" lang={lang} help={translate(lang, 'help.reverseSoaExpire')}>
                <TextInput id="rz-expire" type="number" value={soaExpire} onChange={(e) => setSoaExpire(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.soaMinimum')} htmlFor="rz-min" lang={lang} help={translate(lang, 'help.reverseSoaMin')}>
                <TextInput id="rz-min" type="number" value={soaMinimum} onChange={(e) => setSoaMinimum(e.target.value)} />
              </Field>
            </div>

            <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-2">
              <Field label={translate(lang, 'reverse.nsRecords')} htmlFor="rz-ns" lang={lang} help={translate(lang, 'help.reverseNs')}>
                <TextArea id="rz-ns" rows={2} value={nsText} onChange={(e) => setNsText(e.target.value)} />
              </Field>
              <Field label={translate(lang, 'reverse.autoPtrTemplate')} htmlFor="rz-tpl" hint={translate(lang, 'reverse.autoPtrHint')} lang={lang} help={translate(lang, 'help.reverseAutoPtr')}>
                <TextInput id="rz-tpl" type="text" value={autoPtrTemplate} onChange={(e) => setAutoPtrTemplate(e.target.value)} placeholder="{a}-{b}-{c}-{d}.as149369.deka.net.id." />
              </Field>
            </div>

            <div className="space-y-3 border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div className="flex items-center justify-between gap-3">
                <span className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'reverse.glueTitle')}
                </span>
                <Button variant="quiet" size="sm" icon={Plus} onClick={() => setGlueDrafts((prev) => [...prev, { name: '', ipv4Text: '', ipv6Text: '' }])}>
                  {translate(lang, 'reverse.addGlue')}
                </Button>
              </div>
              {glueDrafts.map((g, gi) => (
                <div key={gi} className="grid grid-cols-1 items-center gap-3 md:grid-cols-[1fr_1fr_1fr_auto]">
                  <TextInput
                    type="text"
                    aria-label={translate(lang, 'reverse.glueName')}
                    value={g.name}
                    onChange={(e) => setGlueDrafts((prev) => prev.map((row, idx) => (idx === gi ? { ...row, name: e.target.value } : row)))}
                    placeholder={translate(lang, 'reverse.glueName')}
                  />
                  <TextInput
                    type="text"
                    aria-label={translate(lang, 'reverse.glueIpv4')}
                    value={g.ipv4Text}
                    onChange={(e) => setGlueDrafts((prev) => prev.map((row, idx) => (idx === gi ? { ...row, ipv4Text: e.target.value } : row)))}
                    placeholder={translate(lang, 'reverse.glueIpv4')}
                  />
                  <TextInput
                    type="text"
                    aria-label={translate(lang, 'reverse.glueIpv6')}
                    value={g.ipv6Text}
                    onChange={(e) => setGlueDrafts((prev) => prev.map((row, idx) => (idx === gi ? { ...row, ipv6Text: e.target.value } : row)))}
                    placeholder={translate(lang, 'reverse.glueIpv6')}
                  />
                  <IconButton icon={Trash2} label={translate(lang, 'common.delete')} onClick={() => setGlueDrafts((prev) => prev.filter((_, idx) => idx !== gi))} />
                </div>
              ))}
            </div>

            <div className="space-y-3 border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div className="flex items-center justify-between gap-3">
                <span className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'reverse.overridesTitle')} ({overrideDrafts.length})
                </span>
                <Button variant="quiet" size="sm" icon={Plus} onClick={() => setOverrideDrafts((prev) => [...prev, { ip: '', target: '' }])}>
                  {translate(lang, 'reverse.addOverride')}
                </Button>
              </div>
              {overrideDrafts.map((ov, oi) => (
                <div key={oi} className="grid grid-cols-1 items-center gap-3 md:grid-cols-[1fr_2fr_auto]">
                  <TextInput
                    type="text"
                    aria-label={translate(lang, 'reverse.overrideIp')}
                    value={ov.ip}
                    onChange={(e) => setOverrideDrafts((prev) => prev.map((row, idx) => (idx === oi ? { ...row, ip: e.target.value } : row)))}
                    placeholder={translate(lang, 'reverse.overrideIp')}
                  />
                  <TextInput
                    type="text"
                    aria-label={translate(lang, 'reverse.overrideTarget')}
                    value={ov.target}
                    onChange={(e) => setOverrideDrafts((prev) => prev.map((row, idx) => (idx === oi ? { ...row, target: e.target.value } : row)))}
                    placeholder={translate(lang, 'reverse.overrideTarget')}
                  />
                  <IconButton icon={Trash2} label={translate(lang, 'common.delete')} onClick={() => setOverrideDrafts((prev) => prev.filter((_, idx) => idx !== oi))} />
                </div>
              ))}
            </div>
          </form>
        </Modal>
      )}

      {bindOpen && (
        <Modal size="lg" title={translate(lang, 'reverse.bindModalTitle')} closeLabel={closeLabel} onClose={() => setBindOpen(false)}>
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'reverse.bindHelp')}
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <label className="apple-pressable inline-flex h-[30px] shrink-0 cursor-pointer items-center gap-1.5 rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] px-3.5 text-label text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]">
              <Upload className="h-4 w-4" aria-hidden="true" />
              <span>{translate(lang, 'rpz.bulkUploadFile')}</span>
              <input type="file" accept=".txt,.zone,.db,.rev,.bind" onChange={(e) => void handleBindFileUpload(e)} className="hidden" />
            </label>
            <div className="min-w-48 flex-1">
              <TextInput
                type="text"
                aria-label={translate(lang, 'reverse.bindOriginHint')}
                value={bindOriginHint}
                onChange={(e) => setBindOriginHint(e.target.value)}
                placeholder={translate(lang, 'reverse.bindOriginHint')}
              />
            </div>
          </div>

          <TextArea
            rows={8}
            aria-label={translate(lang, 'reverse.bindPlaceholder')}
            value={bindContent}
            onChange={(e) => setBindContent(e.target.value)}
            placeholder={translate(lang, 'reverse.bindPlaceholder')}
          />

          <div className="flex justify-end">
            <Button loading={bindParsing} onClick={() => void handleParseBind()}>
              {bindParsing ? translate(lang, 'reverse.bindParsing') : translate(lang, 'reverse.bindParseBtn')}
            </Button>
          </div>

          {bindError && (
            <Notice tone="danger">
              <span className="font-mono-tabular">{bindError}</span>
            </Notice>
          )}

          {bindResult && (
            <div className="space-y-4">
              <StatStrip
                items={[
                  { label: 'Zone', value: <span className="font-mono-tabular text-lead">{bindResult.zone.zone}</span> },
                  { label: translate(lang, 'reverse.bindImportedPtrs'), value: bindResult.imported_ptr_count.toLocaleString(), tone: 'ok' },
                  { label: translate(lang, 'reverse.bindOverrides'), value: bindResult.override_count.toLocaleString() },
                ]}
              />
              <dl className="m-0 space-y-1.5 font-mono-tabular text-label">
                <div className="flex gap-2">
                  <dt style={{ color: 'var(--text-muted)' }}>{translate(lang, 'reverse.bindDetectedTemplate')}:</dt>
                  <dd className="m-0 break-all">{bindResult.detected_template || '-'}</dd>
                </div>
                <div className="flex gap-2">
                  <dt style={{ color: 'var(--text-muted)' }}>SOA:</dt>
                  <dd className="m-0 break-all">
                    {bindResult.zone.soa.mname} / {bindResult.zone.soa.rname} (#{bindResult.zone.soa.serial})
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt style={{ color: 'var(--text-muted)' }}>NS:</dt>
                  <dd className="m-0 break-all">{(bindResult.zone.ns_records ?? []).join(', ') || '-'}</dd>
                </div>
              </dl>
              <div className="flex justify-end border-t pt-4" style={{ borderColor: 'var(--divider-soft)' }}>
                <Button icon={CheckCircle2} onClick={handleApplyBindResult}>
                  {translate(lang, 'reverse.bindApplyBtn')}
                </Button>
              </div>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}
