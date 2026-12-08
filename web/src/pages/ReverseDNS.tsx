import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileUp,
  Globe,
  Plus,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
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
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';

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

  const inputStyle = {
    backgroundColor: 'var(--bg-inset)',
    borderColor: 'var(--border)',
    color: 'var(--text-primary)',
  };

  const labelStyle = {
    color: 'var(--text-secondary)',
  };

  return (
    <div className="space-y-6">
      {/* Editorial Header */}
      <section
        className="flex flex-wrap items-start justify-between gap-4 rounded-[18px] border p-6"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="min-w-0 max-w-3xl space-y-1.5">
          <div className="flex items-center gap-2.5">
            <Globe className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'reverse.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'reverse.helpAuthPtr')} />
          </div>
          <p className="m-0 text-[14px] font-normal" style={{ color: 'var(--text-muted)' }}>
            {translate(lang, 'reverse.authNoticeDesc')}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!canMutate && (
            <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>
          )}
          <button
            type="button"
            onClick={() => void loadPolicies()}
            className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[13px] font-normal hover:opacity-85 cursor-pointer"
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
      </section>

      {/* Authoritative AA=1 Notice */}
      <div
        className="flex items-start gap-3 rounded-[18px] border px-6 py-4"
        style={{
          backgroundColor: 'var(--ok-soft)',
          borderColor: 'color-mix(in srgb, var(--ok) 30%, transparent)',
          color: 'var(--text-primary)',
        }}
      >
        <ShieldCheck className="h-5 w-5 shrink-0 mt-0.5" style={{ color: 'var(--ok)' }} />
        <div className="space-y-0.5">
          <div className="text-[14px] font-semibold" style={{ color: 'var(--ok)' }}>
            {translate(lang, 'reverse.authNoticeTitle')}
          </div>
          <div className="text-[13px] font-normal" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'reverse.helpAuthPtr')}
          </div>
        </div>
      </div>

      {!canMutate && (
        <div
          className="rounded-[18px] border px-6 py-4 text-[13px] font-normal"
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
          className="flex items-center gap-2.5 rounded-[18px] border px-6 py-4 text-[13px] font-normal font-mono-tabular"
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
          className="flex items-center justify-between gap-3 rounded-[18px] border px-6 py-4 text-[13px] font-normal font-mono-tabular"
          style={{
            backgroundColor: feedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
            borderColor:
              feedback.kind === 'ok'
                ? 'color-mix(in srgb, var(--ok) 35%, transparent)'
                : 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: feedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
          }}
        >
          <div className="flex items-center gap-2.5">
            {feedback.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span>{feedback.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            aria-label={translate(lang, 'common.close')}
            className="apple-pressable rounded-full p-1 cursor-pointer hover:opacity-80"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Zones Card */}
      <section
        className="overflow-hidden rounded-[18px] border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
        >
          <div className="flex items-center gap-2.5">
            <h2 className="m-0 text-[17px] font-semibold tracking-[-0.015em]">
              {translate(lang, 'reverse.zonesTitle')} ({zones.length})
            </h2>
            {rzPolicy && (
              <span className="font-mono-tabular text-[13px] font-normal" style={{ color: 'var(--text-muted)' }}>
                v{rzPolicy.version}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            {canMutate && (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setBindError(null);
                    setBindOpen(true);
                  }}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-[13px] font-normal hover:opacity-85 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-primary)',
                  }}
                >
                  <FileUp className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'reverse.importBindBtn')}</span>
                </button>
                <button
                  type="button"
                  onClick={openNewZoneForm}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-[13px] font-normal hover:opacity-85 cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--accent)',
                    color: 'var(--accent)',
                  }}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'reverse.addZoneBtn')}</span>
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleSaveAllZones()}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>
                    {saving
                      ? translate(lang, 'policy.saving')
                      : translate(lang, 'policy.saveMarksPending')}
                  </span>
                </button>
              </>
            )}
          </div>
        </div>

        <div className="p-6 space-y-6">
          {formOpen && canMutate && (
            <form
              onSubmit={handleApplyZoneForm}
              className="rounded-[18px] border p-6 space-y-5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <div
                className="flex flex-wrap items-center justify-between gap-3 border-b pb-4"
                style={{ borderColor: 'var(--divider-soft)' }}
              >
                {editingIndex === null ? (
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setInputMode('cidr')}
                      className="apple-pressable rounded-full px-4 py-2 text-[13px] font-normal cursor-pointer"
                      style={{
                        backgroundColor: 'var(--bg-surface)',
                        color: 'var(--text-primary)',
                        borderStyle: 'solid',
                        borderWidth: inputMode === 'cidr' ? '2px' : '1px',
                        borderColor: inputMode === 'cidr' ? 'var(--accent-focus)' : 'var(--border)',
                      }}
                    >
                      {translate(lang, 'reverse.zoneModeCidr')}
                    </button>
                    <button
                      type="button"
                      onClick={() => setInputMode('direct')}
                      className="apple-pressable rounded-full px-4 py-2 text-[13px] font-normal cursor-pointer"
                      style={{
                        backgroundColor: 'var(--bg-surface)',
                        color: 'var(--text-primary)',
                        borderStyle: 'solid',
                        borderWidth: inputMode === 'direct' ? '2px' : '1px',
                        borderColor: inputMode === 'direct' ? 'var(--accent-focus)' : 'var(--border)',
                      }}
                    >
                      {translate(lang, 'reverse.zoneModeDirect')}
                    </button>
                  </div>
                ) : (
                  <span className="text-[15px] font-semibold font-mono-tabular">
                    {translate(lang, 'subnets.editBtn')}: {zoneName}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setFormOpen(false)}
                  aria-label={translate(lang, 'common.close')}
                  className="apple-pressable rounded-full p-1.5 cursor-pointer hover:opacity-80"
                  style={{ color: 'var(--text-muted)' }}
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {editingIndex === null && inputMode === 'cidr' ? (
                  <div className="md:col-span-2">
                    <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                      {translate(lang, 'reverse.cidrInput')}
                    </label>
                    <input
                      type="text"
                      value={cidrInput}
                      onChange={(e) => {
                        const val = e.target.value;
                        setCidrInput(val);
                        syncAutoPtrDefaultForTarget(val.includes(':'));
                      }}
                      placeholder="103.180.196.0/22 or 2001:db8:1::/48"
                      className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                  </div>
                ) : (
                  <div className="md:col-span-2">
                    <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                      {translate(lang, 'reverse.zoneName')}
                    </label>
                    <input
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
                      className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                  </div>
                )}

                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.ttl')}
                  </label>
                  <input
                    type="number"
                    min={1}
                    value={ttl}
                    onChange={(e) => setTtl(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
              </div>

              {/* SOA fields */}
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-2">
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaMname')}
                  </label>
                  <input
                    type="text"
                    value={soaMname}
                    onChange={(e) => setSoaMname(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaRname')}
                  </label>
                  <input
                    type="text"
                    value={soaRname}
                    onChange={(e) => setSoaRname(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaSerial')}
                  </label>
                  <input
                    type="number"
                    value={soaSerial}
                    onChange={(e) => setSoaSerial(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaRefresh')}
                  </label>
                  <input
                    type="number"
                    value={soaRefresh}
                    onChange={(e) => setSoaRefresh(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaRetry')}
                  </label>
                  <input
                    type="number"
                    value={soaRetry}
                    onChange={(e) => setSoaRetry(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaExpire')}
                  </label>
                  <input
                    type="number"
                    value={soaExpire}
                    onChange={(e) => setSoaExpire(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.soaMinimum')}
                  </label>
                  <input
                    type="number"
                    value={soaMinimum}
                    onChange={(e) => setSoaMinimum(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
              </div>

              {/* NS & Auto-PTR */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.nsRecords')}
                  </label>
                  <textarea
                    rows={2}
                    value={nsText}
                    onChange={(e) => setNsText(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.autoPtrTemplate')}
                  </label>
                  <input
                    type="text"
                    value={autoPtrTemplate}
                    onChange={(e) => setAutoPtrTemplate(e.target.value)}
                    placeholder="{a}-{b}-{c}-{d}.as149369.deka.net.id."
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                  <div className="mt-1.5 text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, 'reverse.autoPtrHint')}
                  </div>
                </div>
              </div>

              {/* Glue Records */}
              <div className="border-t pt-5 space-y-3" style={{ borderColor: 'var(--divider-soft)' }}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.glueTitle')}
                  </span>
                  <button
                    type="button"
                    onClick={() => setGlueDrafts((prev) => [...prev, { name: '', ipv4Text: '', ipv6Text: '' }])}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-[12px] font-normal cursor-pointer hover:opacity-85"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      borderColor: 'var(--border)',
                      color: 'var(--accent)',
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{translate(lang, 'reverse.addGlue')}</span>
                  </button>
                </div>
                {glueDrafts.map((g, gi) => (
                  <div key={gi} className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center">
                    <input
                      type="text"
                      value={g.name}
                      onChange={(e) =>
                        setGlueDrafts((prev) =>
                          prev.map((row, idx) => (idx === gi ? { ...row, name: e.target.value } : row)),
                        )
                      }
                      placeholder={translate(lang, 'reverse.glueName')}
                      className="md:col-span-4 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                    <input
                      type="text"
                      value={g.ipv4Text}
                      onChange={(e) =>
                        setGlueDrafts((prev) =>
                          prev.map((row, idx) => (idx === gi ? { ...row, ipv4Text: e.target.value } : row)),
                        )
                      }
                      placeholder={translate(lang, 'reverse.glueIpv4')}
                      className="md:col-span-3 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                    <input
                      type="text"
                      value={g.ipv6Text}
                      onChange={(e) =>
                        setGlueDrafts((prev) =>
                          prev.map((row, idx) => (idx === gi ? { ...row, ipv6Text: e.target.value } : row)),
                        )
                      }
                      placeholder={translate(lang, 'reverse.glueIpv6')}
                      className="md:col-span-4 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                    <div className="md:col-span-1 flex justify-end">
                      <button
                        type="button"
                        onClick={() => setGlueDrafts((prev) => prev.filter((_, idx) => idx !== gi))}
                        aria-label={translate(lang, 'common.delete')}
                        className="apple-pressable inline-flex items-center justify-center rounded-full border p-2 cursor-pointer hover:opacity-85"
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          borderColor: 'var(--border)',
                          color: 'var(--danger)',
                        }}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>

              {/* Per-IP PTR Overrides */}
              <div className="border-t pt-5 space-y-3" style={{ borderColor: 'var(--divider-soft)' }}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'reverse.overridesTitle')} ({overrideDrafts.length})
                  </span>
                  <button
                    type="button"
                    onClick={() => setOverrideDrafts((prev) => [...prev, { ip: '', target: '' }])}
                    className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-[12px] font-normal cursor-pointer hover:opacity-85"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      borderColor: 'var(--border)',
                      color: 'var(--accent)',
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{translate(lang, 'reverse.addOverride')}</span>
                  </button>
                </div>
                {overrideDrafts.map((ov, oi) => (
                  <div key={oi} className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center">
                    <input
                      type="text"
                      value={ov.ip}
                      onChange={(e) =>
                        setOverrideDrafts((prev) =>
                          prev.map((row, idx) => (idx === oi ? { ...row, ip: e.target.value } : row)),
                        )
                      }
                      placeholder={translate(lang, 'reverse.overrideIp')}
                      className="md:col-span-4 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                    <input
                      type="text"
                      value={ov.target}
                      onChange={(e) =>
                        setOverrideDrafts((prev) =>
                          prev.map((row, idx) => (idx === oi ? { ...row, target: e.target.value } : row)),
                        )
                      }
                      placeholder={translate(lang, 'reverse.overrideTarget')}
                      className="md:col-span-7 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                      style={inputStyle}
                    />
                    <div className="md:col-span-1 flex justify-end">
                      <button
                        type="button"
                        onClick={() => setOverrideDrafts((prev) => prev.filter((_, idx) => idx !== oi))}
                        aria-label={translate(lang, 'common.delete')}
                        className="apple-pressable inline-flex items-center justify-center rounded-full border p-2 cursor-pointer hover:opacity-85"
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          borderColor: 'var(--border)',
                          color: 'var(--danger)',
                        }}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>

              <div
                className="flex justify-end gap-2.5 border-t pt-5"
                style={{ borderColor: 'var(--divider-soft)' }}
              >
                <button
                  type="button"
                  onClick={() => setFormOpen(false)}
                  className="apple-pressable rounded-full border px-5 py-2 text-[14px] font-normal cursor-pointer hover:opacity-85"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {translate(lang, 'common.cancel')}
                </button>
                <button
                  type="submit"
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <CheckCircle2 className="h-4 w-4" />
                  <span>{translate(lang, 'common.save')}</span>
                </button>
              </div>
            </form>
          )}

          {/* Zones Table */}
          <div className="overflow-x-auto rounded-[18px] border" style={{ borderColor: 'var(--border)' }}>
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr
                  className="border-b text-[11px] uppercase tracking-[0.04em]"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--divider-soft)',
                    color: 'var(--text-muted)',
                  }}
                >
                  <th className="px-4 py-3 font-semibold">Zone</th>
                  <th className="px-4 py-3 font-semibold">TTL / Serial</th>
                  <th className="px-4 py-3 font-semibold">SOA MNAME / NS</th>
                  <th className="px-4 py-3 font-semibold">Auto-PTR Template</th>
                  <th className="px-4 py-3 font-semibold">Overrides</th>
                  {canMutate && <th className="px-4 py-3 text-right font-semibold">{translate(lang, 'common.actions')}</th>}
                </tr>
              </thead>
              <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                {zones.length === 0 ? (
                  <tr>
                    <td colSpan={canMutate ? 6 : 5} className="px-4 py-8 text-center text-[13px] font-normal" style={{ color: 'var(--text-muted)' }}>
                      {translate(lang, 'common.noData')}
                    </td>
                  </tr>
                ) : (
                  zones.map((z, idx) => (
                    <tr key={z.zone} style={{ borderColor: 'var(--divider-soft)' }}>
                      <td className="px-4 py-3.5 font-semibold">
                        <div>{z.zone}</div>
                        <StatusBadge variant="ok" className="mt-1.5 text-[10px]">
                          AA=1
                        </StatusBadge>
                      </td>
                      <td className="px-4 py-3.5 text-[12px] font-normal">
                        <div>TTL {z.ttl}s</div>
                        <div style={{ color: 'var(--text-muted)' }}>#{z.soa.serial}</div>
                      </td>
                      <td className="px-4 py-3.5 text-[12px] font-normal">
                        <div>{z.soa.mname}</div>
                        <div style={{ color: 'var(--text-muted)' }}>
                          NS: {(z.ns_records ?? []).join(', ') || '-'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-[12px] font-normal">{z.auto_ptr_template || '-'}</td>
                      <td className="px-4 py-3.5 text-[12px] font-normal">
                        {Object.keys(z.overrides ?? {}).length} PTR(s)
                      </td>
                      {canMutate && (
                        <td className="px-4 py-3.5 text-right space-x-2 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => openEditZoneForm(idx)}
                            className="apple-pressable rounded-full border px-3.5 py-1 text-[12px] font-normal cursor-pointer hover:opacity-85"
                            style={{
                              backgroundColor: 'var(--bg-surface)',
                              borderColor: 'var(--border)',
                              color: 'var(--accent)',
                            }}
                          >
                            {translate(lang, 'subnets.editBtn')}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              if (editingIndex === idx) {
                                setFormOpen(false);
                                resetForm();
                              } else if (editingIndex !== null && idx < editingIndex) {
                                setEditingIndex(editingIndex - 1);
                              }
                              setZones((prev) => prev.filter((_, i) => i !== idx));
                            }}
                            aria-label={translate(lang, 'common.delete')}
                            className="apple-pressable rounded-full border p-1.5 cursor-pointer hover:opacity-85"
                            style={{
                              backgroundColor: 'var(--bg-surface)',
                              borderColor: 'var(--border)',
                              color: 'var(--danger)',
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5 inline" />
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
      </section>

      {/* BIND9 Reverse Zone Importer Modal */}
      {bindOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4"
          onClick={() => setBindOpen(false)}
        >
          <div
            role="dialog"
            aria-label={translate(lang, 'reverse.bindModalTitle')}
            className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
            >
              <div className="flex items-center gap-2.5">
                <FileUp className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                <span className="text-[17px] font-semibold tracking-[-0.015em]">
                  {translate(lang, 'reverse.bindModalTitle')}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setBindOpen(false)}
                aria-label={translate(lang, 'common.close')}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5 text-[14px]">
              <p className="m-0 text-[13px] font-normal" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'reverse.bindHelp')}
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <label
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-[13px] font-normal cursor-pointer hover:opacity-85"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-primary)',
                  }}
                >
                  <Upload className="h-3.5 w-3.5" />
                  <span>{translate(lang, 'komdigi.bulkUploadFile')}</span>
                  <input
                    type="file"
                    accept=".zone,.db,.txt"
                    onChange={(e) => void handleBindFileUpload(e)}
                    className="hidden"
                  />
                </label>

                <input
                  type="text"
                  value={bindOriginHint}
                  onChange={(e) => setBindOriginHint(e.target.value)}
                  placeholder={translate(lang, 'reverse.bindOriginHint')}
                  className="flex-1 min-w-48 rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>

              <textarea
                rows={8}
                value={bindContent}
                onChange={(e) => setBindContent(e.target.value)}
                placeholder={translate(lang, 'reverse.bindPlaceholder')}
                className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                style={inputStyle}
              />

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={bindParsing}
                  onClick={() => void handleParseBind()}
                  className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                  style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                >
                  <span>
                    {bindParsing
                      ? translate(lang, 'reverse.bindParsing')
                      : translate(lang, 'reverse.bindParseBtn')}
                  </span>
                </button>
              </div>

              {bindError && (
                <div
                  className="rounded-[11px] border px-4 py-3 text-[13px] font-normal font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  {bindError}
                </div>
              )}

              {bindResult && (
                <div
                  className="rounded-[18px] border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono-tabular">
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        Zone
                      </div>
                      <div className="mt-1 text-[14px] font-semibold">{bindResult.zone.zone}</div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'reverse.bindImportedPtrs')}
                      </div>
                      <div className="mt-1 text-[14px] font-semibold" style={{ color: 'var(--ok)' }}>
                        {bindResult.imported_ptr_count}
                      </div>
                    </div>
                    <div
                      className="rounded-[11px] border p-3.5"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'reverse.bindOverrides')}
                      </div>
                      <div className="mt-1 text-[14px] font-semibold">{bindResult.override_count}</div>
                    </div>
                  </div>

                  <div className="text-[13px] font-normal font-mono-tabular space-y-1.5">
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>
                        {translate(lang, 'reverse.bindDetectedTemplate')}:{' '}
                      </span>
                      <span>{bindResult.detected_template || '-'}</span>
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>SOA: </span>
                      <span>
                        {bindResult.zone.soa.mname} / {bindResult.zone.soa.rname} (#{bindResult.zone.soa.serial})
                      </span>
                    </div>
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>NS: </span>
                      <span>{(bindResult.zone.ns_records ?? []).join(', ') || '-'}</span>
                    </div>
                  </div>

                  <div
                    className="flex justify-end border-t pt-4"
                    style={{ borderColor: 'var(--divider-soft)' }}
                  >
                    <button
                      type="button"
                      onClick={handleApplyBindResult}
                      className="apple-pressable inline-flex items-center gap-1.5 rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                      style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
                    >
                      <CheckCircle2 className="h-4 w-4" />
                      <span>{translate(lang, 'reverse.bindApplyBtn')}</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
