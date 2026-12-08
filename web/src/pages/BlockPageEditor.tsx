import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  RefreshCw,
  Save,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import { findAndParsePolicy, isValidIPv4, isValidIPv6 } from '../lib/policyHelpers';
import type {
  AuthMeResponse,
  BlockPageConfig,
  BlockPageHTTPSMode,
  ClusterOverview,
  ClusterPolicy,
  Peer,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { PendingSyncNotice } from '../components/PendingSyncNotice';
import { StatusBadge } from '../components/StatusBadge';

interface BlockPageEditorProps {
  lang: Lang;
  user: AuthMeResponse;
  overview: ClusterOverview | null;
  peers: Peer[];
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

const DEFAULT_BLOCKPAGE_CONFIG: BlockPageConfig = {
  enabled: true,
  brand_name: 'Deka Net / Deka-DNS',
  logo_url: '',
  title: 'Akses Situs Dibatasi / Website Blocked',
  regulation_text:
    'Sesuai dengan Peraturan Menteri Komunikasi dan Digital (Permenkomdigi No. 5 Tahun 2020) serta ketentuan peraturan perundang-undangan yang berlaku, akses menuju situs ini dibatasi.',
  message:
    'Situs yang Anda tuju termasuk dalam daftar pembatasan akses jaringan penyedia layanan internet.',
  helpdesk_whatsapp: '',
  helpdesk_email: '',
  helpdesk_website: '',
  custom_css: '',
  custom_html: '',
  https_mode: 'fast_close',
  default_block_ipv4: null,
  default_block_ipv6: null,
  block_ttl: 60,
};

const HTTPS_MODE_OPTIONS: Array<{
  value: BlockPageHTTPSMode;
  labelKey: 'blockpage.httpsDisabled' | 'blockpage.httpsFastClose' | 'blockpage.httpsLocalTls';
}> = [
  { value: 'disabled', labelKey: 'blockpage.httpsDisabled' },
  { value: 'fast_close', labelKey: 'blockpage.httpsFastClose' },
  { value: 'local_tls', labelKey: 'blockpage.httpsLocalTls' },
];

export function BlockPageEditor({
  lang,
  user,
  overview,
  peers,
  onNavigate,
  onRefreshCluster,
}: BlockPageEditorProps) {
  const canMutate = user.role !== 'viewer';

  const [policies, setPolicies] = useState<ClusterPolicy[]>([]);
  const [cfg, setCfg] = useState<BlockPageConfig>(DEFAULT_BLOCKPAGE_CONFIG);
  const [ipv4Text, setIpv4Text] = useState('');
  const [ipv6Text, setIpv6Text] = useState('');
  const [blockTtlText, setBlockTtlText] = useState('60');

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [justSavedKey, setJustSavedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Live preview state
  const [sampleDomain, setSampleDomain] = useState('contoh-terblokir.test');
  const [sampleClientIp, setSampleClientIp] = useState('10.10.10.25');
  const [previewHtml, setPreviewHtml] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const loadSeqRef = useRef(0);
  const previewSeqRef = useRef(0);

  const loadPolicies = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const list = await api.listPolicies();
      if (loadSeqRef.current !== seq) return;
      setPolicies(list);

      const bpParsed = findAndParsePolicy<Partial<BlockPageConfig>>(
        list,
        'blockpage_config',
        DEFAULT_BLOCKPAGE_CONFIG,
      );
      const merged: BlockPageConfig = {
        ...DEFAULT_BLOCKPAGE_CONFIG,
        ...bpParsed.value,
        https_mode:
          bpParsed.value.https_mode === 'disabled' ||
          bpParsed.value.https_mode === 'fast_close' ||
          bpParsed.value.https_mode === 'local_tls'
            ? bpParsed.value.https_mode
            : bpParsed.value.https_mode === ''
              ? 'disabled'
              : DEFAULT_BLOCKPAGE_CONFIG.https_mode,
      };
      setCfg(merged);
      setIpv4Text(merged.default_block_ipv4 ?? '');
      setIpv6Text(merged.default_block_ipv6 ?? '');
      setBlockTtlText(String(merged.block_ttl && merged.block_ttl > 0 ? merged.block_ttl : 60));
    } catch (err) {
      if (loadSeqRef.current !== seq) return;
      setLoadError(err instanceof Error ? err.message : 'Failed to load blockpage_config policy');
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const runPreview = useCallback(
    async (nextCfg: BlockPageConfig, domain: string, clientIp: string) => {
      if (!canMutate) return;
      const seq = ++previewSeqRef.current;
      setPreviewLoading(true);
      setPreviewError(null);
      try {
        const res = await api.blockPagePreview(nextCfg, domain, clientIp);
        if (previewSeqRef.current !== seq) return;
        setPreviewHtml(res.html);
      } catch (err) {
        if (previewSeqRef.current !== seq) return;
        setPreviewError(err instanceof Error ? err.message : 'Preview rendering failed');
      } finally {
        if (previewSeqRef.current === seq) {
          setPreviewLoading(false);
        }
      }
    },
    [canMutate],
  );

  useEffect(() => {
    if (!canMutate || loading) return;
    const timer = window.setTimeout(() => {
      void runPreview(cfg, sampleDomain, sampleClientIp);
    }, 350);
    return () => window.clearTimeout(timer);
  }, [canMutate, cfg, loading, runPreview, sampleClientIp, sampleDomain]);

  const bpPolicy = policies.find((p) => p.key === 'blockpage_config');

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!canMutate || saving) return;

    const v4 = ipv4Text.trim() || null;
    if (v4 && !isValidIPv4(v4)) {
      setFeedback({ kind: 'err', text: `Invalid Default Block Page IPv4 "${v4}".` });
      return;
    }
    const v6 = ipv6Text.trim() || null;
    if (v6 && !isValidIPv6(v6)) {
      setFeedback({ kind: 'err', text: `Invalid Default Block Page IPv6 "${v6}".` });
      return;
    }
    const ttlNum = Number(blockTtlText);
    if (!Number.isInteger(ttlNum) || ttlNum < 1 || ttlNum > 4294967295) {
      setFeedback({ kind: 'err', text: 'Block DNS Response TTL must be an integer between 1 and 4294967295.' });
      return;
    }

    const payload: BlockPageConfig = {
      ...cfg,
      default_block_ipv4: v4,
      default_block_ipv6: v6,
      block_ttl: ttlNum,
    };

    setSaving(true);
    setFeedback(null);
    try {
      if (previewError || payload.custom_html.trim() !== '') {
        try {
          const check = await api.blockPagePreview(payload, sampleDomain, sampleClientIp);
          setPreviewHtml(check.html);
          setPreviewError(null);
        } catch (previewErr) {
          const msg = previewErr instanceof Error ? previewErr.message : 'Invalid block page template';
          setPreviewError(msg);
          setFeedback({
            kind: 'err',
            text: `Fix block page configuration/template before saving: ${msg}`,
          });
          setSaving(false);
          return;
        }
      }

      const updated = await api.putPolicy('blockpage_config', payload);
      setPolicies((prev) => {
        const idx = prev.findIndex((p) => p.key === 'blockpage_config');
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = updated;
          return copy;
        }
        return [...prev, updated];
      });
      setCfg(payload);
      setJustSavedKey('blockpage_config');
      setFeedback({
        kind: 'ok',
        text: `${translate(lang, 'policy.savedPending')} (blockpage_config → v${updated.version})`,
      });
      await onRefreshCluster();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save blockpage_config',
      });
    } finally {
      setSaving(false);
    }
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
            <ShieldCheck className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'blockpage.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'blockpage.helpAntiLeak')} />
          </div>
          <p className="m-0 text-[14px] font-normal" style={{ color: 'var(--text-muted)' }}>
            {translate(lang, 'blockpage.helpAntiLeak')}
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

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Config Form */}
        <form
          onSubmit={(e) => void handleSave(e)}
          className="xl:col-span-6 overflow-hidden rounded-[18px] border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex items-center gap-2.5">
              <h2 className="m-0 text-[17px] font-semibold tracking-[-0.015em]">
                {translate(lang, 'blockpage.configTitle')}
              </h2>
              {bpPolicy && (
                <span className="font-mono-tabular text-[13px] font-normal" style={{ color: 'var(--text-muted)' }}>
                  v{bpPolicy.version}
                </span>
              )}
            </div>
            {canMutate && (
              <button
                type="submit"
                disabled={saving}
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
            )}
          </div>

          <div className="p-6 space-y-5">
            <label className="flex items-center gap-2.5 text-[14px] font-normal cursor-pointer">
              <input
                type="checkbox"
                disabled={!canMutate}
                checked={cfg.enabled}
                onChange={(e) => setCfg((p) => ({ ...p, enabled: e.target.checked }))}
                className="h-4 w-4 accent-[#0066cc] cursor-pointer"
              />
              <span>{translate(lang, 'blockpage.enabled')}</span>
            </label>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.brandName')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={cfg.brand_name}
                  onChange={(e) => setCfg((p) => ({ ...p, brand_name: e.target.value }))}
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px]"
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.logoUrl')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={cfg.logo_url}
                  onChange={(e) => setCfg((p) => ({ ...p, logo_url: e.target.value }))}
                  placeholder="https://isp.net.id/logo.png"
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>
            </div>

            <div>
              <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                {translate(lang, 'blockpage.pageTitle')}
              </label>
              <input
                type="text"
                disabled={!canMutate}
                value={cfg.title}
                onChange={(e) => setCfg((p) => ({ ...p, title: e.target.value }))}
                className="w-full rounded-[11px] border px-3.5 py-2 text-[14px]"
                style={inputStyle}
              />
            </div>

            <div>
              <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                {translate(lang, 'blockpage.message')}
              </label>
              <textarea
                rows={2}
                disabled={!canMutate}
                value={cfg.message}
                onChange={(e) => setCfg((p) => ({ ...p, message: e.target.value }))}
                className="w-full rounded-[11px] border px-3.5 py-2 text-[14px]"
                style={inputStyle}
              />
            </div>

            <div>
              <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                {translate(lang, 'blockpage.regulationText')}
              </label>
              <textarea
                rows={2}
                disabled={!canMutate}
                value={cfg.regulation_text}
                onChange={(e) => setCfg((p) => ({ ...p, regulation_text: e.target.value }))}
                className="w-full rounded-[11px] border px-3.5 py-2 text-[14px]"
                style={inputStyle}
              />
            </div>

            <div
              className="border-t pt-5 grid grid-cols-1 md:grid-cols-3 gap-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.whatsapp')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={cfg.helpdesk_whatsapp}
                  onChange={(e) => setCfg((p) => ({ ...p, helpdesk_whatsapp: e.target.value }))}
                  placeholder="+6281234567890"
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.email')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={cfg.helpdesk_email}
                  onChange={(e) => setCfg((p) => ({ ...p, helpdesk_email: e.target.value }))}
                  placeholder="noc@isp.net.id"
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.website')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={cfg.helpdesk_website}
                  onChange={(e) => setCfg((p) => ({ ...p, helpdesk_website: e.target.value }))}
                  placeholder="https://helpdesk.isp.net.id"
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>
            </div>

            <div className="border-t pt-5 space-y-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div>
                <label className="block mb-2 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.httpsMode')}
                </label>
                <div className="flex flex-wrap gap-2.5" role="radiogroup" aria-label={translate(lang, 'blockpage.httpsMode')}>
                  {HTTPS_MODE_OPTIONS.map((opt) => {
                    const selected = cfg.https_mode === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        disabled={!canMutate}
                        onClick={() => setCfg((p) => ({ ...p, https_mode: opt.value }))}
                        className="apple-pressable rounded-full px-4 py-2 text-[13px] font-normal font-mono-tabular disabled:opacity-50 cursor-pointer"
                        style={{
                          backgroundColor: 'var(--bg-surface-2)',
                          color: 'var(--text-primary)',
                          borderStyle: 'solid',
                          borderWidth: selected ? '2px' : '1px',
                          borderColor: selected ? 'var(--accent-focus)' : 'var(--border)',
                        }}
                      >
                        {translate(lang, opt.labelKey)}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'blockpage.defaultIpv4')}
                  </label>
                  <input
                    type="text"
                    disabled={!canMutate}
                    value={ipv4Text}
                    onChange={(e) => setIpv4Text(e.target.value)}
                    placeholder="103.180.196.10"
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'blockpage.defaultIpv6')}
                  </label>
                  <input
                    type="text"
                    disabled={!canMutate}
                    value={ipv6Text}
                    onChange={(e) => setIpv6Text(e.target.value)}
                    placeholder="(blank = anti-leak NODATA)"
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>

                <div>
                  <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                    {translate(lang, 'blockpage.blockTtl')}
                  </label>
                  <input
                    type="number"
                    min={1}
                    disabled={!canMutate}
                    value={blockTtlText}
                    onChange={(e) => setBlockTtlText(e.target.value)}
                    className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                    style={inputStyle}
                  />
                </div>
              </div>
            </div>

            <div className="border-t pt-5 space-y-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.customCss')}
                </label>
                <textarea
                  rows={4}
                  disabled={!canMutate}
                  value={cfg.custom_css}
                  onChange={(e) => setCfg((p) => ({ ...p, custom_css: e.target.value }))}
                  placeholder=".card { border-color: #0066cc; }"
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.customHtml')}
                </label>
                <textarea
                  rows={5}
                  disabled={!canMutate}
                  value={cfg.custom_html}
                  onChange={(e) => setCfg((p) => ({ ...p, custom_html: e.target.value }))}
                  placeholder="<!DOCTYPE html>..."
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
                <div className="mt-1.5 text-[12px] font-normal" style={{ color: 'var(--text-muted)' }}>
                  {translate(lang, 'blockpage.customHtmlHint')}
                </div>
              </div>
            </div>
          </div>
        </form>

        {/* Right: Sandboxed Live Preview */}
        <section
          className="xl:col-span-6 overflow-hidden rounded-[18px] border flex flex-col"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
          >
            <div className="flex flex-wrap items-center gap-2.5">
              <Eye className="h-4 w-4" style={{ color: 'var(--accent)' }} />
              <h2 className="m-0 text-[17px] font-semibold tracking-[-0.015em]">
                {translate(lang, 'blockpage.previewTitle')}
              </h2>
              <StatusBadge variant="info" className="text-[11px]">
                {translate(lang, 'blockpage.sandboxBadge')}
              </StatusBadge>
            </div>
            {canMutate && (
              <button
                type="button"
                disabled={previewLoading}
                onClick={() => void runPreview(cfg, sampleDomain, sampleClientIp)}
                className="apple-pressable inline-flex items-center gap-1.5 rounded-full border px-4 py-1.5 text-[13px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface-2)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${previewLoading ? 'animate-spin' : ''}`} />
                <span>{translate(lang, 'blockpage.refreshPreview')}</span>
              </button>
            )}
          </div>

          <div className="p-6 space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.sampleDomain')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={sampleDomain}
                  onChange={(e) => setSampleDomain(e.target.value)}
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="block mb-1.5 text-[12px] font-semibold" style={labelStyle}>
                  {translate(lang, 'blockpage.sampleClientIp')}
                </label>
                <input
                  type="text"
                  disabled={!canMutate}
                  value={sampleClientIp}
                  onChange={(e) => setSampleClientIp(e.target.value)}
                  className="w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular"
                  style={inputStyle}
                />
              </div>
            </div>

            {previewError && (
              <div
                className="rounded-[11px] border px-4 py-3 text-[13px] font-normal font-mono-tabular"
                style={{
                  backgroundColor: 'var(--danger-soft)',
                  borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                  color: 'var(--danger)',
                }}
              >
                {previewError}
              </div>
            )}

            {!canMutate ? (
              <div
                className="flex h-[540px] items-center justify-center rounded-[11px] border p-6 text-center text-[14px] font-normal"
                style={{
                  backgroundColor: 'var(--bg-inset)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-muted)',
                }}
              >
                {translate(lang, 'blockpage.viewerPreviewHint')}
              </div>
            ) : (
              <div
                className="overflow-hidden rounded-[11px] border"
                style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-inset)' }}
              >
                <iframe
                  title="Block Page Sandboxed Preview"
                  sandbox=""
                  srcDoc={previewHtml}
                  className="w-full h-[580px] border-0 block"
                />
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
