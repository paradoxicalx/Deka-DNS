import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { RefreshCw, Save } from 'lucide-react';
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
import { Button } from '../components/ui/Button';
import { CheckboxField, Field, TextArea, TextInput } from '../components/ui/Field';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { Segmented } from '../components/ui/Segmented';
import { StatStrip } from '../components/ui/StatStrip';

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

  const saved: BlockPageConfig = {
    ...DEFAULT_BLOCKPAGE_CONFIG,
    ...findAndParsePolicy<Partial<BlockPageConfig>>(policies, 'blockpage_config', DEFAULT_BLOCKPAGE_CONFIG).value,
  };
  const httpsLabel = (mode: BlockPageHTTPSMode) => {
    const opt = HTTPS_MODE_OPTIONS.find((o) => o.value === mode);
    return opt ? translate(lang, opt.labelKey).split(' (')[0] : mode;
  };
  const notSet = translate(lang, 'blockpage.notSet');

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'blockpage.pageDesc')}
        actions={
          <>
            {!canMutate && <StatusBadge variant="neutral">{translate(lang, 'common.viewerReadOnly')}</StatusBadge>}
            <Button variant="secondary" icon={RefreshCw} loading={loading} onClick={() => void loadPolicies()}>
              {translate(lang, 'shell.refresh')}
            </Button>
          </>
        }
      />

      <Notice tone="info">{translate(lang, 'blockpage.helpAntiLeak')}</Notice>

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
            label: translate(lang, 'blockpage.statState'),
            value: translate(lang, saved.enabled ? 'blockpage.stateOn' : 'blockpage.stateOff'),
            tone: saved.enabled ? 'ok' : 'warn',
            sub: bpPolicy ? `blockpage_config v${bpPolicy.version}` : 'blockpage_config',
          },
          {
            label: translate(lang, 'blockpage.statHttps'),
            value: <span className="text-lead">{httpsLabel(saved.https_mode)}</span>,
            sub: ':443',
          },
          {
            label: translate(lang, 'blockpage.statIpv4'),
            value: <span className="font-mono-tabular text-lead">{saved.default_block_ipv4 || notSet}</span>,
            sub: translate(lang, 'blockpage.ipv4PerSubnet'),
          },
          {
            label: translate(lang, 'blockpage.statIpv6'),
            value: <span className="font-mono-tabular text-lead">{saved.default_block_ipv6 || notSet}</span>,
            tone: saved.default_block_ipv6 ? 'default' : 'ok',
            sub: saved.default_block_ipv6 ? undefined : translate(lang, 'blockpage.ipv6AntiLeak'),
          },
          {
            label: translate(lang, 'blockpage.statTtl'),
            value: saved.block_ttl && saved.block_ttl > 0 ? saved.block_ttl : 60,
            unit: translate(lang, 'blockpage.seconds'),
          },
        ]}
      />

      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        <form onSubmit={(e) => void handleSave(e)} className="xl:col-span-6">
          <Panel
            title={translate(lang, 'blockpage.configTitle')}
            description={bpPolicy ? <span className="font-mono-tabular">v{bpPolicy.version}</span> : undefined}
            actions={
              canMutate ? (
                <Button type="submit" size="sm" icon={Save} loading={saving}>
                  {saving ? translate(lang, 'policy.saving') : translate(lang, 'policy.saveMarksPending')}
                </Button>
              ) : undefined
            }
          >
            <div className="space-y-5">
              <CheckboxField
                label={translate(lang, 'blockpage.enabled')}
                checked={cfg.enabled}
                disabled={!canMutate}
                onChange={(checked) => setCfg((p) => ({ ...p, enabled: checked }))}
                lang={lang}
                help={translate(lang, 'help.bpEnabled')}
              />

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <Field label={translate(lang, 'blockpage.brandName')} htmlFor="bp-brand" lang={lang} help={translate(lang, 'help.bpBrandName')}>
                  <TextInput id="bp-brand" disabled={!canMutate} value={cfg.brand_name} onChange={(e) => setCfg((p) => ({ ...p, brand_name: e.target.value }))} />
                </Field>
                <Field label={translate(lang, 'blockpage.logoUrl')} htmlFor="bp-logo" lang={lang} help={translate(lang, 'help.bpLogoUrl')}>
                  <TextInput
                    id="bp-logo"
                    disabled={!canMutate}
                    value={cfg.logo_url}
                    onChange={(e) => setCfg((p) => ({ ...p, logo_url: e.target.value }))}
                    placeholder="https://isp.net.id/logo.png"
                  />
                </Field>
              </div>

              <Field label={translate(lang, 'blockpage.pageTitle')} htmlFor="bp-title" lang={lang} help={translate(lang, 'help.bpTitle')}>
                <TextInput id="bp-title" disabled={!canMutate} value={cfg.title} onChange={(e) => setCfg((p) => ({ ...p, title: e.target.value }))} />
              </Field>
              <Field label={translate(lang, 'blockpage.message')} htmlFor="bp-message" lang={lang} help={translate(lang, 'help.bpMessage')}>
                <TextArea id="bp-message" rows={2} disabled={!canMutate} value={cfg.message} onChange={(e) => setCfg((p) => ({ ...p, message: e.target.value }))} />
              </Field>
              <Field label={translate(lang, 'blockpage.regulationText')} htmlFor="bp-regulation" lang={lang} help={translate(lang, 'help.bpRegulation')}>
                <TextArea
                  id="bp-regulation"
                  rows={2}
                  disabled={!canMutate}
                  value={cfg.regulation_text}
                  onChange={(e) => setCfg((p) => ({ ...p, regulation_text: e.target.value }))}
                />
              </Field>

              <div className="grid grid-cols-1 gap-4 border-t pt-5 md:grid-cols-3" style={{ borderColor: 'var(--divider-soft)' }}>
                <Field label={translate(lang, 'blockpage.whatsapp')} htmlFor="bp-wa" lang={lang} help={translate(lang, 'help.bpWhatsapp')}>
                  <TextInput id="bp-wa" disabled={!canMutate} value={cfg.helpdesk_whatsapp} onChange={(e) => setCfg((p) => ({ ...p, helpdesk_whatsapp: e.target.value }))} placeholder="+6281234567890" />
                </Field>
                <Field label={translate(lang, 'blockpage.email')} htmlFor="bp-email" lang={lang} help={translate(lang, 'help.bpEmail')}>
                  <TextInput id="bp-email" disabled={!canMutate} value={cfg.helpdesk_email} onChange={(e) => setCfg((p) => ({ ...p, helpdesk_email: e.target.value }))} placeholder="noc@isp.net.id" />
                </Field>
                <Field label={translate(lang, 'blockpage.website')} htmlFor="bp-web" lang={lang} help={translate(lang, 'help.bpWebsite')}>
                  <TextInput id="bp-web" disabled={!canMutate} value={cfg.helpdesk_website} onChange={(e) => setCfg((p) => ({ ...p, helpdesk_website: e.target.value }))} placeholder="https://helpdesk.isp.net.id" />
                </Field>
              </div>

              <div className="space-y-4 border-t pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1 text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    <span>{translate(lang, 'blockpage.httpsMode')}</span>
                    <HelpTip lang={lang} text={translate(lang, 'help.bpHttpsMode')} title={translate(lang, 'blockpage.httpsMode')} size="sm" />
                  </div>
                  <Segmented
                    ariaLabel={translate(lang, 'blockpage.httpsMode')}
                    options={HTTPS_MODE_OPTIONS.map((o) => ({ value: o.value, label: translate(lang, o.labelKey).split(' (')[0] }))}
                    value={cfg.https_mode}
                    onChange={(mode) => {
                      if (canMutate) setCfg((p) => ({ ...p, https_mode: mode }));
                    }}
                  />
                  <div className="text-caption" style={{ color: 'var(--text-muted)' }}>
                    {translate(lang, HTTPS_MODE_OPTIONS.find((o) => o.value === cfg.https_mode)?.labelKey ?? 'blockpage.httpsFastClose')}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <Field label={translate(lang, 'blockpage.defaultIpv4')} htmlFor="bp-v4" lang={lang} help={translate(lang, 'help.bpDefaultIpv4')}>
                    <TextInput id="bp-v4" disabled={!canMutate} value={ipv4Text} onChange={(e) => setIpv4Text(e.target.value)} placeholder="103.180.196.10" />
                  </Field>
                  <Field label={translate(lang, 'blockpage.defaultIpv6')} htmlFor="bp-v6" lang={lang} help={translate(lang, 'help.bpDefaultIpv6')}>
                    <TextInput id="bp-v6" disabled={!canMutate} value={ipv6Text} onChange={(e) => setIpv6Text(e.target.value)} placeholder="(blank = anti-leak NODATA)" />
                  </Field>
                  <Field label={translate(lang, 'blockpage.blockTtl')} htmlFor="bp-ttl" lang={lang} help={translate(lang, 'help.bpBlockTtl')}>
                    <TextInput id="bp-ttl" type="number" min={1} disabled={!canMutate} value={blockTtlText} onChange={(e) => setBlockTtlText(e.target.value)} />
                  </Field>
                </div>
              </div>

              <div className="space-y-4 border-t pt-5" style={{ borderColor: 'var(--divider-soft)' }}>
                <Field label={translate(lang, 'blockpage.customCss')} htmlFor="bp-css" lang={lang} help={translate(lang, 'help.bpCustomCss')}>
                  <TextArea id="bp-css" rows={4} disabled={!canMutate} value={cfg.custom_css} onChange={(e) => setCfg((p) => ({ ...p, custom_css: e.target.value }))} placeholder=".card { border-color: #0066cc; }" />
                </Field>
                <Field label={translate(lang, 'blockpage.customHtml')} htmlFor="bp-html" hint={translate(lang, 'blockpage.customHtmlHint')} lang={lang} help={translate(lang, 'help.bpCustomHtml')}>
                  <TextArea id="bp-html" rows={5} disabled={!canMutate} value={cfg.custom_html} onChange={(e) => setCfg((p) => ({ ...p, custom_html: e.target.value }))} placeholder="<!DOCTYPE html>..." />
                </Field>
              </div>
            </div>
          </Panel>
        </form>

        <div className="xl:col-span-6">
          <Panel
            title={translate(lang, 'blockpage.previewTitle')}
            description={<StatusBadge variant="info">{translate(lang, 'blockpage.sandboxBadge')}</StatusBadge>}
            actions={
              canMutate ? (
                <Button variant="secondary" size="sm" icon={RefreshCw} loading={previewLoading} onClick={() => void runPreview(cfg, sampleDomain, sampleClientIp)}>
                  {translate(lang, 'blockpage.refreshPreview')}
                </Button>
              ) : undefined
            }
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field label={translate(lang, 'blockpage.sampleDomain')} htmlFor="bp-sample-domain" lang={lang} help={translate(lang, 'help.bpSampleDomain')}>
                  <TextInput id="bp-sample-domain" disabled={!canMutate} value={sampleDomain} onChange={(e) => setSampleDomain(e.target.value)} />
                </Field>
                <Field label={translate(lang, 'blockpage.sampleClientIp')} htmlFor="bp-sample-ip" lang={lang} help={translate(lang, 'help.bpSampleIp')}>
                  <TextInput id="bp-sample-ip" disabled={!canMutate} value={sampleClientIp} onChange={(e) => setSampleClientIp(e.target.value)} />
                </Field>
              </div>

              {previewError && (
                <Notice tone="danger">
                  <span className="font-mono-tabular">{previewError}</span>
                </Notice>
              )}

              {!canMutate ? (
                <div
                  className="flex h-[420px] items-center justify-center rounded-ctl border p-6 text-center text-body"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                >
                  {translate(lang, 'blockpage.viewerPreviewHint')}
                </div>
              ) : (
                <div className="overflow-hidden rounded-ctl border" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-inset)' }}>
                  <iframe title="Block Page Sandboxed Preview" sandbox="" srcDoc={previewHtml} className="block h-[580px] w-full border-0" />
                </div>
              )}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
