import { useState, type FormEvent } from 'react';
import { Check, Copy, KeyRound, ShieldCheck, ShieldOff } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuthMeResponse, TOTPSetupResponse } from '../lib/types';
import { StatusBadge } from './StatusBadge';
import { Button } from './ui/Button';
import { Field, TextInput } from './ui/Field';
import { Modal } from './ui/Modal';
import { Notice } from './ui/Notice';
import { Segmented } from './ui/Segmented';

interface AccountSecurityModalProps {
  lang: Lang;
  user: AuthMeResponse;
  onClose: () => void;
  onUserRefresh: () => void;
}

export function AccountSecurityModal({ lang, user, onClose, onUserRefresh }: AccountSecurityModalProps) {
  const [tab, setTab] = useState<'password' | 'totp'>('password');

  // Password change state
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confPass, setConfPass] = useState('');
  const [passBusy, setPassBusy] = useState(false);
  const [passErr, setPassErr] = useState<string | null>(null);
  const [passMsg, setPassMsg] = useState<string | null>(null);

  // TOTP state
  const [totpEnabled, setTotpEnabled] = useState(Boolean(user.totp_enabled));
  const [setupData, setSetupData] = useState<TOTPSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [disablePass, setDisablePass] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpErr, setTotpErr] = useState<string | null>(null);
  const [totpMsg, setTotpMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPassErr(null);
    setPassMsg(null);
    if (!curPass || !newPass) {
      setPassErr(translate(lang, 'auth.errEmpty'));
      return;
    }
    if (newPass.length < 10) {
      setPassErr(translate(lang, 'auth.errPasswordLength'));
      return;
    }
    if (newPass !== confPass) {
      setPassErr(translate(lang, 'auth.errPasswordMismatch'));
      return;
    }
    setPassBusy(true);
    try {
      await api.authChangePassword(curPass, newPass);
      setCurPass('');
      setNewPass('');
      setConfPass('');
      setPassMsg(translate(lang, 'account.passUpdated'));
    } catch (err) {
      setPassErr(err instanceof Error ? err.message : 'Failed to change password');
    } finally {
      setPassBusy(false);
    }
  };

  const handleStartTOTPSetup = async () => {
    setTotpBusy(true);
    setTotpErr(null);
    setTotpMsg(null);
    try {
      const res = await api.authTOTPSetup();
      setSetupData(res);
      setTotpCode('');
    } catch (err) {
      setTotpErr(err instanceof Error ? err.message : 'Failed to initialize 2FA');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleEnableTOTP = async (e: FormEvent) => {
    e.preventDefault();
    if (!totpCode.trim()) return;
    setTotpBusy(true);
    setTotpErr(null);
    setTotpMsg(null);
    try {
      await api.authTOTPEnable(totpCode.trim());
      setTotpEnabled(true);
      setSetupData(null);
      setTotpCode('');
      setTotpMsg(translate(lang, 'account.totpEnabledMsg'));
      onUserRefresh();
    } catch (err) {
      setTotpErr(err instanceof Error ? err.message : 'Invalid TOTP code');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTOTP = async (e: FormEvent) => {
    e.preventDefault();
    if (!disablePass || !totpCode.trim()) return;
    setTotpBusy(true);
    setTotpErr(null);
    setTotpMsg(null);
    try {
      await api.authTOTPDisable(disablePass, totpCode.trim());
      setTotpEnabled(false);
      setDisablePass('');
      setTotpCode('');
      setTotpMsg(translate(lang, 'account.totpDisabledMsg'));
      onUserRefresh();
    } catch (err) {
      setTotpErr(err instanceof Error ? err.message : 'Failed to disable 2FA');
    } finally {
      setTotpBusy(false);
    }
  };

  return (
    <Modal
      size="md"
      title={`${translate(lang, 'account.title')} · ${user.username}`}
      closeLabel={translate(lang, 'common.close')}
      onClose={onClose}
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Segmented
            ariaLabel={translate(lang, 'account.title')}
            options={[
              { value: 'password', label: translate(lang, 'account.tabPassword') },
              { value: 'totp', label: translate(lang, 'account.tabTotp') },
            ]}
            value={tab}
            onChange={(v) => setTab(v as 'password' | 'totp')}
          />
          <StatusBadge variant={totpEnabled ? 'ok' : 'neutral'} dot>
            {totpEnabled ? '2FA ON' : '2FA OFF'}
          </StatusBadge>
        </div>

        {tab === 'password' && (
          <form onSubmit={handleChangePassword} className="space-y-4">
            {passErr && <Notice tone="danger">{passErr}</Notice>}
            {passMsg && <Notice tone="ok">{passMsg}</Notice>}
            <Field label={translate(lang, 'account.currentPassword')} htmlFor="acc-cur-pass" lang={lang}>
              <TextInput
                id="acc-cur-pass"
                type="password"
                autoComplete="current-password"
                value={curPass}
                onChange={(e) => setCurPass(e.target.value)}
              />
            </Field>
            <Field label={translate(lang, 'account.newPassword')} htmlFor="acc-new-pass" lang={lang} hint={translate(lang, 'auth.passwordHint')}>
              <TextInput
                id="acc-new-pass"
                type="password"
                autoComplete="new-password"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
              />
            </Field>
            <Field label={translate(lang, 'auth.confirmPassword')} htmlFor="acc-conf-pass" lang={lang}>
              <TextInput
                id="acc-conf-pass"
                type="password"
                autoComplete="new-password"
                value={confPass}
                onChange={(e) => setConfPass(e.target.value)}
              />
            </Field>
            <div className="flex justify-end">
              <Button type="submit" icon={KeyRound} loading={passBusy}>
                {translate(lang, 'account.savePassword')}
              </Button>
            </div>
          </form>
        )}

        {tab === 'totp' && (
          <div className="space-y-4">
            {totpErr && <Notice tone="danger">{totpErr}</Notice>}
            {totpMsg && <Notice tone="ok">{totpMsg}</Notice>}

            {!totpEnabled && !setupData && (
              <div className="space-y-3">
                <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'account.totpIntro')}
                </p>
                <Button icon={ShieldCheck} loading={totpBusy} onClick={() => void handleStartTOTPSetup()}>
                  {translate(lang, 'account.totpSetupBtn')}
                </Button>
              </div>
            )}

            {!totpEnabled && setupData && (
              <form onSubmit={handleEnableTOTP} className="space-y-4">
                <div className="rounded-ctl border p-3 text-label" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--text-muted)' }}>{translate(lang, 'account.totpSecret')}</span>
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={copied ? Check : Copy}
                      onClick={() => {
                        void navigator.clipboard?.writeText(setupData.secret);
                        setCopied(true);
                        window.setTimeout(() => setCopied(false), 1500);
                      }}
                    >
                      {translate(lang, copied ? 'settings.monCopied' : 'settings.monCopy')}
                    </Button>
                  </div>
                  <div className="mt-1 font-mono-tabular text-body font-semibold break-all">
                    {setupData.secret}
                  </div>
                  <div className="mt-2 font-mono-tabular text-micro break-all" style={{ color: 'var(--text-muted)' }}>
                    {setupData.otpauth_uri}
                  </div>
                </div>

                <Field label={translate(lang, 'account.totpCode')} htmlFor="acc-totp-code" lang={lang}>
                  <TextInput
                    id="acc-totp-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="123456"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                  />
                </Field>
                <div className="flex justify-end">
                  <Button type="submit" icon={ShieldCheck} loading={totpBusy} disabled={totpCode.trim().length !== 6}>
                    {translate(lang, 'account.totpEnableBtn')}
                  </Button>
                </div>
              </form>
            )}

            {totpEnabled && (
              <form onSubmit={handleDisableTOTP} className="space-y-4">
                <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'account.totpDisableDesc')}
                </p>
                <Field label={translate(lang, 'auth.password')} htmlFor="acc-dis-pass" lang={lang}>
                  <TextInput
                    id="acc-dis-pass"
                    type="password"
                    autoComplete="current-password"
                    value={disablePass}
                    onChange={(e) => setDisablePass(e.target.value)}
                  />
                </Field>
                <Field label={translate(lang, 'account.totpCode')} htmlFor="acc-dis-code" lang={lang}>
                  <TextInput
                    id="acc-dis-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="123456"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                  />
                </Field>
                <div className="flex justify-end">
                  <Button type="submit" variant="danger" icon={ShieldOff} loading={totpBusy} disabled={!disablePass || totpCode.trim().length !== 6}>
                    {translate(lang, 'account.totpDisableBtn')}
                  </Button>
                </div>
              </form>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
