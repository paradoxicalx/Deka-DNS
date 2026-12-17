import { useState, type FormEvent } from 'react';
import { Lock, Moon, Sun } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuthMeResponse } from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import type { Theme } from '../components/Shell';
import { Button } from '../components/ui/Button';
import { Field, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Notice } from '../components/ui/Notice';
import { Segmented } from '../components/ui/Segmented';

const LANG_OPTIONS = [
  { value: 'id', label: 'ID' },
  { value: 'en', label: 'EN' },
] as const;

interface AuthPageProps {
  needsSetup: boolean;
  lang: Lang;
  theme: Theme;
  onLangChange: (lang: Lang) => void;
  onThemeToggle: () => void;
  onSetupComplete: () => void;
  onAuthenticated: (me: AuthMeResponse) => void;
}

export function AuthPage({
  needsSetup,
  lang,
  theme,
  onLangChange,
  onThemeToggle,
  onSetupComplete,
  onAuthenticated,
}: AuthPageProps) {
  const [username, setUsername] = useState(needsSetup ? 'admin' : '');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [totpRequired, setTotpRequired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);

    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setErrorMsg(translate(lang, 'auth.errEmpty'));
      return;
    }

    if (needsSetup) {
      if ([...password].length < 10) {
        setErrorMsg(translate(lang, 'auth.errPasswordLength'));
        return;
      }
      if (password !== confirmPassword) {
        setErrorMsg(translate(lang, 'auth.errPasswordMismatch'));
        return;
      }
    }

    setSubmitting(true);
    try {
      if (needsSetup) {
        try {
          await api.authSetup({ username: trimmedUser, password });
          setConfirmPassword('');
          onSetupComplete();
        } catch (setupErr) {
          if (
            setupErr instanceof ApiError &&
            (setupErr.status === 409 || setupErr.code === 'ALREADY_INITIALIZED')
          ) {
            setConfirmPassword('');
            onSetupComplete();
            setInfoMsg(translate(lang, 'auth.setupAlreadyDone'));
            return;
          }
          throw setupErr;
        }
      }
      const loginRes = await api.authLogin({
        username: trimmedUser,
        password,
        totp_code: totpRequired || totpCode.trim() ? totpCode.trim() : undefined,
      });
      const me = await api.authMe().catch(() => ({
        user_id: loginRes.user.id,
        username: loginRes.user.username,
        role: loginRes.user.role,
        totp_enabled: loginRes.user.totp_enabled,
      }));
      onAuthenticated(me);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'TOTP_REQUIRED' || err.code === 'INVALID_TOTP') {
          setTotpRequired(true);
        }
        setErrorMsg(`${err.code}: ${err.message}`);
      } else if (err instanceof Error) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg('Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="flex min-h-screen flex-col"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      <header
        className="flex h-11 shrink-0 items-center justify-between gap-3 px-3 sm:px-5"
        style={{ backgroundColor: 'var(--nav-bg)', color: 'var(--nav-ink)' }}
      >
        <span className="font-display text-lead font-semibold tracking-[-0.025em] text-white">Deka-DNS</span>
        <div className="flex items-center gap-2">
          <Segmented
            tone="nav"
            ariaLabel={translate(lang, 'shell.langAria')}
            options={LANG_OPTIONS}
            value={lang}
            onChange={onLangChange}
          />
          <IconButton
            tone="nav"
            icon={theme === 'dark' ? Sun : Moon}
            label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
            onClick={onThemeToggle}
          />
        </div>
      </header>

      <main className="flex flex-1 flex-col items-center justify-center px-4 py-12">
        <div
          className="w-full max-w-md rounded-card border p-8 sm:p-10"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center justify-between gap-3">
            <span className="text-label" style={{ color: 'var(--text-muted)' }}>
              {translate(lang, 'app.subtitle')}
            </span>
            <HelpTip
              lang={lang}
              align="right"
              text={translate(lang, needsSetup ? 'auth.helpSetupTip' : 'auth.helpLoginTip')}
            />
          </div>

          <h1 className="m-0 mt-4 font-display text-display font-semibold tracking-[-0.022em]">
            {translate(lang, needsSetup ? 'auth.setupTitle' : 'auth.loginTitle')}
          </h1>
          <p className="m-0 mt-2 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, needsSetup ? 'auth.setupDesc' : 'auth.loginDesc')}
          </p>

          <form onSubmit={handleSubmit} className="mt-7 space-y-5">
            {infoMsg && <Notice tone="info">{infoMsg}</Notice>}
            {errorMsg && <Notice tone="danger">{errorMsg}</Notice>}

            <Field label={translate(lang, 'auth.username')} htmlFor="auth-username">
              <TextInput
                id="auth-username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={translate(lang, 'auth.usernamePlaceholder')}
              />
            </Field>

            <Field
              label={translate(lang, 'auth.password')}
              htmlFor="auth-password"
              hint={needsSetup ? translate(lang, 'auth.passwordHint') : undefined}
            >
              <TextInput
                id="auth-password"
                type="password"
                autoComplete={needsSetup ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={translate(lang, 'auth.passwordPlaceholder')}
              />
            </Field>

            {needsSetup && (
              <Field label={translate(lang, 'auth.confirmPassword')} htmlFor="auth-confirm-password">
                <TextInput
                  id="auth-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder={translate(lang, 'auth.confirmPasswordPlaceholder')}
                />
              </Field>
            )}

            {!needsSetup && totpRequired && (
              <Field label={translate(lang, 'account.totpCode')} htmlFor="auth-totp-code">
                <TextInput
                  id="auth-totp-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                />
              </Field>
            )}

            <Button type="submit" fullWidth icon={Lock} loading={submitting}>
              {submitting
                ? translate(lang, 'auth.submitting')
                : translate(lang, needsSetup ? 'auth.createAdmin' : 'auth.signIn')}
            </Button>
          </form>
        </div>

        <p className="mt-6 max-w-md px-2 text-center text-caption" style={{ color: 'var(--text-muted)' }}>
          {translate(lang, 'auth.architectureNote')}
        </p>
      </main>
    </div>
  );
}
