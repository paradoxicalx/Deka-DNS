import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Lock, Moon, Sun } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuthMeResponse } from '../lib/types';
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
  const [showPassword, setShowPassword] = useState(false);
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
      className="relative flex min-h-screen flex-col items-center justify-center px-4 py-10"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      <div className="absolute top-4 right-4 flex items-center gap-2">
        <Segmented
          ariaLabel={translate(lang, 'shell.langAria')}
          options={LANG_OPTIONS}
          value={lang}
          onChange={onLangChange}
        />
        <IconButton
          icon={theme === 'dark' ? Sun : Moon}
          label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
          onClick={onThemeToggle}
        />
      </div>

      <main className="w-full max-w-[360px]">
        <div
          className="rounded-card border p-7"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          <div className="text-center">
            <h1 className="m-0 font-display text-xl font-semibold tracking-[-0.025em]">
              Deka-DNS
            </h1>
            {needsSetup && (
              <p className="m-0 mt-1.5 text-caption" style={{ color: 'var(--text-muted)' }}>
                {translate(lang, 'auth.setupTitle')}
              </p>
            )}
          </div>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {infoMsg && <Notice tone="info">{infoMsg}</Notice>}
            {errorMsg && <Notice tone="danger">{errorMsg}</Notice>}

            <Field label={translate(lang, 'auth.username')} htmlFor="auth-username">
              <TextInput
                id="auth-username"
                type="text"
                autoComplete="username"
                autoFocus={!needsSetup && !totpRequired}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={translate(lang, 'auth.usernamePlaceholder')}
              />
            </Field>

            <Field
              label={translate(lang, 'auth.password')}
              htmlFor="auth-password"
            >
              <div className="relative">
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={needsSetup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={translate(lang, 'auth.passwordPlaceholder')}
                  className="h-9 w-full rounded-ctl border border-[var(--border-strong)] bg-[var(--bg-surface-2)] pl-3.5 pr-10 text-body text-[var(--text-primary)] placeholder:text-[var(--text-muted)] disabled:opacity-60"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute top-1/2 right-2.5 flex h-6 w-6 -translate-y-1/2 cursor-pointer items-center justify-center rounded text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
                </button>
              </div>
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
                  autoFocus
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                />
              </Field>
            )}

            <div className="pt-1">
              <Button type="submit" fullWidth icon={Lock} loading={submitting}>
                {submitting
                  ? translate(lang, 'auth.submitting')
                  : translate(lang, needsSetup ? 'auth.createAdmin' : 'auth.signIn')}
              </Button>
            </div>
          </form>
        </div>
      </main>
    </div>
  );
}
