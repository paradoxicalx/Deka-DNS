import { useState, type FormEvent } from 'react';
import { Info, Lock, Moon, Shield, Sun, UserCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuthMeResponse } from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import type { Theme } from '../components/Shell';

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
      if (password.length < 8) {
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
      const loginRes = await api.authLogin({ username: trimmedUser, password });
      const me = await api.authMe().catch(() => ({
        user_id: loginRes.user.id,
        username: loginRes.user.username,
        role: loginRes.user.role,
      }));
      onAuthenticated(me);
    } catch (err) {
      if (err instanceof ApiError) {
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
      style={{
        backgroundColor: 'var(--bg-canvas)',
        color: 'var(--text-primary)',
      }}
    >
      {/* Minimal Frosted Top Bar */}
      <header
        className="apple-subnav sticky top-0 z-40 h-[52px] shrink-0 border-b"
        style={{ borderColor: 'var(--border)' }}
      >
        <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <span className="font-display text-[17px] font-semibold tracking-[-0.025em]" style={{ color: 'var(--text-primary)' }}>
              Deka-DNS
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div
              className="inline-flex items-center rounded-[8px] border p-0.5 text-[11.5px]"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
              role="group"
              aria-label="Language switcher"
            >
              {(['id', 'en'] as const).map((code) => {
                const active = lang === code;
                return (
                  <button
                    key={code}
                    type="button"
                    onClick={() => onLangChange(code)}
                    className="apple-pressable rounded-[6px] px-2 py-0.5 uppercase cursor-pointer"
                    style={{
                      backgroundColor: active ? 'var(--accent)' : 'transparent',
                      color: active ? 'var(--on-accent)' : 'var(--text-muted)',
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    {code}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={onThemeToggle}
              title={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              aria-label={translate(lang, theme === 'dark' ? 'shell.themeLight' : 'shell.themeDark')}
              className="apple-pressable inline-flex items-center justify-center rounded-[8px] border p-1.5 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-secondary)',
              }}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* Centered Canvas */}
      <main className="flex flex-1 flex-col items-center justify-center px-4 py-12">
        <div
          className="w-full max-w-md rounded-[18px] border p-8 sm:p-10"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border)',
          }}
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div
                className="inline-flex h-8 w-8 items-center justify-center rounded-[8px]"
                style={{
                  backgroundColor: needsSetup ? 'var(--warn-soft)' : 'var(--accent-soft)',
                  color: needsSetup ? 'var(--warn)' : 'var(--accent)',
                }}
              >
                {needsSetup ? <UserCheck className="h-4 w-4" /> : <Shield className="h-4 w-4" />}
              </div>
              <span
                className="text-[14px] font-normal tracking-[-0.016em]"
                style={{ color: 'var(--text-muted)' }}
              >
                {translate(lang, 'app.subtitle')}
              </span>
            </div>

            <HelpTip
              lang={lang}
              align="right"
              text={translate(lang, needsSetup ? 'auth.helpSetupTip' : 'auth.helpLoginTip')}
            />
          </div>

          <div className="mt-6">
            <h1 className="font-display m-0 text-[34px] font-semibold leading-[1.15] tracking-[-0.022em]">
              {translate(lang, needsSetup ? 'auth.setupTitle' : 'auth.loginTitle')}
            </h1>
            <p
              className="mt-2.5 mb-0 text-[16px] font-normal leading-[1.47] tracking-[-0.022em]"
              style={{ color: 'var(--text-secondary)' }}
            >
              {translate(lang, needsSetup ? 'auth.setupDesc' : 'auth.loginDesc')}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="mt-7 space-y-5">
            {infoMsg && (
              <div
                role="status"
                className="flex items-start gap-2.5 rounded-[11px] border px-4 py-3 text-[14px] font-normal leading-[1.43]"
                style={{
                  backgroundColor: 'var(--info-soft)',
                  borderColor: 'color-mix(in srgb, var(--info) 35%, transparent)',
                  color: 'var(--info)',
                }}
              >
                <Info className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{infoMsg}</span>
              </div>
            )}

            {errorMsg && (
              <div
                role="alert"
                className="rounded-[11px] border px-4 py-3 text-[14px] font-normal font-mono-tabular leading-[1.43]"
                style={{
                  backgroundColor: 'var(--danger-soft)',
                  borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                  color: 'var(--danger)',
                }}
              >
                {errorMsg}
              </div>
            )}

            <div className="space-y-4">
              <div>
                <label
                  htmlFor="auth-username"
                  className="mb-1.5 block text-[14px] font-semibold tracking-[-0.016em]"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  {translate(lang, 'auth.username')}
                </label>
                <input
                  id="auth-username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={translate(lang, 'auth.usernamePlaceholder')}
                  className="w-full rounded-[11px] border px-4 py-2.5 text-[15px] font-normal outline-none transition-colors"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--border-strong)',
                    color: 'var(--text-primary)',
                  }}
                />
              </div>

              <div>
                <label
                  htmlFor="auth-password"
                  className="mb-1.5 block text-[14px] font-semibold tracking-[-0.016em]"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  {translate(lang, 'auth.password')}
                </label>
                <input
                  id="auth-password"
                  type="password"
                  autoComplete={needsSetup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={translate(lang, 'auth.passwordPlaceholder')}
                  className="w-full rounded-[11px] border px-4 py-2.5 text-[15px] font-normal outline-none transition-colors"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--border-strong)',
                    color: 'var(--text-primary)',
                  }}
                />
              </div>

              {needsSetup && (
                <div>
                  <label
                    htmlFor="auth-confirm-password"
                    className="mb-1.5 block text-[14px] font-semibold tracking-[-0.016em]"
                    style={{ color: 'var(--text-secondary)' }}
                  >
                    {translate(lang, 'auth.confirmPassword')}
                  </label>
                  <input
                    id="auth-confirm-password"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder={translate(lang, 'auth.confirmPasswordPlaceholder')}
                    className="w-full rounded-[11px] border px-4 py-2.5 text-[15px] font-normal outline-none transition-colors"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--border-strong)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </div>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="apple-pressable flex w-full items-center justify-center gap-2 rounded-full px-6 py-3 text-[17px] font-normal tracking-[-0.022em] disabled:opacity-60 cursor-pointer"
              style={{
                backgroundColor: 'var(--accent)',
                color: 'var(--on-accent)',
              }}
            >
              <Lock className="h-4 w-4" />
              <span>
                {submitting
                  ? translate(lang, 'auth.submitting')
                  : translate(lang, needsSetup ? 'auth.createAdmin' : 'auth.signIn')}
              </span>
            </button>
          </form>
        </div>

        {/* Restrained Micro Footer */}
        <p
          className="mt-6 max-w-md px-2 text-center text-[12px] font-normal leading-[1.45] tracking-[-0.01em]"
          style={{ color: 'var(--text-muted)' }}
        >
          {translate(lang, 'auth.architectureNote')}
        </p>
      </main>
    </div>
  );
}
