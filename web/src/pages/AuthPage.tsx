import { useState, type FormEvent } from 'react';
import { Info, Lock, Moon, Server, Shield, Sun, UserCheck } from 'lucide-react';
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
      className="flex min-h-screen flex-col items-center justify-center p-4"
      style={{
        backgroundColor: 'var(--bg-canvas)',
        color: 'var(--text-primary)',
        backgroundImage:
          'radial-gradient(circle at 50% 0%, rgba(6, 182, 212, 0.08), transparent 55%)',
      }}
    >
      {/* Top-right Lang & Theme controls */}
      <div className="fixed top-3 right-3 flex items-center gap-2">
        <div
          className="inline-flex items-center rounded border p-0.5 text-[11px] font-semibold font-mono-tabular"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
        >
          {(['id', 'en'] as const).map((code) => {
            const active = lang === code;
            return (
              <button
                key={code}
                type="button"
                onClick={() => onLangChange(code)}
                className="rounded px-2 py-0.5 uppercase transition-colors cursor-pointer"
                style={{
                  backgroundColor: active ? 'var(--accent)' : 'transparent',
                  color: active ? '#04111a' : 'var(--text-muted)',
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
          className="inline-flex items-center justify-center rounded border p-1.5 cursor-pointer"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border)',
            color: 'var(--text-secondary)',
          }}
        >
          {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
      </div>

      {/* Main Auth Card */}
      <div
        className="w-full max-w-md rounded border shadow-xl"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        {/* Header Bar */}
        <div
          className="flex items-center justify-between border-b px-4 py-3"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <span
              className="inline-flex items-center rounded px-2 py-0.5 text-xs font-bold font-mono-tabular"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              [Deka-DNS]
            </span>
            <span className="text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
              {translate(lang, 'app.subtitle')}
            </span>
          </div>
          <HelpTip
            lang={lang}
            align="right"
            text={translate(lang, needsSetup ? 'auth.helpSetupTip' : 'auth.helpLoginTip')}
          />
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          <div className="flex items-start gap-3">
            <div
              className="mt-0.5 rounded border p-2"
              style={{
                backgroundColor: needsSetup ? 'var(--warn-soft)' : 'var(--accent-soft)',
                borderColor: 'transparent',
                color: needsSetup ? 'var(--warn)' : 'var(--accent)',
              }}
            >
              {needsSetup ? <UserCheck className="h-5 w-5" /> : <Shield className="h-5 w-5" />}
            </div>
            <div>
              <h1 className="m-0 text-base font-bold">
                {translate(lang, needsSetup ? 'auth.setupTitle' : 'auth.loginTitle')}
              </h1>
              <p className="mt-0.5 mb-0 text-xs" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, needsSetup ? 'auth.setupDesc' : 'auth.loginDesc')}
              </p>
            </div>
          </div>

          {infoMsg && (
            <div
              role="status"
              className="flex items-start gap-2 rounded border px-3 py-2 text-xs"
              style={{
                backgroundColor: 'var(--info-soft)',
                borderColor: 'color-mix(in srgb, var(--info) 40%, transparent)',
                color: 'var(--info)',
              }}
            >
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{infoMsg}</span>
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="rounded border px-3 py-2 text-xs font-mono-tabular"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 40%, transparent)',
                color: 'var(--danger)',
              }}
            >
              {errorMsg}
            </div>
          )}

          <div className="space-y-3">
            <div>
              <label
                htmlFor="auth-username"
                className="mb-1 block text-xs font-semibold"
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
                className="w-full rounded border px-3 py-2 text-sm font-mono-tabular outline-none focus:ring-1"
                style={{
                  backgroundColor: 'var(--bg-inset)',
                  borderColor: 'var(--border-strong)',
                  color: 'var(--text-primary)',
                }}
              />
            </div>

            <div>
              <label
                htmlFor="auth-password"
                className="mb-1 block text-xs font-semibold"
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
                className="w-full rounded border px-3 py-2 text-sm font-mono-tabular outline-none focus:ring-1"
                style={{
                  backgroundColor: 'var(--bg-inset)',
                  borderColor: 'var(--border-strong)',
                  color: 'var(--text-primary)',
                }}
              />
            </div>

            {needsSetup && (
              <div>
                <label
                  htmlFor="auth-confirm-password"
                  className="mb-1 block text-xs font-semibold"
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
                  className="w-full rounded border px-3 py-2 text-sm font-mono-tabular outline-none focus:ring-1"
                  style={{
                    backgroundColor: 'var(--bg-inset)',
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
            className="flex w-full items-center justify-center gap-2 rounded px-4 py-2 text-sm font-semibold transition-opacity disabled:opacity-60 cursor-pointer"
            style={{
              backgroundColor: 'var(--accent)',
              color: '#04111a',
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

        <div
          className="flex items-start gap-2 border-t px-4 py-2.5 text-[11px]"
          style={{
            backgroundColor: 'var(--bg-surface-2)',
            borderColor: 'var(--border)',
            color: 'var(--text-muted)',
          }}
        >
          <Server className="mt-0.5 h-3.5 w-3.5 shrink-0" style={{ color: 'var(--ok)' }} />
          <span>{translate(lang, 'auth.architectureNote')}</span>
        </div>
      </div>
    </div>
  );
}
