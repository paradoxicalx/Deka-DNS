import { forwardRef, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';
import { ChevronDown } from 'lucide-react';
import type { Lang } from '../../lib/i18n';
import { HelpTip } from '../HelpTip';

interface FieldProps {
  label: string;
  htmlFor: string;
  hint?: string;
  error?: string;
  help?: string;
  lang?: Lang;
  children: ReactNode;
}

export function Field({ label, htmlFor, hint, error, help, lang = 'en', children }: FieldProps) {
  return (
    <div className="flex h-full flex-col">
      <div className="mb-1.5 flex items-start gap-1">
        <label htmlFor={htmlFor} className="block text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
          {label}
        </label>
        {help && <HelpTip lang={lang} text={help} title={label} size="sm" />}
      </div>
      <div className="mt-auto">{children}</div>
      {error ? (
        <p className="mt-1.5 mb-0 text-caption" style={{ color: 'var(--danger)' }}>
          {error}
        </p>
      ) : hint ? (
        <p className="mt-1.5 mb-0 text-caption" style={{ color: 'var(--text-muted)' }}>
          {hint}
        </p>
      ) : null}
    </div>
  );
}

interface CheckboxFieldProps {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  help?: string;
  lang?: Lang;
}

export function CheckboxField({ label, checked, onChange, disabled = false, help, lang = 'en' }: CheckboxFieldProps) {
  return (
    <div className="inline-flex items-center gap-1.5">
      <label className="inline-flex cursor-pointer select-none items-center gap-2 text-body">
        <input
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
          className="h-4 w-4 cursor-pointer accent-[var(--accent)] disabled:cursor-not-allowed"
        />
        <span>{label}</span>
      </label>
      {help && <HelpTip lang={lang} text={help} title={label} size="sm" />}
    </div>
  );
}

type TextInputProps = Omit<InputHTMLAttributes<HTMLInputElement>, 'className' | 'style'>;

export const TextInput = forwardRef<HTMLInputElement, TextInputProps>(function TextInput(props, ref) {
  return (
    <input
      {...props}
      ref={ref}
      className="h-10 w-full rounded-ctl border border-[var(--border-strong)] bg-[var(--bg-surface-2)] px-3.5 text-body text-[var(--text-primary)] placeholder:text-[var(--text-muted)] disabled:opacity-60"
    />
  );
});

type SelectProps = Omit<SelectHTMLAttributes<HTMLSelectElement>, 'className' | 'style'>;

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(props, ref) {
  return (
    <div className="relative w-full">
      <select
        {...props}
        ref={ref}
        className="h-10 w-full cursor-pointer appearance-none rounded-ctl border border-[var(--border-strong)] bg-[var(--bg-surface-2)] pl-3.5 pr-10 text-body text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-60"
      />
      <ChevronDown
        className="pointer-events-none absolute top-1/2 right-3.5 h-4 w-4 -translate-y-1/2"
        style={{ color: 'var(--text-muted)' }}
        aria-hidden="true"
      />
    </div>
  );
});

type TextAreaProps = Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, 'className' | 'style'>;

export const TextArea = forwardRef<HTMLTextAreaElement, TextAreaProps>(function TextArea(props, ref) {
  return (
    <textarea
      {...props}
      ref={ref}
      className="w-full rounded-ctl border border-[var(--border-strong)] bg-[var(--bg-surface-2)] px-3.5 py-2.5 font-mono-tabular text-label text-[var(--text-primary)] placeholder:text-[var(--text-muted)] disabled:opacity-60"
    />
  );
});
