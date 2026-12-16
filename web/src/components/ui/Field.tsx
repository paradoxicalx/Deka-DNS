import { forwardRef, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from 'react';

interface FieldProps {
  label: string;
  htmlFor: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}

export function Field({ label, htmlFor, hint, error, children }: FieldProps) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
        {label}
      </label>
      {children}
      {error ? (
        <p className="m-0 text-caption" style={{ color: 'var(--danger)' }}>
          {error}
        </p>
      ) : hint ? (
        <p className="m-0 text-caption" style={{ color: 'var(--text-muted)' }}>
          {hint}
        </p>
      ) : null}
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
    <select
      {...props}
      ref={ref}
      className="h-10 w-full cursor-pointer rounded-ctl border border-[var(--border-strong)] bg-[var(--bg-surface-2)] px-3 text-body text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-60"
    />
  );
});
