import { forwardRef, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';

interface FieldProps {
  label: string;
  htmlFor: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}

export function Field({ label, htmlFor, hint, error, children }: FieldProps) {
  return (
    <div className="flex h-full flex-col">
      <label htmlFor={htmlFor} className="mb-1.5 block text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
        {label}
      </label>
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
