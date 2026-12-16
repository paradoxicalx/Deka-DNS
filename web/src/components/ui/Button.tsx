import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { Loader2, type LucideIcon } from 'lucide-react';

export type ButtonVariant = 'primary' | 'secondary' | 'quiet' | 'danger';
export type ButtonSize = 'sm' | 'md';

interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className' | 'style'> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: LucideIcon;
  loading?: boolean;
  fullWidth?: boolean;
  children?: ReactNode;
}

// primary / secondary / danger are pills (the "action" shape in DESIGN.md); quiet is the compact
// utility rectangle for toolbars and table rows.
const VARIANT: Record<ButtonVariant, string> = {
  primary:
    'rounded-full border border-transparent bg-[var(--accent)] text-[var(--on-accent)] hover:bg-[var(--accent-hover)]',
  secondary:
    'rounded-full border border-[var(--accent)] bg-transparent text-[var(--accent-text)] hover:bg-[var(--accent-soft)]',
  quiet:
    'rounded-chip border border-[var(--border)] bg-[var(--bg-surface-2)] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]',
  danger:
    'rounded-full border border-transparent bg-[var(--danger)] text-white hover:opacity-90',
};

const SIZE: Record<ButtonSize, string> = {
  sm: 'h-[30px] gap-1.5 px-3.5 text-label',
  md: 'h-[38px] gap-2 px-5 text-body',
};

export function Button({
  variant = 'primary',
  size = 'md',
  icon: Icon,
  loading = false,
  fullWidth = false,
  disabled,
  type = 'button',
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      {...rest}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={`apple-pressable inline-flex shrink-0 cursor-pointer items-center justify-center whitespace-nowrap font-normal disabled:cursor-not-allowed disabled:opacity-50 ${VARIANT[variant]} ${SIZE[size]} ${fullWidth ? 'w-full' : ''}`}
    >
      {loading ? (
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
      ) : Icon ? (
        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
      ) : null}
      {children}
    </button>
  );
}
