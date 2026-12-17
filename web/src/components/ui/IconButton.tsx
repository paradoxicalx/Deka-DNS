import type { ButtonHTMLAttributes } from 'react';
import type { LucideIcon } from 'lucide-react';

interface IconButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className' | 'style' | 'children'> {
  icon: LucideIcon;
  /** Required: an icon alone has no accessible name. Also used as the tooltip. */
  label: string;
  /** "nav" is for the black global bar, "surface" for light/dark panels. */
  tone?: 'surface' | 'nav';
  spin?: boolean;
}

const TONE = {
  surface:
    'rounded-chip border border-[var(--border)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-hover)]',
  nav: 'rounded-full border border-transparent bg-[var(--nav-chip)] text-[var(--nav-ink)] hover:bg-[var(--nav-chip-hover)]',
} as const;

export function IconButton({ icon: Icon, label, tone = 'surface', spin = false, type = 'button', ...rest }: IconButtonProps) {
  const sizeClass = tone === 'nav' ? 'h-8 w-8' : 'h-9 w-9';
  return (
    <button
      {...rest}
      type={type}
      title={label}
      aria-label={label}
      className={`apple-pressable inline-flex ${sizeClass} shrink-0 cursor-pointer items-center justify-center disabled:cursor-not-allowed disabled:opacity-50 ${TONE[tone]}`}
    >
      <Icon className={`h-4 w-4 ${spin ? 'animate-spin' : ''}`} aria-hidden="true" />
    </button>
  );
}
