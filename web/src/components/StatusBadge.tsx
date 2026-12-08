import type { ReactNode } from 'react';

export type BadgeVariant = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

interface StatusBadgeProps {
  variant?: BadgeVariant;
  children: ReactNode;
  dot?: boolean;
  pulse?: boolean;
  className?: string;
}

const variantStyles: Record<BadgeVariant, { bg: string; fg: string; border: string }> = {
  ok: {
    bg: 'var(--ok-soft)',
    fg: 'var(--ok)',
    border: 'color-mix(in srgb, var(--ok) 24%, transparent)',
  },
  warn: {
    bg: 'var(--warn-soft)',
    fg: 'var(--warn)',
    border: 'color-mix(in srgb, var(--warn) 26%, transparent)',
  },
  danger: {
    bg: 'var(--danger-soft)',
    fg: 'var(--danger)',
    border: 'color-mix(in srgb, var(--danger) 26%, transparent)',
  },
  info: {
    bg: 'var(--accent-soft)',
    fg: 'var(--accent)',
    border: 'color-mix(in srgb, var(--accent) 24%, transparent)',
  },
  neutral: {
    bg: 'var(--bg-surface-2)',
    fg: 'var(--text-secondary)',
    border: 'var(--border)',
  },
};

export function variantForStatus(status: string): BadgeVariant {
  switch (status.toLowerCase()) {
    case 'online':
    case 'in_sync':
    case 'succeeded':
    case 'provisioned':
    case 'resolved':
    case 'ok':
      return 'ok';
    case 'pending_sync':
    case 'warning':
    case 'running':
    case 'rolled_back':
      return 'warn';
    case 'offline':
    case 'firing':
    case 'failed':
    case 'critical':
      return 'danger';
    case 'acked':
    case 'info':
      return 'info';
    default:
      return 'neutral';
  }
}

export function StatusBadge({
  variant = 'neutral',
  children,
  dot = false,
  pulse = false,
  className = '',
}: StatusBadgeProps) {
  const s = variantStyles[variant];
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-[11.5px] font-semibold leading-none font-mono-tabular ${className}`}
      style={{
        backgroundColor: s.bg,
        color: s.fg,
        borderColor: s.border,
      }}
    >
      {dot && (
        <span
          className={`h-1.5 w-1.5 rounded-full shrink-0 ${pulse ? 'animate-pulse' : ''}`}
          style={{ backgroundColor: s.fg }}
        />
      )}
      {children}
    </span>
  );
}
