import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle, type LucideIcon } from 'lucide-react';

export type NoticeTone = 'ok' | 'warn' | 'danger' | 'info';

interface NoticeProps {
  tone: NoticeTone;
  title?: string;
  children?: ReactNode;
  /** Right-aligned call to action, e.g. a Button. */
  action?: ReactNode;
  onDismiss?: () => void;
  dismissLabel?: string;
}

const ICON: Record<NoticeTone, LucideIcon> = {
  ok: CheckCircle2,
  warn: AlertTriangle,
  danger: XCircle,
  info: Info,
};

const COLOR: Record<NoticeTone, string> = {
  ok: 'var(--ok)',
  warn: 'var(--warn)',
  danger: 'var(--danger)',
  info: 'var(--accent-text)',
};

export function Notice({ tone, title, children, action, onDismiss, dismissLabel = 'Close' }: NoticeProps) {
  const Icon = ICON[tone];
  const color = COLOR[tone];
  return (
    <div
      role={tone === 'danger' || tone === 'warn' ? 'alert' : 'status'}
      className="flex items-start gap-3 rounded-ctl border px-4 py-3 text-body"
      style={{
        backgroundColor: `color-mix(in srgb, ${color} 7%, var(--bg-surface))`,
        borderColor: `color-mix(in srgb, ${color} 30%, transparent)`,
      }}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" style={{ color }} aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-0.5">
        {title && (
          <div className="font-semibold" style={{ color }}>
            {title}
          </div>
        )}
        {children && (
          <div className="break-words" style={{ color: 'var(--text-secondary)' }}>
            {children}
          </div>
        )}
      </div>
      {action}
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label={dismissLabel}
          title={dismissLabel}
          className="apple-pressable -mr-1 cursor-pointer rounded-full p-1"
          style={{ color: 'var(--text-muted)' }}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
