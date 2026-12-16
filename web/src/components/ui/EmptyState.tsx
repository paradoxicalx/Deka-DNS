import type { ReactNode } from 'react';

interface EmptyStateProps {
  title: string;
  /** Say why it is empty and what to do, not just "no data". */
  hint?: ReactNode;
  action?: ReactNode;
}

export function EmptyState({ title, hint, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-10 text-center">
      <div className="text-body font-semibold">{title}</div>
      {hint && (
        <p className="m-0 max-w-[52ch] text-label" style={{ color: 'var(--text-muted)' }}>
          {hint}
        </p>
      )}
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}
