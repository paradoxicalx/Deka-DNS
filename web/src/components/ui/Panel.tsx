import type { ReactNode } from 'react';

interface PanelProps {
  title?: ReactNode;
  /** One short line under the title: what this block shows. */
  description?: ReactNode;
  /** Right side of the header: filters, links, buttons. */
  actions?: ReactNode;
  /** Remove the body padding, for tables that run edge to edge. */
  flush?: boolean;
  children: ReactNode;
}

export function Panel({ title, description, actions, flush = false, children }: PanelProps) {
  const hasHeader = Boolean(title || description || actions);
  return (
    <section
      className="flex min-w-0 flex-col overflow-hidden rounded-card border"
      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
    >
      {hasHeader && (
        <div
          className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 border-b px-5 py-4"
          style={{ borderColor: 'var(--divider-soft)' }}
        >
          <div className="min-w-0 space-y-0.5">
            {title && <h2 className="m-0 text-lead font-semibold tracking-[-0.02em]">{title}</h2>}
            {description && (
              <p className="m-0 text-label" style={{ color: 'var(--text-muted)' }}>
                {description}
              </p>
            )}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={flush ? 'min-w-0 flex-1' : 'min-w-0 flex-1 p-5'}>{children}</div>
    </section>
  );
}
