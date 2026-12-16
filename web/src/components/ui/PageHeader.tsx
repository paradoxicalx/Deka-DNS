import type { ReactNode } from 'react';

interface PageHeaderProps {
  /** One concrete sentence: what this page is for. The page title itself lives in the shell bar. */
  description: ReactNode;
  /** Small identifying detail, e.g. the cluster id. */
  meta?: ReactNode;
  /** Page-level actions; the primary one goes last. */
  actions?: ReactNode;
}

export function PageHeader({ description, meta, actions }: PageHeaderProps) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0 max-w-[68ch] space-y-1">
        {meta && (
          <div className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {meta}
          </div>
        )}
        <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
          {description}
        </p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
