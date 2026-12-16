import type { ReactNode } from 'react';
import type { Lang } from '../../lib/i18n';
import { HelpTip } from '../HelpTip';
import { EmptyState } from './EmptyState';

export interface Column<T> {
  key: string;
  header: ReactNode;
  help?: string;
  render: (row: T) => ReactNode;
  align?: 'left' | 'right';
  /** Monospace for addresses, ids and versions. */
  mono?: boolean;
  /** Allow the cell to wrap; cells never wrap by default so figures stay on one line. */
  wrap?: boolean;
}

interface DataTableProps<T> {
  columns: ReadonlyArray<Column<T>>;
  rows: ReadonlyArray<T>;
  rowKey: (row: T) => string;
  /** Screen-reader name for the table. */
  caption: string;
  lang?: Lang;
  loading?: boolean;
  loadingLabel?: string;
  empty?: { title: string; hint?: ReactNode; action?: ReactNode };
}

export function DataTable<T>({ columns, rows, rowKey, caption, lang = 'en', loading = false, loadingLabel, empty }: DataTableProps<T>) {
  if (!loading && rows.length === 0 && empty) {
    return <EmptyState title={empty.title} hint={empty.hint} action={empty.action} />;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-body">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr style={{ backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-muted)' }}>
            {columns.map((col) => (
              <th
                key={col.key}
                scope="col"
                className={`px-3 py-2.5 text-micro font-semibold uppercase tracking-[0.03em] whitespace-nowrap ${
                  col.align === 'right' ? 'text-right' : 'text-left'
                }`}
              >
                <span className={`inline-flex items-center gap-1 ${col.align === 'right' ? 'justify-end' : ''}`}>
                  <span>{col.header}</span>
                  {col.help && (
                    <HelpTip
                      lang={lang}
                      text={col.help}
                      title={typeof col.header === 'string' ? col.header : undefined}
                      align={col.align === 'right' ? 'right' : 'left'}
                      size="sm"
                    />
                  )}
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {loading && rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-4 py-8 text-center text-label" style={{ color: 'var(--text-muted)' }}>
                {loadingLabel ?? '…'}
              </td>
            </tr>
          ) : (
            rows.map((row) => (
              <tr
                key={rowKey(row)}
                className="border-t hover:bg-[var(--bg-surface-hover)]"
                style={{ borderColor: 'var(--divider-soft)' }}
              >
                {columns.map((col) => (
                  <td
                    key={col.key}
                    className={`px-3 py-3 ${col.align === 'right' ? 'text-right' : ''} ${col.wrap ? '' : 'whitespace-nowrap'} ${
                      col.mono ? 'font-mono-tabular text-label' : ''
                    }`}
                  >
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
