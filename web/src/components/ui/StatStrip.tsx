import type { ReactNode } from 'react';
import type { Lang } from '../../lib/i18n';
import { HelpTip } from '../HelpTip';

export type StatTone = 'default' | 'ok' | 'warn' | 'danger';

export interface StatItem {
  label: string;
  value: ReactNode;
  /** Unit or qualifier next to the value, e.g. "ms" or "L1". */
  unit?: ReactNode;
  /** Context line under the value. */
  sub?: ReactNode;
  tone?: StatTone;
  compact?: boolean;
  help?: string;
}

const TONE: Record<StatTone, string> = {
  default: 'var(--text-primary)',
  ok: 'var(--ok)',
  warn: 'var(--warn)',
  danger: 'var(--danger)',
};

/** One bordered block of figures separated by hairlines, instead of a card per number. */
export function StatStrip({ items, lang = 'en' }: { items: ReadonlyArray<StatItem>; lang?: Lang }) {
  return (
    <dl
      className="grid grid-cols-2 gap-px overflow-hidden rounded-card border xl:[grid-template-columns:repeat(var(--stat-cols),minmax(0,1fr))]"
      style={{ backgroundColor: 'var(--border)', borderColor: 'var(--border)', ['--stat-cols' as string]: items.length }}
    >
      {items.map((item, index) => (
        <div
          key={item.label}
          className={`min-w-0 space-y-1 p-4 sm:p-5 ${
            items.length % 2 === 1 && index === items.length - 1 ? 'col-span-2 xl:col-span-1' : ''
          }`}
          style={{ backgroundColor: 'var(--bg-surface)' }}
        >
          <dt className="flex items-center gap-1 text-label" style={{ color: 'var(--text-muted)' }}>
            <span>{item.label}</span>
            {item.help && <HelpTip lang={lang} text={item.help} title={item.label} size="sm" />}
          </dt>
          <dd className={`m-0 flex flex-wrap gap-x-2 ${item.compact ? 'min-h-[33px] items-center' : 'items-baseline'}`}>
            <span
              className={
                item.compact
                  ? 'block max-w-full truncate font-mono-tabular text-[15px] font-semibold leading-[1.35]'
                  : 'font-display text-[30px] font-semibold leading-[1.1] tracking-[-0.025em] tabular-nums'
              }
              style={{ color: TONE[item.tone ?? 'default'] }}
            >
              {item.value}
            </span>
            {item.unit && (
              <span className="text-label tabular-nums" style={{ color: 'var(--text-muted)' }}>
                {item.unit}
              </span>
            )}
          </dd>
          {item.sub && (
            <div className="text-caption tabular-nums" style={{ color: 'var(--text-secondary)' }}>
              {item.sub}
            </div>
          )}
        </div>
      ))}
    </dl>
  );
}
