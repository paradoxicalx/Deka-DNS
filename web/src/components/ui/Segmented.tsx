interface SegmentedOption<T extends string> {
  value: T;
  label: string;
}

interface SegmentedProps<T extends string> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  tone?: 'surface' | 'nav';
}

const TRACK = {
  surface: 'border border-[var(--border)] bg-[var(--bg-surface)]',
  nav: 'border border-transparent bg-[var(--nav-chip)]',
} as const;

const ACTIVE = {
  surface: 'bg-[var(--accent)] text-[var(--on-accent)]',
  nav: 'bg-white text-black',
} as const;

const IDLE = {
  surface: 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
  nav: 'text-[var(--nav-muted)] hover:text-white',
} as const;

export function Segmented<T extends string>({ options, value, onChange, ariaLabel, tone = 'surface' }: SegmentedProps<T>) {
  const trackSize = tone === 'nav' ? 'h-8 p-0.5' : 'h-9 p-[3px]';
  const itemSize = tone === 'nav' ? 'h-[26px]' : 'h-[28px]';
  return (
    <div role="group" aria-label={ariaLabel} className={`inline-flex items-center rounded-full ${trackSize} ${TRACK[tone]}`}>
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={`apple-pressable ${itemSize} cursor-pointer rounded-full px-3 text-caption font-semibold ${active ? ACTIVE[tone] : IDLE[tone]}`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
