import { useEffect, useId, useRef, useState } from 'react';
import { HelpCircle, X } from 'lucide-react';
import { translate, type Lang } from '../lib/i18n';

interface HelpTipProps {
  lang: Lang;
  text: string;
  title?: string;
  showLabel?: boolean;
  align?: 'left' | 'right';
}

export function HelpTip({
  lang,
  text,
  title,
  showLabel = false,
  align = 'left',
}: HelpTipProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const popoverId = useId();
  const label = translate(lang, 'shell.helpToggle');

  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setOpen(false);
      }
    };
    const handlePointerDown = (ev: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousedown', handlePointerDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousedown', handlePointerDown);
    };
  }, [open]);

  return (
    <div ref={rootRef} className="relative inline-flex items-center">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        aria-label={label}
        title={label}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        className="apple-pressable inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[12px] font-normal cursor-pointer"
        style={{
          color: open ? 'var(--accent)' : 'var(--text-muted)',
          backgroundColor: open ? 'var(--accent-soft)' : 'transparent',
        }}
      >
        <HelpCircle className="h-3.5 w-3.5 shrink-0" />
        {showLabel && <span>{label}</span>}
      </button>

      {open && (
        <div
          id={popoverId}
          role="dialog"
          aria-label={title ?? label}
          onClick={(e) => e.stopPropagation()}
          className={`absolute top-full z-50 mt-2 w-80 rounded-[18px] border p-4 text-[13px] ${
            align === 'right' ? 'right-0' : 'left-0'
          }`}
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border)',
            color: 'var(--text-primary)',
          }}
        >
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="font-semibold text-[12px] tracking-[-0.01em]" style={{ color: 'var(--accent)' }}>
              {title ?? label}
            </span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label={translate(lang, 'common.close')}
              className="apple-pressable rounded-full p-1 hover:opacity-80 cursor-pointer"
              style={{ color: 'var(--text-muted)' }}
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="m-0 text-[13px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
            {text}
          </p>
        </div>
      )}
    </div>
  );
}
