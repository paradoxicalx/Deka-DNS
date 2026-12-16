import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { HelpCircle, X } from 'lucide-react';
import { translate, type Lang } from '../lib/i18n';

interface HelpTipProps {
  lang: Lang;
  text: string;
  title?: string;
  showLabel?: boolean;
  align?: 'left' | 'right';
  size?: 'sm' | 'md';
}

const POPOVER_WIDTH = 320;
const VIEWPORT_MARGIN = 12;

export function HelpTip({
  lang,
  text,
  title,
  showLabel = false,
  align = 'left',
  size = 'md',
}: HelpTipProps) {
  const [hovered, setHovered] = useState(false);
  const [pinned, setPinned] = useState(false);
  const open = hovered || pinned;

  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const closeTimerRef = useRef<number | null>(null);
  const popoverId = useId();
  const label = translate(lang, 'shell.helpToggle');

  const [pos, setPos] = useState<{ top: number; left: number; placement: 'bottom' | 'top' }>({
    top: 0,
    left: 0,
    placement: 'bottom',
  });

  const clearCloseTimer = useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  }, []);

  const scheduleClose = useCallback(() => {
    clearCloseTimer();
    closeTimerRef.current = window.setTimeout(() => {
      setHovered(false);
    }, 150);
  }, [clearCloseTimer]);

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const popHeight = popoverRef.current?.offsetHeight ?? 140;
    const width = Math.min(POPOVER_WIDTH, window.innerWidth - VIEWPORT_MARGIN * 2);

    let left = align === 'right' ? rect.right - width : rect.left;
    left = Math.max(VIEWPORT_MARGIN, Math.min(left, window.innerWidth - width - VIEWPORT_MARGIN));

    const spaceBelow = window.innerHeight - rect.bottom - VIEWPORT_MARGIN;
    const spaceAbove = rect.top - VIEWPORT_MARGIN;
    const placement: 'bottom' | 'top' = spaceBelow < popHeight + 8 && spaceAbove > spaceBelow ? 'top' : 'bottom';
    const top =
      placement === 'bottom'
        ? Math.min(rect.bottom + 8, window.innerHeight - popHeight - VIEWPORT_MARGIN)
        : Math.max(VIEWPORT_MARGIN, rect.top - popHeight - 8);

    setPos({ top, left, placement });
  }, [align]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, text, title, updatePosition]);

  useEffect(() => {
    if (!open) return;
    const onScrollOrResize = () => updatePosition();
    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setHovered(false);
        setPinned(false);
      }
    };
    const handlePointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        popoverRef.current?.contains(target)
      ) {
        return;
      }
      setHovered(false);
      setPinned(false);
    };

    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('resize', onScrollOrResize);
    document.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousedown', handlePointerDown);
    return () => {
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('resize', onScrollOrResize);
      document.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousedown', handlePointerDown);
    };
  }, [open, updatePosition]);

  useEffect(() => () => clearCloseTimer(), [clearCloseTimer]);

  const iconCls = size === 'sm' ? 'h-3.5 w-3.5 shrink-0' : 'h-3.5 w-3.5 shrink-0';

  return (
    <span
      className="relative inline-flex items-center align-middle"
      onMouseEnter={() => {
        clearCloseTimer();
        setHovered(true);
      }}
      onMouseLeave={scheduleClose}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        aria-label={title ? `${label}: ${title}` : label}
        onFocus={() => {
          clearCloseTimer();
          setHovered(true);
        }}
        onBlur={() => {
          if (!pinned) scheduleClose();
        }}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          clearCloseTimer();
          setPinned((prev) => {
            const next = !prev;
            if (!next) setHovered(false);
            return next;
          });
        }}
        className={`apple-pressable inline-flex items-center gap-1 rounded-full font-normal cursor-pointer normal-case ${
          size === 'sm' ? 'p-0.5 text-[11px]' : 'px-1.5 py-0.5 text-[12px]'
        }`}
        style={{
          color: open ? 'var(--accent)' : 'var(--text-muted)',
          backgroundColor: open ? 'var(--accent-soft)' : 'transparent',
        }}
      >
        <HelpCircle className={iconCls} />
        {showLabel && <span>{label}</span>}
      </button>

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={popoverRef}
            id={popoverId}
            role="dialog"
            aria-label={title ?? label}
            onMouseEnter={clearCloseTimer}
            onMouseLeave={scheduleClose}
            onClick={(e) => e.stopPropagation()}
            className="fixed z-[9999] w-80 max-w-[calc(100vw-24px)] rounded-[18px] border p-4 text-[13px] normal-case tracking-normal shadow-lg pointer-events-auto"
            style={{
              top: `${pos.top}px`,
              left: `${pos.left}px`,
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border)',
              color: 'var(--text-primary)',
            }}
          >
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="font-semibold text-[12px] tracking-[-0.01em]" style={{ color: 'var(--accent)' }}>
                {title ?? label}
              </span>
              {pinned && (
                <button
                  type="button"
                  onClick={() => {
                    setPinned(false);
                    setHovered(false);
                  }}
                  aria-label={translate(lang, 'common.close')}
                  className="apple-pressable rounded-full p-1 hover:opacity-80 cursor-pointer"
                  style={{ color: 'var(--text-muted)' }}
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <p className="m-0 whitespace-normal text-[13px] font-normal leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
              {text}
            </p>
          </div>,
          document.body,
        )}
    </span>
  );
}
