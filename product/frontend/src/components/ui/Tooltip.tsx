import { useEffect, useId, useState, type ReactNode } from 'react';
import { Info } from 'lucide-react';

export interface TooltipProps {
  /** Tooltip text; also exposed via aria-describedby. */
  content: ReactNode;
  /** Accessible name for the trigger button. */
  label: string;
  children?: ReactNode;
}

/**
 * Hover/focus tooltip on a dedicated button trigger (WCAG 1.4.13: dismissible with Escape,
 * hoverable, persistent while focused).
 */
export function Tooltip({ content, label, children }: TooltipProps) {
  const id = useId();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        type="button"
        aria-label={label}
        aria-describedby={open ? id : undefined}
        aria-expanded={open}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((o) => !o)}
        className="inline-flex items-center rounded p-0.5 text-ink-3 hover:text-ink-1"
      >
        {children ?? <Info aria-hidden="true" size={13} />}
      </button>
      {open && (
        <span
          id={id}
          role="tooltip"
          className="absolute bottom-full left-1/2 z-40 mb-1.5 w-64 -translate-x-1/2 rounded-md border border-line-strong bg-surface-3 px-2.5 py-1.5 text-xs font-normal normal-case tracking-normal text-ink-1 shadow-lg"
        >
          {content}
        </span>
      )}
    </span>
  );
}
