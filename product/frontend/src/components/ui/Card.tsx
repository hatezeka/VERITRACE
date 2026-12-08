import { useId, type ReactNode } from 'react';
import { cn } from './cn';

export interface CardProps {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  /** Heading level for the title (keeps document outline valid). Default h2. */
  level?: 2 | 3;
  bodyClassName?: string;
}

/** Titled panel rendered as a labelled <section> landmark-like region. */
export function Card({ title, subtitle, actions, children, className, level = 2, bodyClassName }: CardProps) {
  const id = useId();
  const H = level === 2 ? 'h2' : 'h3';
  return (
    <section aria-labelledby={title ? id : undefined} className={cn('flex min-w-0 flex-col rounded-lg border border-line bg-surface-1', className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-2.5">
          <div className="min-w-0">
            {title && (
              <H id={id} className="text-[13px] font-semibold tracking-wide text-ink-1">
                {title}
              </H>
            )}
            {subtitle && <p className="text-xs text-ink-3">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
        </header>
      )}
      <div className={cn('min-w-0 flex-1 p-4', bodyClassName)}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="text-xs text-ink-3">{label}</span>
      <span className={cn('text-xl font-semibold tabular-nums text-ink-1', tone)}>{value}</span>
      {hint && <span className="text-xs text-ink-3">{hint}</span>}
    </div>
  );
}
