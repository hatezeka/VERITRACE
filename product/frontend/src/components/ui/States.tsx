import type { ReactNode } from 'react';
import { CloudOff, Inbox, Lock, ServerCrash, PieChart, RefreshCw } from 'lucide-react';
import { cn } from './cn';
import { Button } from './Button';

/** Loading skeleton. The container announces busy state; bars are decorative. */
export function Skeleton({ lines = 3, label = 'Loading', className }: { lines?: number; label?: string; className?: string }) {
  return (
    <div role="status" aria-busy="true" aria-live="polite" className={cn('flex flex-col gap-2', className)} data-state="loading">
      <span className="sr-only">{label}…</span>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} aria-hidden="true" className="skeleton h-3.5 rounded" style={{ width: `${92 - ((i * 17) % 40)}%` }} />
      ))}
    </div>
  );
}

function Frame({ icon, title, children, actions, state, className }: { icon: ReactNode; title: string; children?: ReactNode; actions?: ReactNode; state: string; className?: string }) {
  return (
    <div data-state={state} className={cn('flex flex-col items-center gap-2 rounded-lg border border-line px-4 py-6 text-center', className)}>
      <div aria-hidden="true" className="text-ink-3">
        {icon}
      </div>
      <p className="text-sm font-semibold text-ink-1">{title}</p>
      {children && <div className="max-w-md text-xs text-ink-2">{children}</div>}
      {actions && <div className="mt-1 flex gap-2">{actions}</div>}
    </div>
  );
}

/** Empty: the query succeeded and returned nothing within the visible scope. */
export function EmptyState({ title = 'No results in the current scope', children, actions }: { title?: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <Frame state="empty" icon={<Inbox size={26} />} title={title} actions={actions}>
      {children}
    </Frame>
  );
}

/** Error: the query itself failed. Never presented as "no results". */
export function ErrorState({ title = 'This view could not be loaded', message, correlationId, onRetry }: { title?: string; message: string; correlationId?: string; onRetry?: () => void }) {
  return (
    <div role="alert">
      <Frame
        state="error"
        className="border-st-invalid/50"
        icon={<ServerCrash size={26} className="text-st-invalid" />}
        title={title}
        actions={onRetry && <Button size="sm" onClick={onRetry} icon={<RefreshCw aria-hidden="true" size={13} />}>Retry safe read</Button>}
      >
        <p>{message}</p>
        {correlationId && (
          <p className="mt-1">
            Correlation ID: <span className="mono select-all">{correlationId}</span>
          </p>
        )}
      </Frame>
    </div>
  );
}

/** Unavailable: a dependency could not be reached. No values, zeros or success are inferred. */
export function UnavailableState({ dependency, lastObserved, children, onRetry }: { dependency: string; lastObserved?: string | null; children?: ReactNode; onRetry?: () => void }) {
  return (
    <Frame
      state="unavailable"
      className="state-unavailable border-st-unavailable/60"
      icon={<CloudOff size={26} />}
      title={`${dependency} unavailable`}
      actions={onRetry && <Button size="sm" onClick={onRetry} icon={<RefreshCw aria-hidden="true" size={13} />}>Retry safe read</Button>}
    >
      <p>No result is shown and none is inferred while this dependency is unavailable.</p>
      <p className="mt-1">Last observed: {lastObserved ?? 'never observed in this session'}</p>
      {children}
    </Frame>
  );
}

/** Denied / not visible: sanitized; reveals no hidden identifiers or counts. */
export function DeniedState({ title = 'Not available in your current scope', children }: { title?: string; children?: ReactNode }) {
  return (
    <Frame state="denied" icon={<Lock size={26} />} title={title}>
      {children ?? <p>Your simulated role and tenant do not include this projection. No information about hidden records is displayed.</p>}
    </Frame>
  );
}

/** Partial result banner: some parts loaded, others did not. */
export function PartialNotice({ missingParts }: { missingParts: readonly string[] }) {
  return (
    <div data-state="partial" className="flex items-start gap-2 rounded-lg border border-st-missing/55 bg-st-missing/10 px-3 py-2 text-xs text-ink-1">
      <PieChart aria-hidden="true" size={15} className="mt-0.5 shrink-0 text-st-missing" />
      <p>
        <strong className="font-semibold">Partial result.</strong> The following parts did not load and are not represented as zero or empty:{' '}
        {missingParts.join(', ')}.
      </p>
    </div>
  );
}
