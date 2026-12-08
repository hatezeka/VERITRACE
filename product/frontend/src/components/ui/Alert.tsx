import type { ReactNode } from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { cn } from './cn';
import { TONE_CLASS } from './StatusBadge';

export type AlertTone = 'info' | 'warning' | 'error' | 'success';
const MAP = {
  info: { tone: 'info', Icon: Info },
  warning: { tone: 'missing', Icon: AlertTriangle },
  error: { tone: 'invalid', Icon: AlertOctagon },
  success: { tone: 'verified', Icon: CheckCircle2 },
} as const;

export interface AlertProps {
  tone?: AlertTone;
  title: string;
  children?: ReactNode;
  actions?: ReactNode;
  /** Use 'alert' only for urgent, newly appearing errors. Default 'status' or none. */
  live?: 'alert' | 'status' | 'off';
  className?: string;
}

export function Alert({ tone = 'info', title, children, actions, live = 'off', className }: AlertProps) {
  const { tone: t, Icon } = MAP[tone];
  return (
    <div role={live === 'off' ? undefined : live} className={cn('flex gap-2.5 rounded-lg border px-3 py-2.5', TONE_CLASS[t], className)}>
      <Icon aria-hidden="true" size={16} className="mt-0.5 shrink-0" />
      <div className="min-w-0 flex-1 text-ink-1">
        <p className="text-[13px] font-semibold">{title}</p>
        {children && <div className="mt-0.5 text-xs text-ink-2">{children}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-start gap-1.5">{actions}</div>}
    </div>
  );
}
