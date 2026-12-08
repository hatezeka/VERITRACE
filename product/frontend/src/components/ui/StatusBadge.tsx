import type { ComponentType } from 'react';
import {
  CheckCircle2, XOctagon, FileQuestion, CloudOff, HelpCircle, Clock3, History, MinusCircle,
  AlertTriangle, ShieldAlert, Ban, PauseCircle, Archive, Info,
} from 'lucide-react';
import { cn } from './cn';
import { OUTCOME_META, parseOutcome, parseLifecycle, parseRisk, type Tone, type VerificationOutcome } from '../../domain/status';

type IconType = ComponentType<{ size?: number; 'aria-hidden'?: boolean | 'true'; className?: string }>;

export const TONE_CLASS: Record<Tone, string> = {
  verified: 'text-st-verified border-st-verified/50 bg-st-verified/10',
  invalid: 'text-st-invalid border-st-invalid/60 bg-st-invalid/10',
  missing: 'text-st-missing border-st-missing/55 bg-st-missing/10',
  unavailable: 'text-st-unavailable border-st-unavailable/55 bg-transparent state-unavailable',
  uncertain: 'text-st-uncertain border-st-uncertain/50 bg-st-uncertain/10',
  pending: 'text-st-pending border-st-pending/50 bg-st-pending/10',
  neutral: 'text-st-neutral border-line bg-surface-2',
  info: 'text-st-info border-st-info/50 bg-st-info/10',
};

const OUTCOME_ICON: Record<VerificationOutcome, IconType> = {
  VERIFIED: CheckCircle2,
  INVALID: XOctagon,
  MISSING: FileQuestion,
  UNAVAILABLE: CloudOff,
  INDETERMINATE: HelpCircle,
  PENDING: Clock3,
  STALE: History,
  NOT_APPLICABLE: MinusCircle,
};

function Pill({ tone, Icon, label, srPrefix, testValue, className }: { tone: Tone; Icon: IconType; label: string; srPrefix?: string; testValue: string; className?: string }) {
  return (
    <span
      data-status={testValue}
      className={cn('inline-flex max-w-full items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold whitespace-nowrap', TONE_CLASS[tone], className)}
    >
      <Icon aria-hidden="true" size={13} />
      {srPrefix && <span className="sr-only">{srPrefix}: </span>}
      <span>{label}</span>
    </span>
  );
}

export interface StatusBadgeProps {
  /** Untrusted status value. Unrecognised values render as "Unknown (unrecognised value)". */
  status: unknown;
  /** Screen-reader context, e.g. "Integrity". */
  context?: string;
  className?: string;
}

export function StatusBadge({ status, context, className }: StatusBadgeProps) {
  const parsed = parseOutcome(status);
  const meta = OUTCOME_META[parsed.outcome];
  const label = parsed.unrecognized ? `${meta.label} (unrecognised value)` : meta.label;
  return <Pill tone={meta.tone} Icon={OUTCOME_ICON[parsed.outcome]} label={label} srPrefix={context} testValue={parsed.outcome} className={className} />;
}

const RISK_TONE = { CRITICAL: 'invalid', HIGH: 'missing', MEDIUM: 'pending', LOW: 'neutral', UNASSESSED: 'unavailable' } as const;
/** Operational risk badge. Deliberately uses a different shape (square) from trust pills. */
export function RiskBadge({ risk }: { risk: unknown }) {
  const r = parseRisk(risk);
  return (
    <span data-risk={r} className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide', TONE_CLASS[RISK_TONE[r]])}>
      <ShieldAlert aria-hidden="true" size={12} />
      <span className="sr-only">Operational risk: </span>
      {r === 'UNASSESSED' ? 'Not assessed' : `${r.toLowerCase()} risk`}
    </span>
  );
}

const LIFE_META = {
  ACTIVE: { tone: 'verified', Icon: CheckCircle2, label: 'Active' },
  PENDING_APPROVAL: { tone: 'pending', Icon: Clock3, label: 'Pending approval' },
  SUSPENDED: { tone: 'missing', Icon: PauseCircle, label: 'Suspended' },
  RETIRED: { tone: 'neutral', Icon: Archive, label: 'Retired' },
  REVOKED: { tone: 'invalid', Icon: Ban, label: 'Revoked' },
  CONFLICT: { tone: 'uncertain', Icon: AlertTriangle, label: 'Conflict' },
  UNKNOWN: { tone: 'uncertain', Icon: HelpCircle, label: 'Unknown status' },
} as const satisfies Record<string, { tone: Tone; Icon: IconType; label: string }>;

/** Lifecycle status (asset/org/principal). This is not a verification outcome. */
export function LifecycleBadge({ status }: { status: unknown }) {
  const s = parseLifecycle(status);
  const m = LIFE_META[s];
  return <Pill tone={m.tone} Icon={m.Icon} label={m.label} srPrefix="Status" testValue={s} />;
}

export function SyntheticBadge({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 rounded border border-synthetic/70 px-1.5 py-px text-[10px] font-bold uppercase tracking-wider text-synthetic', className)}>
      <Info aria-hidden="true" size={11} />
      Synthetic
    </span>
  );
}
