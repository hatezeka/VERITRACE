import { parseOutcome, VERIFICATION_OUTCOMES, type VerificationOutcome } from '../../domain/status';
import { StatusBadge } from '../ui/StatusBadge';

const BAR_COLOR: Record<VerificationOutcome, string> = {
  VERIFIED: 'var(--st-verified)',
  INVALID: 'var(--st-invalid)',
  MISSING: 'var(--st-missing)',
  UNAVAILABLE: 'var(--st-unavailable)',
  INDETERMINATE: 'var(--st-uncertain)',
  PENDING: 'var(--st-pending)',
  STALE: 'var(--st-uncertain)',
  NOT_APPLICABLE: 'var(--st-neutral)',
};

/**
 * Status distribution: a proportional bar (decorative) plus a labelled list carrying the values.
 * Unrecognised keys are counted under INDETERMINATE, never under VERIFIED.
 */
export function OutcomeBar({ counts, label }: { counts: Record<string, number>; label: string }) {
  const totals = new Map<VerificationOutcome, number>();
  for (const [k, v] of Object.entries(counts)) {
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) continue;
    const o = parseOutcome(k).outcome;
    totals.set(o, (totals.get(o) ?? 0) + v);
  }
  const entries = VERIFICATION_OUTCOMES.filter((o) => (totals.get(o) ?? 0) > 0).map((o) => [o, totals.get(o)!] as const);
  const sum = entries.reduce((a, [, v]) => a + v, 0);
  return (
    <div className="flex flex-col gap-2.5">
      <div aria-hidden="true" className="flex h-2.5 w-full gap-[2px] overflow-hidden rounded-full bg-surface-2">
        {entries.map(([o, v]) => (
          <span key={o} style={{ width: `${(v / sum) * 100}%`, background: BAR_COLOR[o] }} className="h-full first:rounded-l-full last:rounded-r-full" />
        ))}
      </div>
      <ul aria-label={label} className="grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {entries.map(([o, v]) => (
          <li key={o} className="flex items-center justify-between gap-2 text-xs">
            <StatusBadge status={o} />
            <span className="tabular-nums text-ink-1">
              {v}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
