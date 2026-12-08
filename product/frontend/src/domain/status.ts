/**
 * Presentation-layer status vocabulary.
 *
 * These are DISPLAY states for the A01 prototype, derived from the typed outcomes named in
 * STATE_MACHINE_SPECIFICATION.md (SM-02: typed invalid/missing/unavailable/indeterminate
 * outcomes). They are NOT a final API contract (open decision OD-02 in the handoff).
 */
export const VERIFICATION_OUTCOMES = [
  'VERIFIED',
  'INVALID',
  'MISSING',
  'UNAVAILABLE',
  'INDETERMINATE',
  'PENDING',
  'STALE',
  'NOT_APPLICABLE',
] as const;
export type VerificationOutcome = (typeof VERIFICATION_OUTCOMES)[number];

export interface ParsedOutcome {
  outcome: VerificationOutcome;
  /** True when the raw input was not a recognised status and was coerced to INDETERMINATE. */
  unrecognized: boolean;
  /** Sanitised, length-bounded copy of the raw input for diagnostics (rendered as text only). */
  raw: string;
}

/**
 * Parse an untrusted status value. Anything unrecognised becomes INDETERMINATE (never success).
 * Matching is exact on the canonical upper-case token; near-misses such as "verified " or
 * "Verified" are deliberately NOT accepted as success.
 */
export function parseOutcome(input: unknown): ParsedOutcome {
  const raw = typeof input === 'string' ? input.slice(0, 64) : String(input ?? '').slice(0, 64);
  if (typeof input === 'string' && (VERIFICATION_OUTCOMES as readonly string[]).includes(input)) {
    return { outcome: input as VerificationOutcome, unrecognized: false, raw };
  }
  return { outcome: 'INDETERMINATE', unrecognized: true, raw };
}

/**
 * Severity precedence used when several checks contribute to one displayed summary.
 * A deterministic failure dominates everything; VERIFIED is the weakest claim and only
 * appears if every contributing required check is VERIFIED.
 */
const PRECEDENCE: Record<VerificationOutcome, number> = {
  INVALID: 0,
  MISSING: 1,
  UNAVAILABLE: 2,
  INDETERMINATE: 3,
  STALE: 4,
  PENDING: 5,
  VERIFIED: 6,
  NOT_APPLICABLE: 7,
};

export interface CheckInput {
  id: string;
  /** Deterministic checks (hash, signature, membership, chain) can never be overridden. */
  kind: 'DETERMINISTIC' | 'EXTERNAL' | 'MODEL_ASSISTED';
  status: unknown;
  required: boolean;
}

export interface SummaryResult {
  outcome: VerificationOutcome;
  reason: string;
  /** Count of required checks that were not VERIFIED. */
  blockingCount: number;
}

/**
 * Derive the displayed summary for a set of checks (noncompensating, CAP-21-01 principle).
 * - No required checks → INDETERMINATE (absence of checks is not success).
 * - Any required deterministic INVALID → INVALID regardless of anything else.
 * - Model-assisted checks never raise the summary; they may only lower it.
 */
export function summarizeChecks(checks: readonly CheckInput[]): SummaryResult {
  const required = checks.filter((c) => c.required);
  if (required.length === 0) {
    return { outcome: 'INDETERMINATE', reason: 'No required checks were supplied', blockingCount: 0 };
  }
  let worst: VerificationOutcome = 'VERIFIED';
  let blocking = 0;
  for (const c of required) {
    const { outcome } = parseOutcome(c.status);
    const effective: VerificationOutcome = outcome === 'NOT_APPLICABLE' && c.required ? 'INDETERMINATE' : outcome;
    if (effective !== 'VERIFIED') blocking += 1;
    if (PRECEDENCE[effective] < PRECEDENCE[worst]) worst = effective;
  }
  const deterministicInvalid = required.some((c) => c.kind === 'DETERMINISTIC' && parseOutcome(c.status).outcome === 'INVALID');
  if (deterministicInvalid) {
    return { outcome: 'INVALID', reason: 'A deterministic integrity check failed', blockingCount: blocking };
  }
  const reason = worst === 'VERIFIED' ? 'All required checks verified' : `${blocking} required check(s) not verified`;
  return { outcome: worst, reason, blockingCount: blocking };
}

/** Semantic metadata for each outcome. Text label + icon name always accompany colour. */
export const OUTCOME_META: Record<VerificationOutcome, { label: string; tone: Tone; description: string }> = {
  VERIFIED: { label: 'Verified', tone: 'verified', description: 'All required checks for this scope passed.' },
  INVALID: { label: 'Invalid', tone: 'invalid', description: 'A check failed. The item must not be treated as verified.' },
  MISSING: { label: 'Missing evidence', tone: 'missing', description: 'Required evidence was expected but is absent.' },
  UNAVAILABLE: { label: 'Unavailable', tone: 'unavailable', description: 'The source or dependency could not be reached; no conclusion is drawn.' },
  INDETERMINATE: { label: 'Unknown', tone: 'uncertain', description: 'The result could not be determined from available input.' },
  PENDING: { label: 'Pending', tone: 'pending', description: 'The check has not completed yet.' },
  STALE: { label: 'Stale', tone: 'uncertain', description: 'The last observation is older than its freshness window.' },
  NOT_APPLICABLE: { label: 'Not applicable', tone: 'neutral', description: 'This check does not apply to the selected scope.' },
};

export type Tone = 'verified' | 'invalid' | 'missing' | 'unavailable' | 'uncertain' | 'pending' | 'neutral' | 'info';

/** Operational risk is a separate axis from trust/verification (CAP-21-02). */
export const RISK_LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNASSESSED'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];
export function parseRisk(input: unknown): RiskLevel {
  return typeof input === 'string' && (RISK_LEVELS as readonly string[]).includes(input) ? (input as RiskLevel) : 'UNASSESSED';
}

/** Lifecycle status for entities (asset/org/user). Unknown values are surfaced, not hidden. */
export const LIFECYCLE = ['ACTIVE', 'PENDING_APPROVAL', 'SUSPENDED', 'RETIRED', 'REVOKED', 'CONFLICT', 'UNKNOWN'] as const;
export type Lifecycle = (typeof LIFECYCLE)[number];
export function parseLifecycle(input: unknown): Lifecycle {
  return typeof input === 'string' && (LIFECYCLE as readonly string[]).includes(input) ? (input as Lifecycle) : 'UNKNOWN';
}

/** Model confidence is clamped and labelled; it is informational and never a verification. */
export function parseConfidence(input: unknown): number | null {
  if (typeof input !== 'number' || !Number.isFinite(input)) return null;
  if (input < 0 || input > 1) return null;
  return input;
}
