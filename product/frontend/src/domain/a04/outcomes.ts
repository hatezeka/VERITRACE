/**
 * Canonical machine-readable check outcomes (INDEPENDENT_VERIFIER_SPECIFICATION.md, "Deterministic
 * verification sequence" table). Reason codes are the Package C (C01/C03) LOCAL PROTOTYPE reason
 * vocabulary, reused by value so browser and reference results compare one-to-one. They are not a
 * product contract: P24 owns final reason codes, CLI invocation and exit codes (OD-K-1).
 */

export const CHECK_OUTCOMES = ['VALID', 'INVALID', 'UNTRUSTED', 'MISSING', 'UNAVAILABLE', 'INDETERMINATE', 'NOT_APPLICABLE'] as const;
export type CheckOutcome = (typeof CHECK_OUTCOMES)[number];

export const REASONS = [
  'MATCH', 'CONTENT_MISMATCH', 'SIZE_MISMATCH', 'INVALID_PROOF', 'INVALID_SIGNATURE', 'INVALID_REFERENCE', 'MISSING_EVIDENCE',
  'MISSING_REFERENCE', 'MALFORMED_REFERENCE', 'MALFORMED_INPUT', 'UNSUPPORTED_REPRESENTATION', 'CONTRACT_UNRESOLVED', 'BOUND_EXCEEDED',
  'UNSUPPORTED_FORMAT', 'UNTRUSTED_KEY', 'KEY_REVOKED', 'KEY_OUT_OF_SCOPE', 'TRUST_NOT_CONFIGURED', 'TRUST_TIME_AMBIGUOUS', 'UNTRUSTED_ROOT',
  'ROOT_MISMATCH', 'TREE_SIZE_MISMATCH', 'WRONG_CHAIN_IDENTITY', 'WRONG_CHAIN', 'WRONG_VERSION', 'CONFLICTING_EVIDENCE', 'EXTERNAL_UNAVAILABLE',
  'UNTRUSTED_OBSERVATION', 'LIVE_READ_NOT_PERFORMED', 'POLICY_NOT_APPLICABLE',
  // A04 browser additions (prototype only)
  'PLATFORM_UNSUPPORTED',
] as const;
export type Reason = (typeof REASONS)[number];

/** Where a value came from. Only BROWSER_COMPUTED results are actual local cryptographic computations. */
export const RESULT_BASIS = ['BROWSER_COMPUTED', 'TRUSTED_CONFIG_COMPARISON', 'FIXTURE_DECLARED', 'NOT_EVALUATED', 'POLICY'] as const;
export type ResultBasis = (typeof RESULT_BASIS)[number];

export interface Check {
  check: string;
  outcome: CheckOutcome;
  reason: Reason;
  detail: string;
  basis: ResultBasis;
  observed: Record<string, string | number | boolean | null>;
}

export const INTEGRITY_SCOPE_NOTE =
  'Cryptographic integrity relative to the supplied commitment only; does not establish factual accuracy, source authenticity, evidence completeness, signer trust or operational risk.';

export function mk(check: string, outcome: CheckOutcome, reason: Reason, detail: string, basis: ResultBasis, observed: Check['observed'] = {}): Check {
  if ((outcome === 'VALID') !== (reason === 'MATCH')) throw new Error('VALID requires reason MATCH and MATCH requires VALID');
  return { check, outcome, reason, detail, basis, observed };
}
