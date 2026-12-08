/**
 * A04 vocabularies (DASH-10 Independent Verification, DASH-11 Reports, DASH-12 Audit, DASH-16 System
 * Health). Canonical sources: INDEPENDENT_VERIFIER_SPECIFICATION.md (outcomes, composition),
 * STATE_MACHINE_SPECIFICATION.md SM-02, DOMAIN_ENTITY_CATALOG.json ENT-REPORT ("Draft, reviewed,
 * released, withdrawn, superseded"; type "product/audit/submission"), ENT-AUDIT (append-only; actor,
 * action, purpose, policy, correlation, evidence ref, time, outcome) and ENT-HEALTH
 * ("ok/degraded/unavailable/unknown; stale separately labelled").
 *
 * Every vocabulary below is display-only; unrecognised values render as "Unrecognised value" and are
 * never coerced to a success state.
 */
import type { Tone } from './status';
import type { Vocab, VocabMeta } from './forensics';

function vocab<K extends string>(meta: Record<K, VocabMeta>): Vocab<K> {
  return { values: Object.keys(meta) as K[], meta };
}
const m = (label: string, tone: Tone, description: string): VocabMeta => ({ label, tone, description });

/** Where a displayed value came from (A04-wide; directive: actual / fixture / simulated / unconfigured / unavailable / pending). */
export const A04_BASIS = vocab({
  BROWSER_COMPUTED: m('Actual computation (this browser)', 'info', 'Computed now in this browser with WebCrypto over the exact supplied bytes.'),
  TRUSTED_CONFIG_COMPARISON: m('Compared with selected trust configuration', 'info', 'Compared with the independently selected synthetic trust configuration, never with package-supplied values.'),
  POLICY: m('Policy decision', 'neutral', 'Determined by the selected verification policy (applicability, bounds or unsupported input). No cryptographic claim.'),
  NOT_EVALUATED: m('Not evaluated', 'pending', 'This check was not computed in this runtime (unsupported platform or no external reader).'),
  FIXTURE_DECLARED: m('Fixture-declared', 'neutral', 'Synthetic fixture value. No computation or observation was performed.'),
  SIMULATED: m('Simulated', 'neutral', 'Simulated in the prototype; no side effect occurred.'),
  NOT_CONFIGURED: m('Not configured', 'unavailable', 'No genuine integration or production configuration exists in this prototype.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The source could not be read; nothing is inferred.'),
  PENDING: m('Pending', 'pending', 'Awaiting an operation that has not completed.'),
});
export type A04Basis = (typeof A04_BASIS.values)[number];

export const DISPOSITION = vocab({
  VERIFIED_IN_DECLARED_SCOPE: m('Verified in declared scope', 'verified', 'Every required applicable check is VALID under the selected policy and trust configuration. Valid only for that scope.'),
  FAILED_INVALID: m('Failed — invalid', 'invalid', 'At least one required check is INVALID.'),
  FAILED_UNTRUSTED: m('Failed — untrusted', 'invalid', 'At least one required check is UNTRUSTED (no required check is INVALID).'),
  UNRESOLVED: m('Unresolved', 'uncertain', 'At least one required applicable check is MISSING, UNAVAILABLE or INDETERMINATE.'),
  INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK: m('Indeterminate — no applicable required check', 'uncertain', 'No required check was applicable.'),
  FAILED_INPUT: m('Failed — unreadable input', 'invalid', 'The input is not a readable prototype package; no check ran.'),
});

export const RUN_STATE = vocab({
  CREATED: m('Created', 'pending', 'SM-02: run created.'),
  LOCAL_CHECKED: m('Local checks recorded', 'info', 'SM-02: local checks recorded.'),
  EXTERNAL_PENDING: m('External pending', 'pending', 'SM-02: external comparison pending.'),
  COMPLETED: m('Completed', 'neutral', 'SM-02: all checks recorded. Completion is not success; read the disposition.'),
  FAILED: m('Failed', 'invalid', 'SM-02: the run failed (unreadable input).'),
  ABORTED: m('Aborted', 'unavailable', 'SM-02: aborted.'),
});

/** ENT-REPORT lifecycle (canonical: Draft, reviewed, released, withdrawn, superseded). */
export const REPORT_STATE = vocab({
  DRAFT: m('Draft', 'pending', 'Unpublished draft. Visible only to its preparers, reviewers and approvers.'),
  REVIEWED: m('Reviewed', 'info', 'Review decision recorded; not yet released.'),
  RELEASED: m('Released', 'neutral', 'Released under reviewed scope (synthetic). Not signed or certified.'),
  WITHDRAWN: m('Withdrawn', 'invalid', 'Withdrawn; retained for history with its reason.'),
  SUPERSEDED: m('Superseded', 'unavailable', 'Replaced by a later version; retained for history.'),
});
export type ReportState = (typeof REPORT_STATE.values)[number];

/**
 * PROTOTYPE report categories (directive A04). The canonical catalogue defines only report TYPE
 * "product/audit/submission" (ENT-REPORT); no canonical category list exists, so these are labelled
 * prototype groupings mapped to a canonical type (OD-A04-06), not approved report types.
 */
export const REPORT_CATEGORY = vocab({
  INCIDENT_ANALYSIS: m('Incident analysis', 'neutral', 'Prototype category → canonical type "product".'),
  FORENSICS: m('Forensics', 'neutral', 'Prototype category → canonical type "product".'),
  EVIDENCE_VERIFICATION: m('Evidence verification', 'neutral', 'Prototype category → canonical type "audit".'),
  CUSTODY: m('Custody', 'neutral', 'Prototype category → canonical type "audit".'),
  MISSING_EVIDENCE: m('Missing evidence', 'neutral', 'Prototype category → canonical type "product".'),
  THREAT_INTELLIGENCE: m('Threat intelligence', 'neutral', 'Prototype category → canonical type "product".'),
  SYSTEM_HEALTH: m('System health', 'neutral', 'Prototype category → canonical type "audit".'),
});
export type ReportCategory = (typeof REPORT_CATEGORY.values)[number];
export const CATEGORY_TYPE: Record<ReportCategory, 'product' | 'audit'> = {
  INCIDENT_ANALYSIS: 'product', FORENSICS: 'product', EVIDENCE_VERIFICATION: 'audit', CUSTODY: 'audit', MISSING_EVIDENCE: 'product', THREAT_INTELLIGENCE: 'product', SYSTEM_HEALTH: 'audit',
};

/** How an audit record came to exist. "Verified integrity" is a separate, computed column. */
export const AUDIT_OUTCOME = vocab({
  RECORDED: m('Recorded', 'neutral', 'The action was recorded as performed (synthetic record).'),
  ATTEMPTED: m('Attempted', 'uncertain', 'The action was attempted and did not complete (for example held by policy).'),
  DENIED: m('Denied', 'invalid', 'The request was refused; no protected content was disclosed.'),
  FAILED: m('Failed', 'invalid', 'The operation failed; no effect is claimed.'),
  SIMULATED: m('Simulated', 'pending', 'A prototype simulation; nothing was executed.'),
});

export const AUDIT_INTEGRITY = vocab({
  CONTINUOUS_AGAINST_CHECKPOINT: m('Continuous (matches synthetic checkpoint)', 'verified', 'Every delivered entry recomputes and the head equals the synthetic checkpoint. Local, scoped result; not tamper-proof.'),
  CONTINUOUS_NO_CHECKPOINT: m('Internally continuous (no checkpoint)', 'missing', 'Links recompute, but without a trusted checkpoint truncation cannot be excluded.'),
  GAP: m('Missing entries', 'missing', 'Sequence positions are absent from the delivered segment.'),
  DUPLICATE: m('Duplicate delivery', 'uncertain', 'An identical record was delivered more than once.'),
  CONFLICT: m('Conflicting records', 'uncertain', 'Different records claim the same position; none is selected.'),
  INVALID_CHAIN: m('Invalid chain', 'invalid', 'A recomputed digest or link differs from the recorded reference.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The segment could not be retrieved; unavailability does not establish tampering.'),
  PARTIAL_PROJECTION: m('Partial projection', 'uncertain', 'Some entries are outside this role’s projection; the chain is not fully recomputable here.'),
});

/** ENT-HEALTH reported status (canonical: ok / degraded / unavailable / unknown). */
export const HEALTH_STATUS = vocab({
  OK: m('Healthy (reported)', 'verified', 'Fresh synthetic telemetry reports the component as ok. Component health is not proof or authorization.'),
  DEGRADED: m('Degraded', 'uncertain', 'Fresh synthetic telemetry reports reduced capability.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'Fresh synthetic telemetry reports the component as unavailable.'),
  UNKNOWN: m('Unknown', 'uncertain', 'No usable observation. Never shown as healthy.'),
});
/** Effective display state: reported status, or one of the separately labelled overriding conditions. */
export const HEALTH_EFFECTIVE = vocab({
  ...HEALTH_STATUS.meta,
  STALE: m('Stale', 'missing', 'The last observation is older than the freshness bound; the current state is unknown.'),
  NO_TELEMETRY: m('Missing telemetry', 'missing', 'No observation has ever been received. Never shown as healthy.'),
  NOT_CONFIGURED: m('Not configured', 'unavailable', 'No genuine integration or production configuration exists in this prototype.'),
});
export type HealthEffective = (typeof HEALTH_EFFECTIVE.values)[number];

export interface HealthObservationLike {
  configuration: 'CONFIGURED_SYNTHETIC' | 'NOT_CONFIGURED';
  lastObservedAt: string | null;
  reportedStatus: unknown;
  staleAfterSeconds: number;
}

/**
 * Deterministic precedence: NOT_CONFIGURED → NO_TELEMETRY → STALE → reported status. An unparseable
 * reported status or timestamp is UNKNOWN. Missing or stale telemetry is never healthy.
 */
export function effectiveHealth(s: HealthObservationLike, nowIso: string): { state: HealthEffective; ageSeconds: number | null } {
  if (s.configuration === 'NOT_CONFIGURED') return { state: 'NOT_CONFIGURED', ageSeconds: null };
  if (s.lastObservedAt === null) return { state: 'NO_TELEMETRY', ageSeconds: null };
  const t = Date.parse(s.lastObservedAt);
  const now = Date.parse(nowIso);
  if (Number.isNaN(t) || Number.isNaN(now)) return { state: 'UNKNOWN', ageSeconds: null };
  const age = Math.round((now - t) / 1000);
  if (age < 0) return { state: 'UNKNOWN', ageSeconds: age };
  if (age > s.staleAfterSeconds) return { state: 'STALE', ageSeconds: age };
  const reported = typeof s.reportedStatus === 'string' && (HEALTH_STATUS.values as readonly string[]).includes(s.reportedStatus) ? (s.reportedStatus as HealthEffective) : 'UNKNOWN';
  return { state: reported, ageSeconds: age };
}

export function formatAge(seconds: number | null): string {
  if (seconds === null) return 'never observed';
  if (seconds < 0) return 'timestamp in the future (rejected)';
  if (seconds < 90) return `${seconds} s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  return `${(seconds / 3600).toFixed(1)} h ago`;
}

/** A04 capability sets (FRONTEND_FUNCTIONAL_SPECIFICATION "Supporting modules and capabilities"). */
export const A04_CAPS = {
  verification: ['CAP-22-01', 'CAP-22-02', 'CAP-22-03'],
  reports: ['CAP-23-02', 'CAP-23-03', 'CAP-23-05'],
  audit: ['CAP-23-01', 'CAP-11-01'],
  health: ['CAP-24-01', 'CAP-24-02', 'CAP-24-03', 'CAP-24-04'],
} as const;
