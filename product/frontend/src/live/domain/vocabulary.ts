/**
 * Display meaning for the laboratory status codes the MEC04.02 product emits (F03 §15–§16).
 *
 * The codes are laboratory codes (P24 owns the final verification vocabulary). Each entry states what the
 * value does and does not establish. Unknown values map to an explicit UNRECOGNISED meta with an
 * "uncertain" tone and are NEVER shown as success. A simulated or test-double result is never given the
 * "verified" tone: only a genuine, independently checked result may carry it.
 */
import type { Tone } from '../../domain/status';

export interface Meaning {
  label: string;
  tone: Tone;
  description: string;
  /** Explicit provenance class of the claim, shown next to the label. */
  basis?: 'GENUINE' | 'SIMULATED' | 'LEGACY' | 'LOCAL' | 'NONE';
}
export type Vocabulary = Readonly<Record<string, Meaning>>;

const m = (label: string, tone: Tone, description: string, basis?: Meaning['basis']): Meaning => ({ label, tone, description, basis });

export function meaning(vocab: Vocabulary, value: string | null | undefined): Meaning & { code: string; recognised: boolean } {
  const codeValue = value ?? 'NONE';
  const hit = Object.prototype.hasOwnProperty.call(vocab, codeValue) ? vocab[codeValue] : undefined;
  if (hit) return { ...hit, code: codeValue, recognised: true };
  return { label: `Unrecognised value (${String(codeValue).slice(0, 48)})`, tone: 'uncertain', description: 'The service returned a value this console does not recognise. It is not treated as success.', code: codeValue, recognised: false };
}

/** Evidence-level Registry presentation codes (evidence.registry_status, PUB-01). */
export const REGISTRY_STATUS: Vocabulary = {
  LOCAL_ONLY: m('Local only', 'neutral', 'Sealed locally. No Registry commitment was requested for this manifest.', 'LOCAL'),
  PENDING_REGISTRATION: m('Pending registration', 'pending', 'A commitment intent exists and has not been dispatched or resolved.'),
  PENDING_VERIFICATION: m('Pending verification', 'pending', 'Dispatched; independent chain verification has not completed.'),
  BLOCKED_DEPENDENCY: m('Blocked by dependency', 'unavailable', 'Registry or chain dependency unavailable; nothing is inferred.'),
  CONFIRMED_COMMITMENT: m('Confirmed commitment (genuine laboratory)', 'verified', 'Verified against the declared genuine Compellio laboratory under the laboratory confirmation policy. Not production finality.', 'GENUINE'),
  SIMULATED_COMMITMENT_TEST_DOUBLE: m('Simulated commitment (TEST DOUBLE)', 'info', 'Product logic completed against the labelled test double. This is NOT a genuine Registry or blockchain commitment.', 'SIMULATED'),
  UNDECLARED_UPSTREAM_NOT_CONFIRMED: m('Not confirmed (undeclared upstream)', 'uncertain', 'The upstream kind was not declared, so the commitment cannot be confirmed.'),
  LEGACY_UNBOUND_NOT_CONFIRMED: m('Legacy scope — not confirmed', 'uncertain', 'Recorded before receipt, event and genesis binding existed. Not a confirmed commitment.', 'LEGACY'),
  FAILED: m('Failed', 'invalid', 'The commitment was rejected or failed independent verification. See the intent for the reason.'),
  AMBIGUOUS_EXTERNAL_OUTCOME: m('Ambiguous external outcome', 'uncertain', 'The Registry outcome could not be determined. Never replayed blindly; reconciliation is required.'),
  RECONCILIATION_REQUIRED: m('Reconciliation required', 'missing', 'Manual review: an independent check is incomplete (for example receipt unavailable).'),
};

/** SM-04 intent states (reg_intent.state). VERIFIED alone is NOT presented as verified (see intentHeadline). */
export const INTENT_STATE: Vocabulary = {
  QUEUED: m('Queued', 'pending', 'Durable intent recorded before any dispatch.'),
  LEASED: m('Leased', 'pending', 'A worker holds the dispatch lease.'),
  SUBMITTED: m('Submitted', 'pending', 'Dispatched; awaiting independent observation.'),
  BLOCKED: m('Blocked', 'unavailable', 'Dependency unavailable.'),
  VERIFIED: m('Verified (scope depends on upstream)', 'neutral', 'The gateway completed its checks. Whether this is genuine depends on the upstream kind and evidence profile.'),
  REJECTED: m('Rejected', 'invalid', 'The Registry rejected the submission.'),
  INVALID: m('Invalid', 'invalid', 'Independent verification found a contradiction. This historical observation is retained.'),
  AMBIGUOUS: m('Ambiguous', 'uncertain', 'Outcome undetermined; not replayed.'),
  MANUAL_REVIEW: m('Manual review', 'missing', 'A mandatory independent check is incomplete.'),
};

/** Per-dimension assurance statuses (registry/assurance.py). Dimensions are never combined into one score. */
export const ASSURANCE_STATUS: Vocabulary = {
  VALID: m('Valid', 'verified', 'This dimension was checked and holds.', 'GENUINE'),
  SIMULATED: m('Simulated (test double)', 'info', 'Checked against the labelled test double only. Not genuine evidence.', 'SIMULATED'),
  INVALID: m('Invalid', 'invalid', 'This dimension was checked and does not hold.'),
  PENDING: m('Pending', 'pending', 'Not yet observable.'),
  NOT_EVALUATED: m('Not evaluated', 'neutral', 'Not evaluated (an earlier stage stopped evaluation, or not applicable to this subject).'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The source could not be read; nothing is inferred.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'The check could not reach a determination.'),
  MISSING: m('Missing', 'missing', 'Mandatory evidence for this dimension is missing.'),
};

export const ASSURANCE_DIMENSION: Readonly<Record<string, string>> = {
  local_evidence_integrity: 'Local evidence integrity (SHA-256 / canonical manifest)',
  signature_validity: 'Signature validity',
  registry_submission: 'Registry submission',
  registry_receipt: 'Registry receipt',
  event_binding: 'Commitment event binding',
  network_identity: 'Network identity (chain, genesis, contract)',
  confirmation: 'Confirmation policy',
  independent_verification: 'Independent verification',
  final_disposition: 'Final disposition (gateway)',
};

/** Laboratory product dispositions (intent detail `disposition.product_disposition`). */
export const PRODUCT_DISPOSITION: Vocabulary = {
  VERIFIED: m('Verified', 'verified', 'Verified against the declared genuine laboratory.', 'GENUINE'),
  INVALID: m('Invalid', 'invalid', 'Independent verification found a contradiction.'),
  MANUAL_REVIEW: m('Manual review', 'missing', 'A mandatory independent check is incomplete.'),
  REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED: m('Requalified (simulated) — original INVALID retained', 'info', 'A read-only requalification against the test double completed. The original INVALID observation is preserved as the historical record.', 'SIMULATED'),
  REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED: m('Requalified (bound) — original INVALID retained', 'verified', 'A read-only requalification bound the commitment against the genuine laboratory. The original INVALID observation is preserved as the historical record.', 'GENUINE'),
};

export const REQUALIFICATION_OUTCOME: Vocabulary = {
  REQUALIFIED_BOUND: m('Requalified — bound (genuine laboratory)', 'verified', 'All mandatory checks re-ran read-only against the declared genuine laboratory and bound the commitment.', 'GENUINE'),
  REQUALIFIED_SIMULATED: m('Requalified — simulated (TEST DOUBLE)', 'info', 'Checks re-ran read-only against the test double. Not genuine.', 'SIMULATED'),
  INVALID: m('Still invalid', 'invalid', 'The read-only re-run reproduced a contradiction.'),
  MANUAL_REVIEW: m('Manual review', 'missing', 'The re-run could not complete every mandatory check.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'The re-run could not reach a determination.'),
};

/** Verifier dispositions (veritrace_verify; exit codes 0/1/2/3/4). */
export const VERIFIER_DISPOSITION: Vocabulary = {
  VERIFIED: m('Verified (anchored profile)', 'verified', 'Every required check is VALID under the anchored profile with a declared GENUINE network.', 'GENUINE'),
  VERIFIED_SIMULATED: m('Verified — simulated anchor (TEST DOUBLE)', 'info', 'Every required check passed, but anchoring used a TEST DOUBLE network. genuine_anchoring is false.', 'SIMULATED'),
  VERIFIED_LEGACY_SCOPE: m('Verified — legacy scope only', 'uncertain', 'Verified only within a legacy scope that lacks mandatory binding evidence.', 'LEGACY'),
  FAILED: m('Failed', 'invalid', 'At least one required check is INVALID or UNTRUSTED.'),
  INCONCLUSIVE: m('Inconclusive', 'uncertain', 'At least one required check is MISSING, UNAVAILABLE or INDETERMINATE.'),
  LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE: m('Legacy package — mandatory evidence missing', 'missing', 'The package predates mandatory binding evidence; it cannot be verified in full.', 'LEGACY'),
  TRUST_CONFIGURATION_ERROR: m('Trust configuration error', 'unavailable', 'The verifier could not load a valid trust configuration.'),
};

export const CHECK_OUTCOME: Vocabulary = {
  VALID: m('Valid', 'verified', 'Checked and holds.'),
  INVALID: m('Invalid', 'invalid', 'Checked and does not hold.'),
  UNTRUSTED: m('Untrusted', 'invalid', 'Cryptographically consistent but not anchored in independent trust.'),
  MISSING: m('Missing', 'missing', 'Required input is missing.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The source could not be read.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'No determination possible.'),
  NOT_APPLICABLE: m('Not applicable', 'neutral', 'Not applicable to this package or profile.'),
  SIMULATED: m('Simulated', 'info', 'Checked against a test double only.', 'SIMULATED'),
};

export const EVIDENCE_STATE: Vocabulary = {
  RECEIVED: m('Received', 'pending', 'Bytes received; not yet durable.'),
  STAGED: m('Staged', 'pending', 'Staged for durable storage.'),
  DURABLE: m('Durable', 'info', 'Stored with read-back verification; not yet sealed.'),
  SEALED: m('Sealed', 'info', 'Manifest signed and chained.'),
  PUBLISHED: m('Published', 'neutral', 'Sealed and published to the batch pipeline. Says nothing about external commitment.'),
  REJECTED: m('Rejected', 'invalid', 'Intake rejected.'),
  QUARANTINED: m('Quarantined', 'missing', 'Conflicting replay quarantined; the original is unchanged.'),
};

export const PACKAGE_STATE: Vocabulary = {
  DRAFT: m('Draft', 'pending', 'Being assembled.'),
  APPROVAL_PENDING: m('Approval pending', 'pending', 'Requires approval by a different authorized principal (separation of duties).'),
  APPROVED: m('Approved', 'info', 'Approved; not yet released.'),
  RELEASED: m('Released', 'neutral', 'Released for download. Release is not verification.'),
  RECEIPT_RECORDED: m('Receipt recorded', 'neutral', 'Recipient receipt recorded.'),
  WITHDRAWN: m('Withdrawn', 'invalid', 'Withdrawn.'),
  SUPERSEDED: m('Superseded', 'unavailable', 'Replaced by a later package.'),
};

export const RUN_STATE: Vocabulary = {
  CREATED: m('Created', 'pending', 'Run created.'),
  LOCAL_CHECKED: m('Local checks recorded', 'info', 'Local checks recorded.'),
  EXTERNAL_PENDING: m('External pending', 'pending', 'External comparison pending.'),
  COMPLETED: m('Completed', 'neutral', 'All checks recorded. Completion is not success; read the disposition.'),
  FAILED: m('Run failed', 'invalid', 'The run did not complete.'),
  ABORTED: m('Aborted', 'unavailable', 'Aborted.'),
};

export const UPSTREAM_KIND: Vocabulary = {
  GENUINE_LAB: m('Genuine laboratory', 'verified', 'Declared genuine Compellio laboratory (pinned Registry and Anvil). Laboratory, not production.', 'GENUINE'),
  TEST_DOUBLE: m('TEST DOUBLE', 'info', 'Labelled Registry/RPC test double. Results demonstrate product logic only.', 'SIMULATED'),
  UNDECLARED: m('Undeclared upstream', 'uncertain', 'Upstream kind not recorded; never treated as genuine.'),
};

export const HEALTH_STATUS: Vocabulary = {
  UP: m('Up', 'verified', 'Responding.'),
  UP_TEST_DOUBLE: m('Up — TEST DOUBLE', 'info', 'Responding; the upstream is a labelled test double.', 'SIMULATED'),
  DOWN: m('Down', 'invalid', 'Not responding.'),
  CURRENT: m('Current', 'verified', 'All migrations applied, no drift.'),
  PENDING: m('Pending', 'missing', 'Migrations pending.'),
  UNKNOWN: m('Unknown', 'uncertain', 'Could not be determined.'),
  PROVISIONED: m('Provisioned (laboratory keys)', 'info', 'Laboratory signing keys present. PD-04 key custody is unresolved.'),
  MISSING: m('Missing', 'invalid', 'Required material missing.'),
  PINNED: m('Pinned', 'verified', 'Trusted identity values are provisioned configuration.'),
  UNPINNED: m('Unpinned', 'missing', 'Not pinned: commitments cannot be confirmed.'),
  INCOMPLETE_PINS: m('Incomplete pins', 'missing', 'Some trusted identity values are not pinned.'),
  NOT_CONFIGURED: m('Not configured', 'neutral', 'Not configured in this deployment.'),
  WRONG_CHAIN: m('Wrong chain', 'invalid', 'The RPC reports an unexpected chain ID.'),
  UPSTREAM_IDENTITY_CONFLICT: m('Upstream identity conflict', 'invalid', 'Declared genuine, but the upstream identifies itself as a test double (PUB-01).'),
  MATCHES_PIN: m('Matches pin', 'verified', 'Observed value equals the pinned value.'),
  DIFFERS_FROM_PIN: m('Differs from pin', 'invalid', 'Observed value differs from the pinned value.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'Could not be observed.'),
};

export const AUDIT_OUTCOME: Vocabulary = {
  SUCCESS: m('Success', 'neutral', 'The recorded action completed.'),
  DENIED: m('Denied', 'invalid', 'The action was denied.'),
  FAILURE: m('Failure', 'invalid', 'The action failed.'),
  FAILED: m('Failed', 'invalid', 'The action failed.'),
  PENDING: m('Pending', 'pending', 'Accepted for later processing.'),
  CONFLICT: m('Conflict', 'missing', 'The action conflicted with existing state.'),
  NOT_FOUND: m('Not found', 'neutral', 'The requested resource did not exist or was not visible to the caller (MEC05 records refused lookups).'),
};
