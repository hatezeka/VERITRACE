/**
 * Assurance classification for live results (F03 §15). Pure functions, unit tested.
 *
 * Every displayed claim falls into exactly one class. The classes keep the distinctions the directive
 * requires: genuine verification, simulated verification, legacy-scope verification, invalid,
 * inconclusive and missing mandatory evidence. A successful HTTP response, a completed run or an intent
 * state of VERIFIED is never by itself a genuine verification: the upstream kind, the evidence profile
 * and the server's genuine flag must all agree, otherwise the result is INCONCLUSIVE.
 */
import type { AssuranceDimension, IntentDetail, IntentSummary, Requalification, VerificationRun } from '../api/schemas';
import {
  ASSURANCE_STATUS, INTENT_STATE, PRODUCT_DISPOSITION, REGISTRY_STATUS, REQUALIFICATION_OUTCOME, VERIFIER_DISPOSITION,
  meaning, type Meaning,
} from './vocabulary';

export type AssuranceClass =
  | 'GENUINE_VERIFIED'
  | 'SIMULATED_VERIFIED'
  | 'LEGACY_SCOPE'
  | 'INVALID'
  | 'INCONCLUSIVE'
  | 'MISSING_MANDATORY_EVIDENCE'
  | 'PENDING'
  | 'LOCAL_ONLY';

export const CLASS_LABEL: Record<AssuranceClass, string> = {
  GENUINE_VERIFIED: 'Genuine verification',
  SIMULATED_VERIFIED: 'Simulated verification (TEST DOUBLE)',
  LEGACY_SCOPE: 'Legacy-scope verification',
  INVALID: 'Invalid',
  INCONCLUSIVE: 'Inconclusive',
  MISSING_MANDATORY_EVIDENCE: 'Missing mandatory evidence',
  PENDING: 'Pending',
  LOCAL_ONLY: 'Local integrity only',
};

export interface Headline extends Meaning {
  cls: AssuranceClass;
  code: string;
  /** Non-empty when server fields contradict each other; shown to the user verbatim. */
  inconsistency: string | null;
}

type IntentLike = Pick<IntentSummary, 'state' | 'reason' | 'upstream_kind' | 'evidence_profile' | 'genuine_anchor'>;

/** Headline for one commitment intent. */
export function intentHeadline(i: IntentLike, disposition?: IntentDetail['disposition'] | null): Headline {
  const upstream = i.upstream_kind ?? 'UNDECLARED';
  const genuineFieldsAgree = upstream === 'GENUINE_LAB' && i.evidence_profile === 'MEC04_V1';

  if (i.genuine_anchor && !(i.state === 'VERIFIED' && genuineFieldsAgree)) {
    return { ...meaning(INTENT_STATE, i.state), label: 'Inconclusive — contradictory server fields', tone: 'uncertain', cls: 'INCONCLUSIVE', code: i.state,
      inconsistency: `genuine_anchor=true but state=${i.state}, upstream_kind=${upstream}, evidence_profile=${i.evidence_profile ?? 'none'}` };
  }

  if (disposition && disposition.product_disposition.endsWith('_ORIGINAL_INVALID_RETAINED')) {
    const d = meaning(PRODUCT_DISPOSITION, disposition.product_disposition);
    const genuine = disposition.product_disposition.startsWith('REQUALIFIED_BOUND') && disposition.genuine && upstream === 'GENUINE_LAB';
    const contradiction = disposition.genuine !== disposition.product_disposition.startsWith('REQUALIFIED_BOUND');
    return { ...d, tone: genuine ? d.tone : contradiction ? 'uncertain' : 'info', cls: contradiction ? 'INCONCLUSIVE' : genuine ? 'GENUINE_VERIFIED' : 'SIMULATED_VERIFIED',
      code: disposition.product_disposition, inconsistency: contradiction ? `product_disposition=${disposition.product_disposition} but genuine=${disposition.genuine}` : null };
  }

  if (i.state === 'VERIFIED') {
    if (i.genuine_anchor && genuineFieldsAgree) return { ...meaning(REGISTRY_STATUS, 'CONFIRMED_COMMITMENT'), cls: 'GENUINE_VERIFIED', code: 'CONFIRMED_COMMITMENT', inconsistency: null };
    if (upstream === 'TEST_DOUBLE') return { ...meaning(REGISTRY_STATUS, 'SIMULATED_COMMITMENT_TEST_DOUBLE'), cls: 'SIMULATED_VERIFIED', code: 'SIMULATED_COMMITMENT_TEST_DOUBLE', inconsistency: null };
    if (upstream === 'GENUINE_LAB') return { ...meaning(REGISTRY_STATUS, 'LEGACY_UNBOUND_NOT_CONFIRMED'), cls: 'LEGACY_SCOPE', code: 'LEGACY_UNBOUND_NOT_CONFIRMED', inconsistency: null };
    return { ...meaning(REGISTRY_STATUS, 'UNDECLARED_UPSTREAM_NOT_CONFIRMED'), cls: 'INCONCLUSIVE', code: 'UNDECLARED_UPSTREAM_NOT_CONFIRMED', inconsistency: null };
  }

  const s = meaning(INTENT_STATE, i.state);
  const cls: AssuranceClass =
    i.state === 'INVALID' || i.state === 'REJECTED' ? 'INVALID'
    : i.state === 'MANUAL_REVIEW' ? 'MISSING_MANDATORY_EVIDENCE'
    : i.state === 'AMBIGUOUS' || !s.recognised ? 'INCONCLUSIVE'
    : 'PENDING';
  return { ...s, label: i.reason ? `${s.label} — ${i.reason}` : s.label, cls, code: i.state, inconsistency: null };
}

/** Headline for the evidence-level registry_status code (server-computed under PUB-01). */
export function registryStatusHeadline(status: string): Headline {
  const mm = meaning(REGISTRY_STATUS, status);
  const cls: AssuranceClass = ({
    LOCAL_ONLY: 'LOCAL_ONLY', PENDING_REGISTRATION: 'PENDING', PENDING_VERIFICATION: 'PENDING', BLOCKED_DEPENDENCY: 'INCONCLUSIVE',
    CONFIRMED_COMMITMENT: 'GENUINE_VERIFIED', SIMULATED_COMMITMENT_TEST_DOUBLE: 'SIMULATED_VERIFIED', UNDECLARED_UPSTREAM_NOT_CONFIRMED: 'INCONCLUSIVE',
    LEGACY_UNBOUND_NOT_CONFIRMED: 'LEGACY_SCOPE', FAILED: 'INVALID', AMBIGUOUS_EXTERNAL_OUTCOME: 'INCONCLUSIVE', RECONCILIATION_REQUIRED: 'MISSING_MANDATORY_EVIDENCE',
  } as Record<string, AssuranceClass>)[status] ?? 'INCONCLUSIVE';
  return { ...mm, cls, code: status, inconsistency: null };
}

/** Headline for a verifier run. A run that is COMPLETED is not a success; only the disposition counts. */
export function verificationHeadline(run: Pick<VerificationRun, 'state' | 'disposition' | 'exit_code'> & { report?: VerificationRun['report'] }): Headline {
  if (!run.disposition) return { label: `No disposition (run ${run.state})`, tone: 'pending', description: 'The run has not produced a disposition.', cls: 'PENDING', code: run.state, inconsistency: null };
  const d = meaning(VERIFIER_DISPOSITION, run.disposition);
  const expectedExit: Record<string, number> = { VERIFIED: 0, FAILED: 1, INCONCLUSIVE: 2, TRUST_CONFIGURATION_ERROR: 3, VERIFIED_SIMULATED: 4 };
  const exitMismatch = run.exit_code !== null && run.exit_code !== undefined && run.disposition in expectedExit && expectedExit[run.disposition] !== run.exit_code;
  const reportGenuine = run.report?.genuine_anchoring;
  const genuineMismatch = run.disposition === 'VERIFIED' && reportGenuine === false;
  if (exitMismatch || genuineMismatch) {
    return { ...d, label: 'Inconclusive — contradictory verifier fields', tone: 'uncertain', cls: 'INCONCLUSIVE', code: run.disposition,
      inconsistency: exitMismatch ? `disposition=${run.disposition} but exit_code=${run.exit_code}` : 'disposition=VERIFIED but genuine_anchoring=false' };
  }
  const cls: AssuranceClass = ({
    VERIFIED: 'GENUINE_VERIFIED', VERIFIED_SIMULATED: 'SIMULATED_VERIFIED', VERIFIED_LEGACY_SCOPE: 'LEGACY_SCOPE', FAILED: 'INVALID',
    INCONCLUSIVE: 'INCONCLUSIVE', LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE: 'MISSING_MANDATORY_EVIDENCE', TRUST_CONFIGURATION_ERROR: 'INCONCLUSIVE',
  } as Record<string, AssuranceClass>)[run.disposition] ?? 'INCONCLUSIVE';
  return { ...d, cls, code: run.disposition, inconsistency: null };
}

export function requalificationHeadline(r: Requalification): Headline {
  if (!r.outcome) return { label: `Requalification ${r.status}`, tone: 'pending', description: 'No outcome recorded yet.', cls: 'PENDING', code: r.status, inconsistency: null };
  const mm = meaning(REQUALIFICATION_OUTCOME, r.outcome);
  const cls: AssuranceClass = r.outcome === 'REQUALIFIED_BOUND' ? 'GENUINE_VERIFIED' : r.outcome === 'REQUALIFIED_SIMULATED' ? 'SIMULATED_VERIFIED'
    : r.outcome === 'INVALID' ? 'INVALID' : r.outcome === 'MANUAL_REVIEW' ? 'MISSING_MANDATORY_EVIDENCE' : 'INCONCLUSIVE';
  return { ...mm, cls, code: r.outcome, inconsistency: null };
}

/** Per-dimension rows; never aggregated into a score. Unknown statuses stay visibly unrecognised. */
export function dimensionRows(dims: readonly AssuranceDimension[]) {
  return dims.map((d) => ({ ...d, meaning: meaning(ASSURANCE_STATUS, d.status) }));
}

/**
 * True when every *mandatory* dimension that was evaluated is VALID with genuine basis. Used only to
 * guarantee that no favourable aggregate is ever displayed when a mandatory integrity or signature
 * dimension failed (F03 §23).
 */
export function mandatoryIntegrityFailed(dims: readonly AssuranceDimension[]): boolean {
  return dims.some((d) => (d.dimension === 'local_evidence_integrity' || d.dimension === 'signature_validity') && (d.status === 'INVALID' || d.status === 'MISSING'));
}
