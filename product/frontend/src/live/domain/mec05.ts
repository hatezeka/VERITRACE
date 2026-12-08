/**
 * Display rules for MEC05 forensics, provenance and custody (F03.01). DOM-free and unit-tested.
 *
 * Mandatory rules (F03_MEC05_INTEGRATION_REQUIREMENTS.md §2, MEC05 master handoff §5):
 * - findings are examiner assertions and never use the verified tone;
 * - COMPLETED or FAILED reads "pending independent review" until the examination is REVIEWED;
 * - examinations are not incident cases (never DASH-05, never category CASE);
 * - edges are assertions: CONFLICTED is visible; PARTIAL means "not proof of absence";
 * - custody records are UNSIGNED (PD-04); receipt attestation is BLOCKED (PD-02); custody verification is
 *   INCONCLUSIVE at best; custody kinds pass through unchanged; DISPUTED is shown, not styled as an error;
 * - MEC05 403 and 404 are presented identically ("denied or not found").
 */
import type { Tone } from '../../domain/status';
import { ApiError } from '../api/client';
import type { CustodyAction, CustodyTimeline, Finding, Projection } from '../api/mec05';
import { meaning, type Meaning, type Vocabulary } from './vocabulary';

const m = (label: string, tone: Tone, description: string): Meaning => ({ label, tone, description });

// ------------------------------------------------------------------ forensics
export const EXAMINATION_STATUS: Vocabulary = {
  PROPOSED: m('Proposed', 'pending', 'Registered; scope and examiners are being prepared. No run has been started.'),
  RUNNING: m('Running', 'pending', 'Examination in progress. Runs may be started by an assigned examiner.'),
  PAUSED: m('Paused', 'neutral', 'Temporarily stopped by an examiner; inputs and partial diagnostics are preserved.'),
  COMPLETED: m('Completed — pending independent review', 'pending', 'The examiners closed their work. It is not reviewed until an independent reviewer (not an examiner) marks it REVIEWED.'),
  FAILED: m('Failed — pending independent review', 'invalid', 'The examination stopped as failed. Inputs and diagnostics are preserved; it still needs independent review.'),
  REVIEWED: m('Reviewed (independent reviewer)', 'info', 'An independent reviewer who is not an examiner closed the examination. This is a process record, not a verification of the findings.'),
};

export const RUN_STATUS: Vocabulary = {
  COMPLETED: m('Run completed', 'neutral', 'The recipe ran to completion; observations are tool observations, not conclusions.'),
  FAILED: m('Run failed', 'invalid', 'The run did not complete; diagnostics are preserved.'),
  RUNNING: m('Running', 'pending', 'The run has not finished.'),
};

export const REPRODUCTION: Vocabulary = {
  REPRODUCED: m('Reproduced (same output digest)', 'info', 'Re-running the recipe on the same fixed inputs produced the same output digest. This shows determinism, not correctness.'),
  NOT_REPRODUCED: m('Not reproduced', 'invalid', 'Re-running the recipe produced a different output digest. Both runs are kept.'),
};

export const OBSERVATION_OUTCOME: Vocabulary = {
  OBSERVED: m('Observed', 'neutral', 'The tool recorded this value. A tool observation is not a finding.'),
  NOT_OBSERVED: m('Not observed', 'neutral', 'The tool looked for this and did not find it in the searched scope.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'The tool could not determine this value.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The input was not available to the tool.'),
};

/** Findings never take the verified tone, whatever the server sends (examiner assertions). */
export function findingPresentation(f: Pick<Finding, 'basis' | 'support_status' | 'verification'>): { label: string; tone: Tone; note: string } {
  const verifiedClaim = /^VERIFIED/i.test(f.verification) || f.support_status === 'INDEPENDENTLY_VERIFIED';
  if (f.basis !== 'EXAMINER_ASSERTION' || verifiedClaim) {
    return {
      label: 'Contradictory finding record', tone: 'uncertain',
      note: `The record does not match the MEC05 finding contract (basis ${f.basis}, support ${f.support_status}). It is shown as an unverified assertion.`,
    };
  }
  return { label: `Examiner assertion · ${f.support_status === 'DECLARED' ? 'declared' : f.support_status.toLowerCase()} · not verified`, tone: 'pending', note: f.verification };
}

export function examinationPendingReview(status: string): boolean {
  return status === 'COMPLETED' || status === 'FAILED';
}

/** The ≥10-character note is enforced by the server; the console checks it only for usability. */
export const MIN_TRANSITION_NOTE = 10;
export const TRANSITIONS: Record<string, readonly string[]> = {
  PROPOSED: ['RUNNING'],
  RUNNING: ['PAUSED', 'COMPLETED', 'FAILED'],
  PAUSED: ['RUNNING', 'FAILED'],
  COMPLETED: ['REVIEWED'],
  FAILED: ['REVIEWED'],
  REVIEWED: [],
};
export function transitionOperation(to: string): 'forensic.review' | 'forensic.prepare' {
  return to === 'REVIEWED' ? 'forensic.review' : 'forensic.prepare';
}
export function transitionNoteProblem(note: string): string | null {
  return note.trim().length >= MIN_TRANSITION_NOTE ? null : `A note of at least ${MIN_TRANSITION_NOTE} characters is required.`;
}

/** A supporting reference must be `<kind>:<uuid>` with kind observation, evidence, derived or run. */
export function parseSupportingRefs(raw: string): { refs: string[]; invalid: string[] } {
  const parts = raw.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const ok = /^(observation|evidence|derived|run):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return { refs: parts.filter((p) => ok.test(p)).map((p) => p.toLowerCase()), invalid: parts.filter((p) => !ok.test(p)) };
}

// ------------------------------------------------------------------ provenance
export const SUPPORT_STATUS: Vocabulary = {
  UNRESOLVED: m('Unresolved', 'uncertain', 'An endpoint or the basis cannot be resolved in scope.'),
  CONFLICTED: m('Conflicted', 'invalid', 'An open conflict or dispute refers to this edge. Both claims are kept.'),
  EXTERNAL_PENDING: m('External pending', 'unavailable', 'Depends on an external commitment not confirmed by a genuine integration.'),
  DECLARED: m('Declared only', 'pending', 'Asserted by an actor. An edge is an attributed assertion, not an established fact.'),
  MISSING_SUPPORT: m('Missing support', 'missing', 'The cited supporting evidence is absent.'),
  EVIDENCE_SUPPORTED: m('Evidence-supported (not verified)', 'info', 'Supported by cited evidence; not independently verified.'),
  INDEPENDENTLY_VERIFIED: m('Independently verified (laboratory)', 'info', 'Engine G reports an independent verification record. Laboratory only: never shown as genuine.'),
  NOT_VISIBLE: m('Not visible', 'unavailable', 'Outside the caller’s scope.'),
};

export const COMPLETENESS: Vocabulary = {
  COMPLETE: m('Complete within the requested budget', 'neutral', 'Every reachable link of the selected types was expanded within the budget. This is not a verification claim.'),
  PARTIAL: m('Partial — not proof of absence', 'missing', 'A budget, withheld node, cross-scope hop or bound stopped expansion. Unexplored links are not absent.'),
};

export const TRUNCATION: Readonly<Record<string, string>> = {
  DEPTH: 'Depth budget reached',
  FANOUT: 'Fan-out budget reached at a node',
  NODE_BUDGET: 'Node budget reached',
  WITHHELD: 'Node withheld from this scope',
  CROSS_SCOPE_HOP: 'Link leaves the caller’s scope',
  HYDRATION_BOUND: 'Server hydration bound reached',
};
export const truncationText = (reason: string) => TRUNCATION[reason] ?? `Unrecognised truncation reason (${reason.slice(0, 40)})`;

export const AVAILABILITY: Vocabulary = {
  AVAILABLE: m('Available', 'neutral', 'Node content available in scope at projection time.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'Node content could not be read at projection time; asserted links remain.'),
  WITHHELD: m('Withheld', 'unavailable', 'Withheld from this scope; traversal stops here.'),
  TOMBSTONED: m('Tombstoned', 'neutral', 'Disposed under policy; permitted metadata retained.'),
};

export const CONFLICT_STATUS: Vocabulary = {
  OPEN: m('Open', 'missing', 'Raised and not yet reviewed.'),
  UNDER_REVIEW: m('Under review', 'pending', 'A reviewer is examining the conflict.'),
  RESOLVED: m('Resolved (by a principal other than the raiser)', 'neutral', 'Closed by a review. The original assertions remain on record.'),
  REOPENED: m('Reopened', 'missing', 'A previously resolved conflict was reopened.'),
};

export const EDGE_DISPOSITION: Vocabulary = {
  APPENDED: m('Appended', 'neutral', 'The assertion was recorded. Recording does not make it true.'),
  DUPLICATE: m('Duplicate — not recorded again', 'neutral', 'An identical assertion already exists; the existing edge is returned.'),
  CONFLICT: m('Recorded with a conflict', 'missing', 'The assertion was recorded and a conflict record was created; both claims are kept.'),
};

export const CONSISTENCY_STATUS: Vocabulary = {
  VALID: m('No invariant violation found (Engine G snapshot)', 'neutral', 'The server-side snapshot check found no violation of the provenance invariants. Incomplete provenance is listed separately.'),
  INVALID: m('Invariant violations found', 'invalid', 'The snapshot check found violations; see the list.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'The graph exceeds the verification bound; nothing is inferred.'),
};

export const APPENDABLE_EDGE_TYPES = ['derived_from', 'generated_by', 'performed_by', 'reports', 'correlates_with', 'anchored_to'] as const;

/** Graph view model from server-returned nodes and edges only: no inferred edge, no digest-based linking. */
export function projectionGraph(p: Pick<Projection, 'nodes' | 'edges' | 'unavailable'>) {
  const unavailable = new Set(p.unavailable);
  const nodes = p.nodes.map((n) => ({
    id: n.node_id, type: n.type, label: `${n.type} ${n.key.slice(0, 8)}${n.version !== null ? ` v${n.version}` : ''}`, tenantId: '',
    version: n.version, availability: unavailable.has(n.node_id) ? 'UNAVAILABLE' : n.availability, integrity: null, digest: n.digest, ref: null,
  }));
  const edges = p.edges.map((e) => ({
    id: e.edge_id, type: e.type, source: e.source, target: e.target, support: e.support_status, assertedBy: e.asserting_actor,
    interval: { from: e.event_interval_ms ? String(e.event_interval_ms[0]) : null, to: e.event_interval_ms ? String(e.event_interval_ms[1]) : null },
    receivedAt: e.receipt_time_ms !== null ? new Date(e.receipt_time_ms).toISOString() : '', evidenceRef: e.evidence_node_id,
    disputed: e.support_status === 'CONFLICTED', conflictId: null,
  }));
  return { nodes, edges };
}

// ------------------------------------------------------------------ custody
export const CUSTODY_KINDS = ['ESTABLISH', 'TRANSFER', 'EXAMINATION_HANDOVER', 'RETURN', 'STORAGE_ASSIGNMENT', 'CLOSE', 'CORRECTION'] as const;
/** Kinds are passed through unchanged (never mapped to the prototype's ACQUIRED, TRANSFER_RECEIPT, …). */
export function custodyKindText(kind: string): { text: string; recognised: boolean } {
  return { text: kind, recognised: (CUSTODY_KINDS as readonly string[]).includes(kind) };
}

export const CUSTODY_ACTION_STATE: Vocabulary = {
  PROPOSED: m('Proposed', 'pending', 'Requested; waiting for a decision by a distinct approver.'),
  AUTHORIZED: m('Authorized (not yet recorded)', 'pending', 'Approved by a distinct approver; the named executor has not recorded it.'),
  REJECTED: m('Rejected', 'neutral', 'The approver denied the request. The request stays on record.'),
  RECORDED: m('Recorded — unsigned', 'neutral', 'Recorded by the named executor. The record is an attributed application assertion without a signature (PD-04).'),
  DISPUTED: m('Disputed', 'missing', 'Declined, challenged or refused at recording. The recorded facts remain; the dispute is kept beside them.'),
  HELD: m('Held', 'uncertain', 'Held (for example an expired approval); nothing was recorded.'),
};

export const CUSTODY_STATUS: Vocabulary = {
  NOT_ESTABLISHED: m('Not established', 'neutral', 'No custody action has been recorded for this evidence version.'),
  CONSISTENT: m('Recorded chain consistent (unsigned)', 'neutral', 'The recorded actions form one linear chain. Records are unsigned; this is not custody verification.'),
  DISPUTED: m('Disputed actions present', 'missing', 'At least one action is disputed. Recorded facts remain and the dispute is shown.'),
  CLOSED: m('Closed', 'neutral', 'A CLOSE action was recorded; no further action is accepted.'),
};

/** Kind-specific client-side checks (usability only; the server decides). */
export function custodyProposalProblems(p: { kind: string; reason: string; recipient?: string; storageLocation?: string; correctsActionId?: string }, disputedIds: ReadonlySet<string>): string[] {
  const out: string[] = [];
  if (!(CUSTODY_KINDS as readonly string[]).includes(p.kind)) out.push('Choose a custody action kind.');
  if (p.reason.trim().length < 10) out.push('A reason of at least 10 characters is required.');
  if (['TRANSFER', 'EXAMINATION_HANDOVER', 'RETURN'].includes(p.kind) && !p.recipient?.trim()) out.push(`${p.kind} requires a recipient (the recipient records the action).`);
  if (p.kind === 'STORAGE_ASSIGNMENT' && !p.storageLocation?.trim()) out.push('STORAGE_ASSIGNMENT requires a storage location.');
  if (p.kind === 'CORRECTION') {
    if (!p.correctsActionId) out.push('CORRECTION must reference a DISPUTED action.');
    else if (!disputedIds.has(p.correctsActionId)) out.push('CORRECTION can reference only an action that is DISPUTED.');
  }
  return out;
}

/** Fixed custody assurance (PD-02, PD-04), independent of what any record says. */
export interface CustodyAssurance {
  signature: { outcome: 'UNSIGNED'; keyRef: null };
  receipt: 'UNKNOWN';
  receiptRef: null;
  verification: 'INCONCLUSIVE';
  notes: Readonly<Record<'custody' | 'integrity' | 'receipt_attestation' | 'record_signature', string>>;
}
export function custodyAssurance(t: Pick<CustodyTimeline, 'assurance'>): CustodyAssurance {
  return { signature: { outcome: 'UNSIGNED', keyRef: null }, receipt: 'UNKNOWN', receiptRef: null, verification: 'INCONCLUSIVE', notes: t.assurance };
}

/** Holder history comes only from the custody timeline (never from the audit log). */
export function holderRows(t: Pick<CustodyTimeline, 'holders'>) {
  return t.holders.map((h, i) => ({ order: i + 1, ...h }));
}

export function isParty(a: Pick<CustodyAction, 'requested_by' | 'recipient'>, principalId: string): boolean {
  return a.requested_by.principal_id === principalId || a.recipient?.principal_id === principalId;
}

export const CHECK_OUTCOME_CUSTODY: Vocabulary = {
  VALID: m('Consistent', 'neutral', 'This internal-consistency check passed. It does not establish authenticity.'),
  INVALID: m('Failed', 'invalid', 'This check failed.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'This property cannot be established from unsigned records.'),
  NOT_CHECKED: m('Not checked', 'unavailable', 'The input needed for this check was not supplied.'),
};
export const CUSTODY_CHECK_DISPOSITION: Vocabulary = {
  INCONCLUSIVE: m('INCONCLUSIVE (best possible result)', 'uncertain', 'Custody records are unsigned; internal consistency was checked but authenticity cannot be established. The check never reports VERIFIED.'),
  FAILED: m('FAILED', 'invalid', 'The independent custody check found an inconsistency.'),
};

// ------------------------------------------------------------------ errors
/**
 * MEC05 actions present 403 and 404 identically (master handoff §5: identical for hidden, foreign, missing and
 * malformed ids). Separation-of-duties refusals keep the server's message, which names the rule.
 */
export function mec05ErrorView(e: unknown): { title: string; body: string; tone: 'error' | 'warning'; detail: { reason: string | null; witness: string[] } | null } {
  if (!(e instanceof ApiError)) return { title: 'The operation could not be completed', body: 'An unexpected error occurred.', tone: 'error', detail: null };
  const cid = e.correlationId ? ` Correlation ${e.correlationId}.` : '';
  if (e.kind === 'FORBIDDEN' || e.kind === 'NOT_VISIBLE') {
    const sod = /separation of duties|requester or recipient|cannot (approve|review|resolve)|not be an examiner/i.test(e.message);
    return sod
      ? { title: 'Refused: separation of duties', body: `${e.message}.${cid}`, tone: 'warning', detail: null }
      : { title: 'Denied or not found', body: `The server refused the request, or the item does not exist or is not visible in your tenant. These cases are not distinguished.${cid}`, tone: 'warning', detail: null };
  }
  if (e.kind === 'CONFLICT') return { title: 'Changed by someone else, or conflicting request', body: `${e.message}. Reload to see the current state; nothing is retried automatically.${cid}`, tone: 'warning', detail: null };
  if (e.kind === 'REJECTED') {
    const d = e.detail ?? {};
    const reason = typeof d['reason'] === 'string' ? (d['reason'] as string).slice(0, 96) : null;
    const witness = Array.isArray(d['witness']) ? (d['witness'] as unknown[]).slice(0, 64).map((x) => String(x).slice(0, 80)) : [];
    return { title: 'Rejected by the provenance rules (Engine G)', body: `${e.message}${cid}`, tone: 'warning', detail: { reason, witness } };
  }
  if (e.kind === 'OUTCOME_UNKNOWN') return { title: 'Outcome unknown', body: `${e.message}${cid}`, tone: 'warning', detail: null };
  return { title: 'The operation could not be completed', body: `${e.message}${e.serverCode ? ` (${e.serverCode})` : ''}.${cid}`, tone: 'error', detail: null };
}

export { meaning };
