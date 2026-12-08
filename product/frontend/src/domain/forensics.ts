/**
 * A02 presentation vocabularies for the forensic sections (DASH-02..05).
 *
 * Every enum below is transcribed from a canonical or published source and cited inline. These
 * are DISPLAY vocabularies for the prototype, not wire formats; unknown input always parses to an
 * explicit "unrecognised" state and is never coerced into a success state.
 */
import type { Tone } from './status';

export interface VocabMeta {
  label: string;
  tone: Tone;
  description: string;
}
export type Vocab<K extends string> = { readonly values: readonly K[]; readonly meta: Readonly<Record<K, VocabMeta>> };

export interface ParsedToken<K extends string> {
  value: K | null;
  unrecognized: boolean;
  raw: string;
}

/** Exact-token parsing: near-misses ("valid", "VALID ") are rejected, never accepted as success. */
export function parseToken<K extends string>(vocab: Vocab<K>, input: unknown): ParsedToken<K> {
  const raw = typeof input === 'string' ? input.slice(0, 64) : String(input ?? '').slice(0, 64);
  if (typeof input === 'string' && (vocab.values as readonly string[]).includes(input)) return { value: input as K, unrecognized: false, raw };
  return { value: null, unrecognized: true, raw };
}

function vocab<K extends string>(meta: Record<K, VocabMeta>): Vocab<K> {
  return { values: Object.keys(meta) as K[], meta };
}

// ---------------------------------------------------------------------------------------------
// Check outcomes: INDEPENDENT_VERIFIER_SPECIFICATION.md "Machine-readable check outcome" table,
// identical to the Package C (C01/C02/C03) canonical verifier vocabulary.
// ---------------------------------------------------------------------------------------------
export const CHECK_OUTCOME = vocab({
  VALID: { label: 'Valid (declared scope)', tone: 'verified', description: 'Ran and matched under the named scope and trusted inputs. Valid only for the declared scope.' },
  INVALID: { label: 'Invalid', tone: 'invalid', description: 'A deterministic check failed (digest, signature, proof, chain or version mismatch).' },
  UNTRUSTED: { label: 'Untrusted', tone: 'invalid', description: 'Data were processed but required trust or actor authorization did not hold.' },
  MISSING: { label: 'Missing', tone: 'missing', description: 'A required item, reference or proof is absent from the accessible intended scope.' },
  UNAVAILABLE: { label: 'Unavailable', tone: 'unavailable', description: 'A required dependency could not be accessed; no conclusion is drawn.' },
  INDETERMINATE: { label: 'Indeterminate', tone: 'uncertain', description: 'Upstream semantics, version mapping or conflicting observations cannot support a result.' },
  NOT_APPLICABLE: { label: 'Not applicable', tone: 'neutral', description: 'Outside the approved evidence profile for this check.' },
});
export type CheckOutcome = (typeof CHECK_OUTCOME.values)[number];

/** How an outcome came to be shown. Fixture values are never presented as computed results. */
export const CHECK_BASIS = vocab({
  FIXTURE_DECLARED: { label: 'Fixture-declared', tone: 'neutral', description: 'Synthetic fixture value. No computation was performed; this is not a verification result.' },
  BROWSER_RECOMPUTED: { label: 'Recomputed in browser', tone: 'info', description: 'SHA-256 recomputed in this browser over the synthetic preview bytes. Not independent verification.' },
  NOT_RUN: { label: 'Not run', tone: 'pending', description: 'No check run is recorded for this item yet.' },
  NOT_LOADED: { label: 'Not loaded', tone: 'unavailable', description: 'This part of the projection did not load (partial result). Nothing is inferred.' },
});
export type CheckBasis = (typeof CHECK_BASIS.values)[number];

/**
 * Verification dimensions are displayed separately: EVIDENCE_LIFECYCLE_SPECIFICATION.md — "A
 * correct digest establishes byte consistency in its scope. A signature and trusted signer add
 * authenticity of the attributable statement." Factual correctness is never established by checks.
 */
export const DIMENSIONS = ['INTEGRITY', 'AUTHENTICITY', 'MEMBERSHIP', 'EXTERNAL_COMMITMENT', 'CUSTODY', 'PROVENANCE'] as const;
export type Dimension = (typeof DIMENSIONS)[number];
export const DIMENSION_LABEL: Record<Dimension, { label: string; scope: string }> = {
  INTEGRITY: { label: 'Integrity (byte consistency)', scope: 'Raw-byte digest H_E and canonical manifest digest H_M' },
  AUTHENTICITY: { label: 'Authenticity (attributable statement)', scope: 'Manifest signature and independent signer trust' },
  MEMBERSHIP: { label: 'Chain and Merkle membership', scope: 'Hash-chain link and RFC 9162 inclusion proof' },
  EXTERNAL_COMMITMENT: { label: 'External commitment', scope: 'Registry TAR version and on-chain checksum (genuine integration required)' },
  CUSTODY: { label: 'Custody continuity', scope: 'Recorded custody actions against predecessors' },
  PROVENANCE: { label: 'Provenance lineage', scope: 'Declared derivation inputs and their support' },
};

export interface EvidenceCheck {
  id: string;
  dimension: Dimension;
  label: string;
  /** Untrusted outcome token, or null when the check has not run. */
  outcome: unknown;
  basis: CheckBasis;
  required: boolean;
  reason?: string;
}

export const DISPOSITIONS = ['FAILED_INVALID', 'FAILED_UNTRUSTED', 'UNRESOLVED', 'VALID_FOR_DECLARED_SCOPE', 'NO_REQUIRED_CHECKS', 'NOT_RUN'] as const;
export type Disposition = (typeof DISPOSITIONS)[number];
export const DISPOSITION_META: Record<Disposition, VocabMeta> = {
  FAILED_INVALID: { label: 'Failed — invalid', tone: 'invalid', description: 'A required deterministic check failed. Nothing else can compensate.' },
  FAILED_UNTRUSTED: { label: 'Failed — untrusted', tone: 'invalid', description: 'Required trust or authorization did not hold.' },
  UNRESOLVED: { label: 'Unresolved', tone: 'uncertain', description: 'A required check is missing, unavailable, indeterminate, unrecognised or not yet run.' },
  VALID_FOR_DECLARED_SCOPE: { label: 'Valid for declared scope', tone: 'verified', description: 'Every required applicable check is VALID for this scope only. Not a statement about other dimensions or factual accuracy.' },
  NO_REQUIRED_CHECKS: { label: 'Indeterminate (no applicable required checks)', tone: 'uncertain', description: 'All required checks are inapplicable or none were supplied; absence of checks is not success.' },
  NOT_RUN: { label: 'Not run', tone: 'pending', description: 'No required check in this dimension has run.' },
};

export interface DispositionResult {
  disposition: Disposition;
  /** The decisive non-valid outcome for UNRESOLVED (MISSING > UNAVAILABLE > INDETERMINATE). */
  dominant: CheckOutcome | 'UNRECOGNISED' | 'NOT_RUN' | null;
  failing: number;
}

/**
 * Compose a disposition per INDEPENDENT_VERIFIER_SPECIFICATION.md: invalid/untrusted failure when
 * those required checks fail; a distinct non-success for unresolved required checks; success
 * only for the declared scope when all required applicable checks are valid; all inapplicable is
 * indeterminate. Fixture-declared VALID is shown as such by the caller (basis chip).
 */
export function composeDisposition(checks: readonly EvidenceCheck[]): DispositionResult {
  const req = checks.filter((c) => c.required);
  if (req.length === 0) return { disposition: 'NO_REQUIRED_CHECKS', dominant: null, failing: 0 };
  if (req.every((c) => c.outcome === null || c.outcome === undefined)) return { disposition: 'NOT_RUN', dominant: 'NOT_RUN', failing: req.length };
  const parsed = req.map((c) => (c.outcome === null || c.outcome === undefined ? 'NOT_RUN' : parseToken(CHECK_OUTCOME, c.outcome).value ?? 'UNRECOGNISED'));
  const failing = parsed.filter((p) => p !== 'VALID' && p !== 'NOT_APPLICABLE').length;
  if (parsed.includes('INVALID')) return { disposition: 'FAILED_INVALID', dominant: 'INVALID', failing };
  if (parsed.includes('UNTRUSTED')) return { disposition: 'FAILED_UNTRUSTED', dominant: 'UNTRUSTED', failing };
  for (const p of ['MISSING', 'UNAVAILABLE', 'UNRECOGNISED', 'INDETERMINATE', 'NOT_RUN'] as const) {
    if (parsed.includes(p)) return { disposition: 'UNRESOLVED', dominant: p, failing };
  }
  const applicable = parsed.filter((p) => p !== 'NOT_APPLICABLE');
  if (applicable.length === 0) return { disposition: 'NO_REQUIRED_CHECKS', dominant: 'NOT_APPLICABLE', failing: 0 };
  return { disposition: 'VALID_FOR_DECLARED_SCOPE', dominant: null, failing: 0 };
}

/** Distinct digest authorities (EVIDENCE_LIFECYCLE_SPECIFICATION "Byte and proof contract"). */
export const DIGEST_KINDS = {
  ORIGINAL_BYTES: { label: 'Original bytes digest H_E', authority: 'SHA-256 over exact acquired bytes (M07)' },
  CANONICAL_MANIFEST: { label: 'Canonical manifest digest H_M', authority: 'SHA-256 over RFC 8785 JCS of the unsigned manifest (M07)' },
  DERIVED_ARTIFACT: { label: 'Derived artifact digest', authority: 'SHA-256 over the separately addressed derived bytes' },
  CHAIN_HEAD: { label: 'Hash-chain position C_i', authority: 'C_i = SHA-256(C_(i−1) ‖ H_M) within tenant/stream/epoch' },
  MERKLE_ROOT: { label: 'Merkle batch root', authority: 'RFC 9162 tree over leaf H(0x00 ‖ H_M)' },
  REGISTRY_COMMITMENT: { label: 'Registry commitment checksum', authority: 'Registry TAR / on-chain checksum — representation unresolved (P04)' },
} as const;
export type DigestKind = keyof typeof DIGEST_KINDS;

// ---------------------------------------------------------------------------------------------
// State machines (STATE_MACHINE_SPECIFICATION.md)
// ---------------------------------------------------------------------------------------------
/** SM-01 Evidence ingestion. */
export const INGESTION_STATE = vocab({
  RECEIVED: { label: 'Received', tone: 'pending', description: 'Intake received; not yet staged.' },
  STAGED: { label: 'Staged', tone: 'pending', description: 'Exact bytes hashed and staged under bounded access.' },
  DURABLE: { label: 'Durable', tone: 'pending', description: 'Stable storage, digest and uniqueness checked; receipt sent.' },
  SEALED: { label: 'Sealed', tone: 'info', description: 'Exact bytes and canonical manifest sealed (M07).' },
  PUBLISHED: { label: 'Published', tone: 'neutral', description: 'Vault references published after read-back preservation (M08).' },
  REJECTED: { label: 'Rejected', tone: 'invalid', description: 'Invalid or denied input; acceptance denied.' },
  QUARANTINED: { label: 'Quarantined', tone: 'missing', description: 'Conflicting replay digest or mismatch; publication held.' },
});
/** SM-15 Evidence retention and legal hold. */
export const RETENTION_STATE = vocab({
  RETAINED: { label: 'Retained', tone: 'neutral', description: 'Under retention policy; no hold.' },
  HOLD: { label: 'Legal hold', tone: 'info', description: 'Hold recorded by exact resource and policy; irreversible effects paused.' },
  DISPOSAL_PENDING: { label: 'Disposal pending', tone: 'missing', description: 'Retention reached; independent approval required.' },
  DISPOSED: { label: 'Disposed', tone: 'neutral', description: 'Governed bytes disposed; permitted metadata and external proofs may remain.' },
});
/** SM-02 Independent verification run. */
export const RUN_STATE = vocab({
  CREATED: { label: 'Created', tone: 'pending', description: 'Run created with an exact input snapshot.' },
  LOCAL_CHECKED: { label: 'Local checks recorded', tone: 'pending', description: 'Local byte, manifest, key, signature, membership and custody checks recorded.' },
  EXTERNAL_PENDING: { label: 'External pending', tone: 'pending', description: 'Required external reads pending.' },
  COMPLETED: { label: 'Completed', tone: 'neutral', description: 'Immutable run emitted; outcomes remain per check.' },
  FAILED: { label: 'Failed', tone: 'invalid', description: 'Unreadable or unrecoverable input; available subresults preserved.' },
  ABORTED: { label: 'Aborted', tone: 'neutral', description: 'Authorized cancellation.' },
});
/** SM-06 Missing evidence assessment (also Engine H output vocabulary, SD-C02-1 canonical names). */
export const GAP_STATE = vocab({
  PENDING: { label: 'Pending gap', tone: 'pending', description: 'Unobserved expected indices recorded; grace window not yet passed.' },
  DELAYED_RESOLVED: { label: 'Delayed — resolved', tone: 'neutral', description: 'A qualified matching late record arrived within the same scope.' },
  UNKNOWN: { label: 'Unknown', tone: 'uncertain', description: 'Conflict, unavailable health, reset or unknown epoch prevents a determination.' },
  CONFIRMED_OBSERVABLE: { label: 'Confirmed observable gap', tone: 'missing', description: 'Grace passed and authenticated protocol, clock and health still substantiate the expectation.' },
  REOPENED: { label: 'Reopened', tone: 'uncertain', description: 'A late arrival or new basis changed a previous determination; prior basis preserved.' },
  CLOSED_SCOPE: { label: 'Closed scope', tone: 'neutral', description: 'An unobservable scope was closed with a recorded reason.' },
});
export type GapState = (typeof GAP_STATE.values)[number];
/** SM-07 Custody action. */
export const CUSTODY_STATE = vocab({
  PROPOSED: { label: 'Proposed', tone: 'pending', description: 'Qualified request awaiting a separate authorized approver.' },
  AUTHORIZED: { label: 'Authorized', tone: 'info', description: 'Approved; not yet recorded by the worker.' },
  RECORDED: { label: 'Recorded', tone: 'neutral', description: 'Appended against the checked predecessor with audit.' },
  REJECTED: { label: 'Rejected', tone: 'neutral', description: 'Approver recorded a sanitized denial.' },
  DISPUTED: { label: 'Disputed', tone: 'missing', description: 'An immutable challenge or competing fact is recorded; earlier receipt preserved.' },
});
export type CustodyState = (typeof CUSTODY_STATE.values)[number];
/** SM-08 Security alert. */
export const ALERT_STATE = vocab({
  OPEN: { label: 'Open', tone: 'pending', description: 'Alert open.' },
  TRIAGED: { label: 'Triaged', tone: 'info', description: 'Identity, category, scope evidence and priority recorded.' },
  ESCALATED: { label: 'Escalated', tone: 'missing', description: 'Escalated to a case.' },
  CLOSED: { label: 'Closed', tone: 'neutral', description: 'Disposition recorded with reason.' },
  REOPENED: { label: 'Reopened', tone: 'uncertain', description: 'New qualifying evidence; past status preserved.' },
});
/** SM-09 Incident. */
export const INCIDENT_STATE = vocab({
  OPEN: { label: 'Open', tone: 'pending', description: 'Authorized tenant case opened with an initial evidence scope.' },
  TRIAGE: { label: 'Triage', tone: 'info', description: 'Case owner assigns and validates case scope.' },
  INVESTIGATING: { label: 'Investigating', tone: 'info', description: 'Evidence-linked findings and follow-up in progress.' },
  REVIEW: { label: 'Review', tone: 'pending', description: 'Exact findings, linked evidence and limitations submitted for review.' },
  HOLD: { label: 'Hold', tone: 'missing', description: 'Held for missing approvals or inputs.' },
  CLOSED: { label: 'Closed', tone: 'neutral', description: 'Approved case disposition; evidence and custody preserved.' },
  REOPENED: { label: 'Reopened', tone: 'uncertain', description: 'New evidence or approved review; previous disposition preserved.' },
});
export type IncidentState = (typeof INCIDENT_STATE.values)[number];

export interface IncidentTransition {
  from: IncidentState;
  to: IncidentState;
  capabilityId: 'CAP-15-01' | 'CAP-15-02';
  operation: 'manage' | 'prepare' | 'approve';
  /** Human-readable SM-09 row the transition comes from. */
  smRow: string;
  /** Reviewer decisions require a reviewer distinct from the submitter (SC-19). */
  separationOfDuties?: boolean;
}

/**
 * SM-09 allowed transitions, each projected to a canonical capability/operation. The mapping of
 * SM-09 actor wording ("case owner", "investigator", "authorized reviewer") to CAP-15-01/02
 * operations is a PROTOTYPE INTERPRETATION recorded as OD-A02-04; it grants nothing new.
 */
export const INCIDENT_TRANSITIONS: readonly IncidentTransition[] = [
  { from: 'OPEN', to: 'TRIAGE', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'OPEN → TRIAGE → INVESTIGATING' },
  { from: 'TRIAGE', to: 'INVESTIGATING', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'OPEN → TRIAGE → INVESTIGATING' },
  { from: 'INVESTIGATING', to: 'REVIEW', capabilityId: 'CAP-15-02', operation: 'prepare', smRow: 'INVESTIGATING → REVIEW/HOLD' },
  { from: 'INVESTIGATING', to: 'HOLD', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'INVESTIGATING → REVIEW/HOLD' },
  { from: 'REVIEW', to: 'CLOSED', capabilityId: 'CAP-15-02', operation: 'approve', smRow: 'REVIEW → CLOSED/INVESTIGATING/HOLD', separationOfDuties: true },
  { from: 'REVIEW', to: 'INVESTIGATING', capabilityId: 'CAP-15-02', operation: 'approve', smRow: 'REVIEW → CLOSED/INVESTIGATING/HOLD', separationOfDuties: true },
  { from: 'REVIEW', to: 'HOLD', capabilityId: 'CAP-15-02', operation: 'approve', smRow: 'REVIEW → CLOSED/INVESTIGATING/HOLD', separationOfDuties: true },
  { from: 'CLOSED', to: 'REOPENED', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'CLOSED → REOPENED → INVESTIGATING' },
  { from: 'REOPENED', to: 'INVESTIGATING', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'CLOSED → REOPENED → INVESTIGATING' },
  { from: 'HOLD', to: 'INVESTIGATING', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'HOLD → INVESTIGATING/REVIEW' },
  { from: 'HOLD', to: 'REVIEW', capabilityId: 'CAP-15-01', operation: 'manage', smRow: 'HOLD → INVESTIGATING/REVIEW' },
];

export function transitionsFrom(state: unknown): readonly IncidentTransition[] {
  const s = parseToken(INCIDENT_STATE, state).value;
  return s ? INCIDENT_TRANSITIONS.filter((t) => t.from === s) : [];
}

// ---------------------------------------------------------------------------------------------
// Provenance graph (EVIDENCE_PROVENANCE_GRAPH_MODEL.md; Package C Engine G published enums)
// ---------------------------------------------------------------------------------------------
export const NODE_TYPES = ['EVIDENCE', 'DERIVED', 'SOURCE', 'ASSET', 'AGENT', 'ACTIVITY', 'EVENT', 'INCIDENT', 'CUSTODY_ACTION', 'VERIFICATION_RESULT', 'EXTERNAL_COMMITMENT'] as const;
export type NodeType = (typeof NODE_TYPES)[number];
export const NODE_TYPE_LABEL: Record<NodeType, string> = {
  EVIDENCE: 'Original evidence revision', DERIVED: 'Derived evidence revision', SOURCE: 'Source', ASSET: 'Asset', AGENT: 'User or agent',
  ACTIVITY: 'Activity (transformation)', EVENT: 'Security event', INCIDENT: 'Incident', CUSTODY_ACTION: 'Custody action',
  VERIFICATION_RESULT: 'Verification result', EXTERNAL_COMMITMENT: 'External commitment',
};

export interface EdgeTypeDef {
  label: string;
  direction: string;
  /** DAG invariant (derived_from, custody_successor). */
  acyclic: boolean;
  policy: string;
  /** "Dependency" edges are followed when computing ancestors/origins. */
  lineage: boolean;
}
export const EDGE_TYPES = ['derived_from', 'custody_successor', 'generated_by', 'performed_by', 'reports', 'correlates_with', 'verified_by', 'anchored_to'] as const;
export type EdgeType = (typeof EDGE_TYPES)[number];
export const EDGE_TYPE_DEF: Record<EdgeType, EdgeTypeDef> = {
  derived_from: { label: 'derived from', direction: 'derived revision → earlier input revision', acyclic: true, lineage: true, policy: 'DAG invariant; a new path back to source is rejected' },
  custody_successor: { label: 'custody successor of', direction: 'new custody action → prior action', acyclic: true, lineage: true, policy: 'No cycle; disputed parallel claims are preserved' },
  generated_by: { label: 'generated by', direction: 'evidence → activity', acyclic: false, lineage: true, policy: 'Typed join; interval consistency checked when known' },
  performed_by: { label: 'performed by', direction: 'activity → actor', acyclic: false, lineage: true, policy: 'Typed join; interval consistency checked when known' },
  reports: { label: 'reports', direction: 'assertion or event → related node', acyclic: false, lineage: false, policy: 'May cycle; traversals use visited IDs and limits' },
  correlates_with: { label: 'correlates with', direction: 'assertion or event → related node', acyclic: false, lineage: false, policy: 'May cycle; traversals use visited IDs and limits' },
  verified_by: { label: 'verified by', direction: 'evidence version → result', acyclic: false, lineage: false, policy: 'Must match immutable version and verification policy' },
  anchored_to: { label: 'anchored to', direction: 'evidence version → commitment', acyclic: false, lineage: false, policy: 'Must match immutable version; external proof scope shown independently' },
};

/** Engine G `support_status` labels and precedence (OD-G-6, open): earlier = weaker / more severe. */
export const SUPPORT_STATUS = vocab({
  UNRESOLVED: { label: 'Unresolved', tone: 'uncertain', description: 'Endpoint or basis cannot be resolved in scope.' },
  CONFLICTED: { label: 'Conflicted', tone: 'invalid', description: 'A competing claim or conflict record exists; both paths preserved.' },
  EXTERNAL_PENDING: { label: 'External pending', tone: 'unavailable', description: 'Depends on an external commitment not confirmed by a genuine integration.' },
  DECLARED: { label: 'Declared only', tone: 'pending', description: 'Asserted by an actor; no supporting evidence recorded. An edge is not truth.' },
  MISSING_SUPPORT: { label: 'Missing support', tone: 'missing', description: 'The cited supporting evidence is absent.' },
  INDEPENDENTLY_VERIFIED: { label: 'Independently verified', tone: 'verified', description: 'Supported by an independent verification result recorded for this edge.' },
  EVIDENCE_SUPPORTED: { label: 'Evidence-supported', tone: 'info', description: 'Supported by cited evidence; not independently verified.' },
});
export type SupportStatus = (typeof SUPPORT_STATUS.values)[number];

/** Engine G traversal completeness. */
export const COMPLETENESS = vocab({
  COMPLETE: { label: 'Complete within budget', tone: 'neutral', description: 'Every reachable link in the searched scope was expanded. Not a verification claim.' },
  PARTIAL: { label: 'Partial projection', tone: 'missing', description: 'A budget, withheld/unavailable node, foreign hop or missing endpoint stopped expansion.' },
  NOT_VISIBLE: { label: 'Not visible', tone: 'unavailable', description: 'Start node missing or outside the simulated scope (indistinguishable by design).' },
});
export type Completeness = (typeof COMPLETENESS.values)[number];

/** Engine G node availability. */
export const AVAILABILITY = vocab({
  AVAILABLE: { label: 'Available', tone: 'neutral', description: 'Node content available in scope.' },
  UNAVAILABLE: { label: 'Unavailable', tone: 'unavailable', description: 'Node content could not be read; links remain asserted.' },
  WITHHELD: { label: 'Withheld', tone: 'unavailable', description: 'Deliberately withheld from this scope; traversal stops here.' },
  TOMBSTONED: { label: 'Tombstoned', tone: 'neutral', description: 'Disposed under policy; permitted metadata retained.' },
});

/** Formats an untrusted token for text output (never markup). */
export function tokenLabel<K extends string>(v: Vocab<K>, input: unknown): string {
  const p = parseToken(v, input);
  return p.value ? v.meta[p.value].label : 'Unrecognised value';
}
