/**
 * Response contracts of the MEC05 routes (`api_version: mec05.v1`). F03.01.
 *
 * Source: branch feature/veritrace-mec05-forensics-provenance-custody @ ce489385145c542d5632a876d0c9be9d9988379d
 * (qualified product tree 8e0b1d30f4c337f2517955dfb2d3954c28a2ac37): product/src/veritrace/api_forensics.py,
 * forensics/service.py, provenance.py and custody.py, docs/reports/MEC05_API_CONTRACTS.md, and responses captured
 * from the isolated laboratory (TEST DOUBLE upstream) in src/live/api/__contract__/mec05-samples.json.
 *
 * Rules (F03_MEC05_INTEGRATION_REQUIREMENTS.md C7):
 * - every MEC05 JSON body must carry `api_version === "mec05.v1"`; anything else is MALFORMED_RESPONSE;
 * - every MEC05 document must carry its exact `schema` literal; anything else is MALFORMED_RESPONSE;
 * - unknown extra fields are dropped by the decoder and never reach the DOM;
 * - status, kind and reason values are bounded tokens mapped to display meaning in ../domain/mec05.ts, so an
 *   unexpected value is shown as unrecognised, never as success.
 */
import {
  DecodeError, arr, bool, code, int, isoTime, json, literal, nullable, obj, opt, record, sha256hex, str, uuid,
  type Decoded, type Decoder,
} from './decode';

export const MEC05_API_VERSION = 'mec05.v1';

export const SCHEMA = {
  custodyTimeline: 'veritrace.custody-timeline/v1',
  provenanceProjection: 'veritrace.provenance-projection/v1',
  forensicTimeline: 'veritrace.forensic-timeline/v1',
  forensicExport: 'veritrace.forensic-examination-export/v1',
  custodyCheck: 'veritrace-lab.custody-check-report/v1',
} as const;

/** Wraps an object decoder: the body must also carry `api_version: "mec05.v1"` (C7). */
function v1<S extends Record<string, Decoder<unknown>>>(shape: S) {
  return obj({ ...shape, api_version: literal(MEC05_API_VERSION) });
}

/** A field that must equal one exact literal (document schema identifiers). */
const exactly = <const T extends string>(value: T): Decoder<T> => literal(value);

/** A pair [lo, hi] of integer milliseconds, lo <= hi. */
const interval: Decoder<[number, number]> = (v, p) => {
  const a = arr(int, 2)(v, p);
  if (a.length !== 2) throw new DecodeError(p, '[lo, hi]', `${a.length} items`);
  if (a[0]! > a[1]!) throw new DecodeError(p, 'lo <= hi', `${a[0]} > ${a[1]}`);
  return [a[0]!, a[1]!];
};

/** A bounded typed reference such as `observation:<uuid>` or `custody_action:<uuid>`. */
export const ref: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!/^[a-z_]{1,32}:[0-9a-f-]{36}$/i.test(s)) throw new DecodeError(p, 'typed reference <kind>:<uuid>', JSON.stringify(s.slice(0, 48)));
  return s;
};

const Actor = obj({ principal_id: uuid, username: str });
export type Actor = Decoded<typeof Actor>;

// ------------------------------------------------------------------ forensics (IF-11)
const Assignment = obj({ principal_id: uuid, username: str, assigned_by: opt(uuid), assigned_at: isoTime, active: bool, revoked_at: opt(isoTime) });
const ScopeItem = obj({ evidence_id: uuid, version: int, sha256_fixed: sha256hex, added_at: isoTime });
const RunSummary = obj({
  run_id: uuid, run_version: int, status: code, recipe_id: str, tool_version: str, output_sha256: opt(sha256hex),
  reproduction_of: opt(uuid), reproduction_outcome: opt(code), started_by: uuid, completed_at: opt(isoTime),
});
export type RunSummary = Decoded<typeof RunSummary>;
const FindingShape = {
  finding_id: uuid, lineage_id: uuid, revision: int, statement: str, basis: code, support_status: code, verification: str,
  supporting_refs: arr(ref, 64), uncertainty: str, interval_ms: opt(interval), asserted_by: uuid, asserted_at: isoTime,
};
export const Finding = obj(FindingShape);
export type Finding = Decoded<typeof Finding>;
const Parent = obj({ id: uuid, type: code, sha256: sha256hex });
const DerivedShape = {
  derived_id: uuid, version: int, examination_id: uuid, run_id: opt(uuid), parents: arr(Parent, 64), transformation: str,
  tool: obj({ name: str, version: str }), purpose: str, media_type: str, sha256: sha256hex, size_bytes: int, created_by: uuid,
  created_at: isoTime, provenance_node_id: opt(uuid), relation_to_original: str,
};
export const Derived = obj(DerivedShape);
export type Derived = Decoded<typeof Derived>;
const TimelineRevision = obj({ timeline_id: uuid, revision: int, content_sha256: sha256hex, published_by: uuid, published_at: isoTime });
const Lifecycle = obj({ revision: int, from_status: opt(code), to_status: code, actor_id: uuid, reason: opt(str), occurred_at: isoTime });

const ExaminationShape = {
  examination_id: uuid, title: str, purpose: str, status: code, revision: int, created_by: uuid, created_at: isoTime,
  assignments: arr(Assignment, 64), evidence_scope: arr(ScopeItem, 200), runs: arr(RunSummary, 200), findings: arr(Finding, 500),
  derived_artifacts: arr(Derived, 500), timelines: arr(TimelineRevision, 200), lifecycle_history: arr(Lifecycle, 500), disclaimer: str,
};
const ExaminationBody = obj(ExaminationShape);
export type Examination = Decoded<typeof ExaminationBody>;
export const ExaminationDetail = v1(ExaminationShape);
/** POST create: detail plus `replayed` (201 created, 200 replayed). */
export const ExaminationCreated = v1({ ...ExaminationShape, replayed: bool });

export const ExaminationListItem = obj({ examination_id: uuid, title: str, status: code, revision: int, created_at: isoTime, evidence_count: int, run_count: int });
export type ExaminationListItem = Decoded<typeof ExaminationListItem>;
export const ExaminationList = v1({
  items: arr(ExaminationListItem, 200),
  evidence_filter: opt(uuid),
  limit_reached: opt(bool),
});

const Observation = obj({
  observation_id: uuid, evidence_id: opt(uuid), ordinal: int, kind: code, outcome: code, value: opt(json), clock_source: opt(str),
  interval_ms: opt(interval), basis: literal('TOOL_OBSERVATION'),
});
export type Observation = Decoded<typeof Observation>;
export const RunDetail = v1({
  run_id: uuid, examination_id: uuid, run_version: int, status: code, tool: obj({ name: str, version: str }), recipe: obj({ id: str, sha256: sha256hex }),
  inputs: arr(obj({ evidence_id: uuid, version: int, sha256: sha256hex }), 200), output_sha256: opt(sha256hex), reproduction_of: opt(uuid),
  reproduction_outcome: opt(code), started_by: uuid, started_at: isoTime, completed_at: opt(isoTime), observations: arr(Observation, 2000),
  report_derived_ids: arr(uuid, 64), conflicts: arr(json, 200),
});
export type RunDetail = Decoded<typeof RunDetail>;
export const RunCreated = RunDetail;
export const FindingCreated = v1(FindingShape);
export const DerivedCreated = v1(DerivedShape);

const TimelineEntry = obj({ ref: ref, kind: code, evidence_id: opt(uuid), interval_ms: opt(interval), clock_source: opt(str), outcome: code, basis: code });
const TimelineContent = obj({
  schema: exactly(SCHEMA.forensicTimeline), examination_id: uuid, entries: arr(TimelineEntry, 5000),
  definite_order: arr(arr(ref, 2), 20_000), unresolved_pairs: arr(arr(ref, 2), 20_000), pair_lists_truncated: bool, conflicts: arr(json, 500), rule: str,
});
export const ForensicTimeline = v1({ content: TimelineContent, content_sha256: sha256hex, published: bool, timeline_id: opt(uuid), revision: opt(int) });
export type ForensicTimeline = Decoded<typeof ForensicTimeline>;

export const ForensicExport = v1({
  export: obj({
    schema: exactly(SCHEMA.forensicExport), examination: ExaminationBody, exported_by: uuid,
    contains_original_bytes: literal_false(), disclaimer: str,
  }),
  export_sha256: sha256hex,
});
export type ForensicExport = Decoded<typeof ForensicExport>;
function literal_false(): Decoder<false> {
  return (v, p) => {
    if (v !== false) throw new DecodeError(p, 'false (an export never contains original bytes)', JSON.stringify(v));
    return false;
  };
}

/** Examination history: audit rows WITHOUT entry_hash (the forensic history projection omits it). */
export const HistoryEntry = obj({
  seq: int, occurred_at: isoTime, principal_id: opt(uuid), action: code, resource_type: opt(code), resource_id: opt(str), outcome: code,
  correlation_id: opt(str), detail: opt(json),
});
export type HistoryEntry = Decoded<typeof HistoryEntry>;
export const ExaminationHistory = v1({ items: arr(HistoryEntry, 1000) });

// ------------------------------------------------------------------ provenance (IF-12)
const NodeShape = {
  node_id: uuid, type: code, key: str, version: opt(int), digest: opt(sha256hex), interval_ms: opt(interval), subject_node_id: opt(uuid),
  availability: code, depth: opt(int), registered_at: opt(isoTime),
};
export const ProvenanceNode = obj(NodeShape);
export type ProvenanceNode = Decoded<typeof ProvenanceNode>;
export const NodeView = v1(NodeShape);

export const ProvenanceEdge = obj({
  edge_id: uuid, assertion_version: int, type: code, source: uuid, target: uuid, evidence_node_id: opt(uuid), asserting_actor: uuid,
  confidence_basis: code, support_status: code, disposition: code, causal: bool, receipt_time_ms: opt(int), event_interval_ms: opt(interval),
});
export type ProvenanceEdge = Decoded<typeof ProvenanceEdge>;

export const Conflict = obj({
  conflict_id: uuid, category: code, refs: arr(ref, 64), detail: opt(str), status: code, raised_by: opt(uuid), raised_at: isoTime,
});
export type Conflict = Decoded<typeof Conflict>;

export const TRUNCATION_REASONS = ['DEPTH', 'FANOUT', 'NODE_BUDGET', 'WITHHELD', 'CROSS_SCOPE_HOP', 'HYDRATION_BOUND'] as const;
const Truncation = obj({ node_id: opt(uuid), reason: code });

export const Projection = v1({
  schema: exactly(SCHEMA.provenanceProjection), start: uuid, direction: literal('forward', 'reverse'), edge_types: arr(code, 8),
  budget: obj({ max_depth: int, max_nodes: int, max_fanout: int }), completeness: code, truncated: arr(Truncation, 5000),
  nodes: arr(ProvenanceNode, 5000), edges: arr(ProvenanceEdge, 25_000), unavailable: arr(uuid, 5000), conflicts: arr(Conflict, 1000),
  engine: str, open_decisions: arr(code, 32), note: str, projection_sha256: sha256hex,
});
export type Projection = Decoded<typeof Projection>;

export const EdgeAppended = v1({ edge_id: uuid, disposition: code, reason: code, conflict_ids: opt(arr(uuid, 64)) });
export type EdgeAppended = Decoded<typeof EdgeAppended>;
export const ConflictCreated = v1({ conflict_id: uuid });
export const ConflictReviewed = v1({ conflict_id: uuid, status: code, review_id: uuid });
/** The tenant-wide list omits raised_by; the per-ref list includes it (both decode). */
export const ConflictList = v1({ items: arr(Conflict, 200) });
export const Consistency = v1({
  status: code, engine_consistent: opt(bool), nodes: int, edges: opt(int), reason: opt(str),
  violations: opt(arr(obj({ kind: code, refs: arr(str, 64) }), 200)), incomplete_provenance: opt(arr(obj({ kind: code, refs: arr(str, 64) }), 200)),
  engine: opt(str),
});
export type Consistency = Decoded<typeof Consistency>;

// ------------------------------------------------------------------ custody (IF-13)
const Approval = obj({ decision: code, approver: Actor, reason: str, valid_until: opt(isoTime), decided_at: isoTime, intent_sha256: sha256hex });
const ActionShape = {
  action_id: uuid, evidence_id: uuid, evidence_version: int, evidence_sha256: sha256hex, kind: code, state: code, predecessor_id: opt(uuid),
  corrects_action_id: opt(uuid), requested_by: Actor, recipient: opt(Actor), storage_location: opt(str), reason: str, request_sha256: sha256hex,
  proposed_at: isoTime, approval: nullable(Approval), recorded_by: opt(Actor), recorded_at: opt(isoTime), disputed_at: opt(isoTime),
  dispute_conflict_id: opt(uuid), correlation_id: opt(str),
};
export const CustodyAction = obj(ActionShape);
export type CustodyAction = Decoded<typeof CustodyAction>;
export const CustodyActionResponse = v1({ ...ActionShape, replayed: opt(bool) });
export const CustodyActionList = v1({ items: arr(CustodyAction, 200) });

const Assurance = obj({ custody: str, integrity: str, receipt_attestation: str, record_signature: str });
export type CustodyAssuranceStrings = Decoded<typeof Assurance>;
export const CustodyTimeline = v1({
  schema: exactly(SCHEMA.custodyTimeline), evidence_id: uuid, evidence_sha256: sha256hex,
  head: obj({ action_id: opt(uuid), revision: int, holder: opt(str), storage_location: opt(str), closed: bool }),
  status: code, recorded_chain: arr(uuid, 10_000),
  holders: arr(obj({ action_id: uuid, kind: code, state: code, holder_after: opt(str), recorded_at: opt(isoTime), recorded_by: opt(Actor) }), 10_000),
  actions: arr(CustodyAction, 10_000), disputed_actions: arr(uuid, 10_000), conflicts: arr(Conflict, 1000),
  /** Mandatory: a timeline without the four assurance notes is rejected (§5 negative case). */
  assurance: Assurance,
});
export type CustodyTimeline = Decoded<typeof CustodyTimeline>;

export const CustodySummary = v1({
  evidence_id: uuid, chain_state: code, head_action_id: opt(uuid), head_revision: int,
  action_counts: record(int),
});

/**
 * Independent custody-check report (CLI output, `python -m veritrace_verify custody-check`). It is never served by
 * the API; the console only inspects a local file the user selects. `verified` must be false and the disposition
 * can never be VERIFIED: a report that claims otherwise is rejected as contradictory (display rule 6).
 */
export const CustodyCheckReport: Decoder<CustodyCheck> = (v, p) => {
  const r = obj({
    schema: exactly(SCHEMA.custodyCheck), disposition: code, exit_code: int, verified: bool, scope: str,
    checks: arr(obj({ id: code, outcome: code, detail: opt(str), observed: opt(json) }), 200),
  })(v, p);
  if (r.verified !== false) throw new DecodeError(`${p ? `${p}.` : ''}verified`, 'false (custody records are unsigned; the check never verifies)', 'true');
  if (r.disposition === 'VERIFIED' || r.disposition === 'VALID') throw new DecodeError(`${p ? `${p}.` : ''}disposition`, 'INCONCLUSIVE or FAILED', r.disposition);
  return r;
};
export interface CustodyCheck {
  schema: typeof SCHEMA.custodyCheck; disposition: string; exit_code: number; verified: boolean; scope: string;
  checks: Array<{ id: string; outcome: string; detail: string | null; observed: unknown }>;
}

// ------------------------------------------------------------------ errors (C4)
/** Engine G rejection detail on 422 PROVENANCE_REJECTED: `reason` text and a bounded `witness` cycle path. */
export const RejectionDetail = obj({ reason: opt(code), witness: opt(arr(str, 64)) });
export type RejectionDetail = Decoded<typeof RejectionDetail>;
