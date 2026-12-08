/**
 * Response contracts of the MEC04.02 product API (branch claude/hopeful-ramanujan-wxxgeb, commit
 * b70c1af0ba56bfada13df6faade7bfa9e3a850ef, product tree dfb7b9c4973a6e4ac2344c5374614d3c76848a21).
 *
 * Derived from product/src/veritrace/api.py, evidence.py, packages.py, registry/gateway.py and
 * registry/assurance.py, and checked against live responses of the isolated laboratory (TEST DOUBLE).
 * Status and reason values are decoded as bounded tokens (`code`) and mapped to display meaning in
 * ../domain/vocabulary.ts, so an unexpected server value is shown as "unrecognised", never as success.
 */
import {
  arr, bool, code, hex, int, isoTime, json, nullable, num, obj, opt, record, sha256hex, str, uuid,
  type Decoded,
} from './decode';

// ------------------------------------------------------------------ errors
export const ErrorBody = obj({
  error: obj({
    code: code,
    message: str,
    correlation_id: opt(str),
    detail: opt(record(json, 8)),
  }),
});
export type ErrorBody = Decoded<typeof ErrorBody>;

// ------------------------------------------------------------------ identity
export const Principal = obj({
  principal_id: uuid,
  username: str,
  display_name: opt(str),
  tenant: str,
  roles: arr(code, 32),
  operations: arr(code, 256),
});
export type Principal = Decoded<typeof Principal>;

export const LoginResponse = obj({
  token: str,
  token_type: code,
  expires_at: isoTime,
  principal: Principal,
});
export type LoginResponse = Decoded<typeof LoginResponse>;

// ------------------------------------------------------------------ evidence
export const EvidenceListItem = obj({
  evidence_id: uuid,
  source_id: str,
  media_type: str,
  original_name: opt(str),
  raw_sha256: sha256hex,
  size_bytes: int,
  state: code,
  received_at: isoTime,
  sealed_at: opt(isoTime),
  upstream_kind: opt(code),
  evidence_profile: opt(code),
  intent_id: opt(uuid),
  registry_status: code,
});
export type EvidenceListItem = Decoded<typeof EvidenceListItem>;
export const EvidenceList = obj({ items: arr(EvidenceListItem, 500) });

export const IntentSummary = obj({
  intent_id: uuid,
  subject_type: code,
  subject_id: uuid,
  state: code,
  reason: opt(code),
  tar_id: opt(str),
  registry_version: opt(int),
  upstream_kind: opt(code),
  evidence_profile: opt(code),
  created_at: isoTime,
  updated_at: isoTime,
  genuine_anchor: bool,
});
export type IntentSummary = Decoded<typeof IntentSummary>;

export const EvidenceDetail = obj({
  evidence_id: uuid,
  source_id: str,
  stream_id: str,
  epoch: int,
  media_type: str,
  original_name: opt(str),
  size_bytes: int,
  state: code,
  received_at: isoTime,
  acquired_at: opt(isoTime),
  sealed_at: opt(isoTime),
  published_at: opt(isoTime),
  raw_sha256: sha256hex,
  manifest: nullable(obj({
    manifest_id: uuid,
    schema: str,
    sha256: sha256hex,
    signature_hex: hex,
    key_id: str,
    signed_at: isoTime,
    canonical_json: str,
  })),
  chain: nullable(obj({
    stream_id: str,
    epoch: int,
    position: int,
    prev_head: sha256hex,
    head: sha256hex,
    key_id: str,
    created_at: isoTime,
  })),
  batch: nullable(obj({
    batch_id: uuid,
    state: code,
    size: int,
    root: nullable(sha256hex),
    sealed_at: opt(isoTime),
    leaf_index: int,
  })),
  registry_intents: arr(IntentSummary, 64),
  registry_status: code,
});
export type EvidenceDetail = Decoded<typeof EvidenceDetail>;

/** POST /api/v1/evidence receipt (201 new, 200 replayed). */
export const IntakeReceipt = obj({
  intake_id: opt(uuid),
  evidence_id: uuid,
  state: code,
  raw_sha256: sha256hex,
  size_bytes: int,
  received_at: isoTime,
  replayed: bool,
});
export type IntakeReceipt = Decoded<typeof IntakeReceipt>;

// ------------------------------------------------------------------ registry
export const Intent = obj({
  intent_id: uuid,
  subject_type: code,
  subject_id: uuid,
  profile: str,
  state: code,
  reason: opt(code),
  tar_id: opt(str),
  registry_version: opt(int),
  writer_scope: opt(str),
  created_at: isoTime,
  updated_at: isoTime,
  upstream_kind: code,
  evidence_profile: code,
  genuine_anchor: bool,
  payload_sha256: sha256hex,
  payload: str,
});
export type Intent = Decoded<typeof Intent>;
export const IntentList = obj({ items: arr(Intent, 500), configured: bool });

export const Attempt = obj({
  attempt_no: int,
  kind: code,
  state: code,
  http_status: opt(int),
  error: opt(str),
  observations: opt(json),
  started_at: isoTime,
  completed_at: opt(isoTime),
  response_sha256: opt(sha256hex),
});
export type Attempt = Decoded<typeof Attempt>;

export const Binding = obj({
  tar_id: opt(str),
  registry_version: opt(int),
  chain_id: opt(int),
  contract_address: opt(str),
  chain_index: opt(int),
  block_number: opt(int),
  block_hash: opt(str),
  code_sha256: opt(str),
  status: code,
  upstream_kind: opt(code),
  evidence_profile: opt(code),
  tx_hash: opt(str),
  receipt_status: opt(str),
  log_index: opt(int),
  genesis_hash: opt(str),
  confirmations: opt(int),
  confirmation_status: opt(code),
  registry_receipt_id: opt(str),
  observed_at: isoTime,
});
export type Binding = Decoded<typeof Binding>;

export const AssuranceDimension = obj({ dimension: code, status: code, detail: opt(str) });
export type AssuranceDimension = Decoded<typeof AssuranceDimension>;

export const Requalification = obj({
  requalification_id: uuid,
  status: code,
  outcome: opt(code),
  classification: opt(code),
  reason: str,
  requested_by: opt(uuid),
  original_state: code,
  original_reason: opt(code),
  ref_tx_hash: opt(str),
  dispatches_before: opt(int),
  dispatches_after: opt(int),
  started_at: isoTime,
  completed_at: opt(isoTime),
});
export type Requalification = Decoded<typeof Requalification>;

export const Disposition = obj({
  intent_state: code,
  intent_reason: opt(code),
  latest_requalification: opt(code),
  product_disposition: code,
  genuine: bool,
});
export type Disposition = Decoded<typeof Disposition>;

export const IntentDetail = obj({
  intent_id: uuid,
  subject_type: code,
  subject_id: uuid,
  profile: str,
  state: code,
  reason: opt(code),
  tar_id: opt(str),
  registry_version: opt(int),
  writer_scope: opt(str),
  created_at: isoTime,
  updated_at: isoTime,
  upstream_kind: code,
  evidence_profile: code,
  genuine_anchor: bool,
  payload_sha256: sha256hex,
  payload: str,
  attempts: arr(Attempt, 500),
  bindings: arr(Binding, 100),
  assurance: arr(AssuranceDimension, 32),
  requalifications: arr(Requalification, 100),
  disposition: Disposition,
});
export type IntentDetail = Decoded<typeof IntentDetail>;

export const ReconcileAccepted = obj({ intent_id: uuid, reconciliation: code });

export const Batch = obj({
  batch_id: uuid,
  state: code,
  tree_alg: str,
  size: int,
  root: nullable(sha256hex),
  sealed_at: opt(isoTime),
});
export type Batch = Decoded<typeof Batch>;
export const BatchList = obj({ items: arr(Batch, 500) });

// ------------------------------------------------------------------ packages and verification
export const PackageSummary = obj({
  package_id: uuid,
  evidence_id: uuid,
  state: code,
  package_sha256: opt(sha256hex),
  size_bytes: opt(int),
  includes_registry: bool,
  includes_merkle: bool,
  created_at: isoTime,
});
export type PackageSummary = Decoded<typeof PackageSummary>;
export const PackageList = obj({ items: arr(PackageSummary, 500) });

export const VerificationRunSummary = obj({
  run_id: uuid,
  host_kind: code,
  state: code,
  disposition: opt(code),
  exit_code: opt(int),
  created_at: isoTime,
  completed_at: opt(isoTime),
});
export type VerificationRunSummary = Decoded<typeof VerificationRunSummary>;

export const PackageDetail = obj({
  package_id: uuid,
  evidence_id: uuid,
  state: code,
  package_sha256: opt(sha256hex),
  size_bytes: opt(int),
  includes_registry: bool,
  includes_merkle: bool,
  requested_by: opt(uuid),
  approved_by: opt(uuid),
  approved_at: opt(isoTime),
  released_at: opt(isoTime),
  created_at: isoTime,
  verification_runs: arr(VerificationRunSummary, 200),
});
export type PackageDetail = Decoded<typeof PackageDetail>;

export const VerifierCheck = obj({
  id: code,
  outcome: code,
  reason: opt(code),
  required: bool,
  detail: opt(str),
  observed: opt(json),
});
export type VerifierCheck = Decoded<typeof VerifierCheck>;

/**
 * Verification report. `package.path` (a server filesystem path) is deliberately NOT declared, so it is
 * dropped by the decoder and can never reach the DOM (F03 backend requirement BR-F03-04 asks the
 * producer to stop returning it).
 */
export const VerificationReport = obj({
  schema: str,
  verifier: obj({ name: str, version: str, source_sha256: opt(sha256hex), independent_of_producer: opt(bool) }),
  package: obj({ sha256: sha256hex }),
  trust_configuration_sha256: opt(sha256hex),
  profile: code,
  offline: opt(bool),
  checks: arr(VerifierCheck, 500),
  disposition: opt(code),
  genuine_anchoring: opt(bool),
});
export type VerificationReport = Decoded<typeof VerificationReport>;

const UnavailableVerificationReport = obj({ error: str, checks: arr(VerifierCheck, 0) });

export const VerificationRun = obj({
  run_id: uuid,
  state: code,
  disposition: opt(code),
  exit_code: opt(int),
  report: nullable((value, path) => {
    if (typeof value === 'object' && value !== null && 'error' in value && !('schema' in value)) {
      UnavailableVerificationReport(value, path);
      return null;
    }
    return VerificationReport(value, path);
  }),
});
export type VerificationRun = Decoded<typeof VerificationRun>;

// ------------------------------------------------------------------ audit, identity, health
export const AuditEntry = obj({
  seq: int,
  occurred_at: isoTime,
  principal_id: opt(uuid),
  action: code,
  resource_type: opt(code),
  resource_id: opt(str),
  outcome: code,
  correlation_id: opt(str),
  detail: opt(json),
  purpose: opt(str),
  policy_version: opt(str),
  entry_hash: sha256hex,
});
export type AuditEntry = Decoded<typeof AuditEntry>;
/** audit.verify_chain(): `{valid, entries, head}` or, when broken, `{valid: false, entries, first_invalid_seq}`. */
export const AuditChain = obj({ valid: bool, entries: int, head: opt(sha256hex), first_invalid_seq: opt(int) });
export type AuditChain = Decoded<typeof AuditChain>;
/** `next_before_seq` is present only when a server filter was sent (MEC05 IF-30); it is the cursor for the next page. */
export const AuditList = obj({ items: arr(AuditEntry, 1000), chain: AuditChain, next_before_seq: opt(int) });

export const UserRow = obj({
  username: str,
  display_name: opt(str),
  kind: code,
  state: code,
  roles: opt(arr(code, 32)),
  membership_state: opt(code),
});
export type UserRow = Decoded<typeof UserRow>;
export const UserList = obj({ items: arr(UserRow, 1000) });

const Dependency = obj({ status: code });
export const Readiness = obj({
  ready: bool,
  profile: str,
  version: str,
  dependencies: record(json, 32),
});
export type Readiness = Decoded<typeof Readiness>;

export const SystemHealth = obj({
  ready: bool,
  profile: str,
  version: str,
  dependencies: record(json, 32),
  counts: arr(obj({ category: code, state: code, n: num }), 500),
  audit_chain: AuditChain,
  work_recent: arr(obj({ kind: code, state: code, attempts: int, last_error: opt(str), updated_at: isoTime }), 200),
  metrics_note: opt(str),
});
export type SystemHealth = Decoded<typeof SystemHealth>;

/** Each readiness dependency is decoded individually so one odd entry does not hide the others. */
export const DependencyStatus = Dependency;
