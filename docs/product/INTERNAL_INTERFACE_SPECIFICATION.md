# Internal interface specification

The operations below are logical contracts with explicit authority, bytes or version scope, state and recovery. Public/product interfaces describe responsibilities before P09/P10 refine request schema and implementation acceptance. P02 documents provisional wire details for genuine external systems. The boundary tables preserve the dependency blockers separately.

## Common contract

| Concern | Shared rule |
| --- | --- |
| Context | A request carries actor or service context, an authorized tenant/scope or exact recipient projection, operation/correlation identity, purpose and schema revision. Mutations include expected object revision and stable scoped intent where applicable. For background work require local lease/fence and a current approved target. Verify context against server-resolved policy and resource ownership. |
| Read | Requested resource, exact version where relevant, policy, authorized projection, filters and cursor bind results. Interruption, staleness, missing records and withheld visibility are distinct internally. Denials use a sanitized outward response. |
| Mutate | Commit domain record, audit obligation and outbox intent atomically when data-plane effects are permitted. Authorized retries with the same normalized operation scope and payload reuse result. Conflicting intent/payload fails and is attributed. Transactional outbox does not make an external write atomic. |
| Results | Include operation/correlation ID, contract version, outcome, safe reason, eligible evidence references and relevant timing. Common classes are INVALID_INPUT, DENIED, NOT_VISIBLE, NOT_FOUND, CONFLICT, DUPLICATE, THROTTLED, MISSING, UNKNOWN, UNAVAILABLE, RETRYABLE, PENDING_EXTERNAL_CONTRACT, AMBIGUOUS, INDETERMINATE, INVALID_PROOF, UNTRUSTED and UNSUPPORTED_VERSION. They are internal semantic types. HTTP/wire encoding is refined in P09/P10 or approved upstream contract review. |
| Retry | Refresh/recheck explicit safe local reads within bounds. Retry local writes only with scope and deterministic effect protections. Pause and reconcile uncertain external writes before dispatch is considered again. Idempotency key must be scoped to tenant, operation, exact subject, expected effect and version. |
| Audit | Preserve actor/context, policy/time, action, object/version, correlation, attempt/fence, reason and allowed evidence ref. Keep raw evidence, private CTI, credentials and unredacted provider bodies out of ordinary telemetry. Security-required audit failure holds the corresponding effect. |

## IF-01 Tenant context and provisioning

**Public VERITRACE API and internal.** Provider M02. Authorized callers or consumers M01, M03, M04, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Provision or resolve tenant and active membership scope. |
| Input | Approved provisioning intent or authenticated principal, target tenant/recipient policy and expected tenant revision. |
| Output | Tenant ownership/current role context, proposed/active scope or typed denial/hold. |
| Validation and authorization | Verify actor, approving decision, current policy and tenant isolation. Tenant id alone conveys no access. |
| Idempotency and transaction | Provision by unique tenant intent; ownership/context updates and audit commit together. Read-only resolution uses consistent revision. |
| Error, retry and audit | Deny or conflict on foreign scope or version. Retry the same pre-effect intent or reread policy; log activation, role/version and disposition. |
| Capabilities | CAP-02-01, CAP-02-02 |

## IF-02 Principal and session lifecycle

**Public VERITRACE API and internal.** Provider M01. Authorized callers or consumers M02, M03, M05, M07, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Authenticate, enroll or revoke principal/session. |
| Input | Credential proof or approved enrollment/revocation with issuer, audience, session, tenant/recipient or service scope. |
| Output | Scoped principal and auth reference, deny or expiry/revocation state. |
| Validation and authorization | Verify issuer, exact audience, time/revocation and current grant. Services distinct from humans and named external recipients. |
| Idempotency and transaction | Enrollment intents stable; credential/session issuing is separately tracked and revocation has audit/outbox; no credential bytes in domain logs. |
| Error, retry and audit | Denied/unavailable fails closed; use approved reauthentication or reread revocation. Audit issuer/ref, intended scope and result. |
| Capabilities | CAP-01-01, CAP-01-02 |

## IF-03 Authorization and approval decision

**Internal service.** Provider M03. Authorized callers or consumers M01, M02, M04, M05, M06, M08, M09, M10, M11, M13, M14, M15, M16, M17, M18, M19, M20, M21, M22, M23, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Evaluate or record scoped approval for an exact operation. |
| Input | Authenticated actor or job, resource version, tenant/purpose classification, approval/intent digest and expected policy version. |
| Output | Permit projection or sanitized denial; distinct immutable approval state for requested action. |
| Validation and authorization | Check authority before effects and data reads. Enforce distinct requester/approver for sensitive action, including exact scope and version. |
| Idempotency and transaction | Read-only policy check per purpose/resource; approval id unique to intent/version and actor and recorded atomically with audit. |
| Error, retry and audit | Forbidden/stale no write. Fail closed on dependency unavailability and renew approval if changed. Record action and policy decision without raw data. |
| Capabilities | CAP-03-01, CAP-03-02 |

## IF-04 Asset registration and as-of alias resolution

**Public VERITRACE API and internal.** Provider M04. Authorized callers or consumers M05, M13, M15, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Register or resolve tenant asset context. |
| Input | Authorized tenant/id/type, owner/alias, comparison clock and expected version or lookup scope. |
| Output | Tenant asset version and exact alias resolution or unresolved/conflict. |
| Validation and authorization | Object access and tenant effective-time rules apply to all aliases, including collector context. |
| Idempotency and transaction | Mutation keyed by request and expected asset version. Use versioned records, preserve historical references. |
| Error, retry and audit | Conflict returns competing permitted refs, no silent merge. Reread exact context. Audit registration and changed effective alias. |
| Capabilities | CAP-04-01, CAP-04-02 |

## IF-05 Enrollment and collector profile

**Collector interface and internal.** Provider M05. Authorized callers or consumers M01, M04, M06, M14, ACT-COLLECTOR.

| Contract part | Required behavior |
| --- | --- |
| Operation | Enroll and read the authorized source/stream profile. |
| Input | Asset/source context, separate approval, collector principal and permitted epoch, clock and heartbeat expectations. |
| Output | Scoped enrollment and profile version or hold/rejection. |
| Validation and authorization | Mutual identity or approved authenticated transport, tenant-bound scope, key lifecycle and independently verified reset evidence. |
| Idempotency and transaction | Version enrollment and use fixed intent. Credential binding and announcement safely coordinated against referenced profile version. |
| Error, retry and audit | Stale/denied enrollment remains inactive. Rotate or reopen through approved request; audit approval, source context and effective profile. |
| Capabilities | CAP-05-01, CAP-05-02 |

## IF-06 Collector intake and durable evidence receipt

**Collector interface.** Provider M06. Authorized callers or consumers ACT-COLLECTOR, M05, M07, M08, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Accept evidence bytes, sequence or authenticated health with bounded scope. |
| Input | Transport-authenticated envelope, bytes/manifest scope, acquisition time and replay identity with permitted size and type. |
| Output | Previously recorded or newly durable intake receipt, conflicting attempt, pending or rejected result. |
| Validation and authorization | Check enrolled actor, tenant/source/stream/epoch and exact expected semantics, bounds and ownership. Preserve raw bytes unchanged. |
| Idempotency and transaction | Put protected bytes durably and verify digest before tenant metadata/outbox commit and acknowledgment. Dedup by stable replay identity; distinct digest is conflict. |
| Error, retry and audit | Reject or throttle; retry same logical request after network outage. Audit replay disposition, receipt and clock/version refs without raw payload. |
| Capabilities | CAP-05-02, CAP-06-01 |

## IF-07 Normalize accepted evidence and notify consumers

**Internal service and background.** Provider M06. Authorized callers or consumers M13, M14, M15, M23, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Produce a versioned normalized event or scoped parse outcome. |
| Input | Evidence ID/version/digest, approved parser, clock information and lease under same tenant. |
| Output | Structured derivative with input/output mapping and raw refs, or partial/unsupported observation. |
| Validation and authorization | Check exact original and parser allowlist, token/fence and scope before read and derived publish. |
| Idempotency and transaction | Operation dedup by input/parser version. Commit versioned observation plus downstream dispatch with intake linkage. |
| Error, retry and audit | Reject unsupported or retain partial parse, keeping original. Re-run with approved new version and evidence. Audit parser, refs and error category. |
| Capabilities | CAP-06-02, CAP-06-03 |

## IF-08 Publish, read and maintain vault evidence

**Public VERITRACE API and internal.** Provider M08. Authorized callers or consumers M06, M07, M09, M10, M11, M16, M20, M22, M23, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Promote verified staging, retrieve an exact version or apply approved retention. |
| Input | Scoped object reference and digest/encryption policy, clearance or recipient grant, purpose, hold/retention context. |
| Output | Immutable private object locator or scoped content, or classified access/retention/failure decision. |
| Validation and authorization | Deny through object, tenant, class and case/recipient rules. Match exact approved version and verify stored content. |
| Idempotency and transaction | Publication idempotent on evidence/version. Object store staging/readback precedes local metadata publication. Retention is scoped transaction with guard and audit. |
| Error, retry and audit | Unavailable/digest mismatch hold reference and restore verified asset. Retry allowed reads only; audit logs purpose, object/version and outcome without raw payload. |
| Capabilities | CAP-08-01, CAP-08-02, CAP-08-03 |

## IF-09 Seal signed manifest and resolve historical keys

**Internal service and verifier logic.** Provider M07. Authorized callers or consumers M01, M06, M08, M09, M11, M22, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Hash exact bytes, seal canonical manifest or resolve scoped historical public trust. |
| Input | Original evidence binding and strict unsigned manifest, authorized signer and key policy/checkpoint. |
| Output | Raw/manifest digests, detached signature, public key record and typed signer status. |
| Validation and authorization | Require current purpose authority and compatible version/algorithm; validate canonicalization plus trusted signer context, preserve exact metadata bytes. |
| Idempotency and transaction | Idempotency binds input digest, profile and signer intent; guard duplicate sign effects; store immutable manifest separate from source bytes. |
| Error, retry and audit | Reject shape/key or mark unavailable/untrusted. Recompute safe local digests; new signed version only with authority. Audit algorithm and key refs, never credential material. |
| Capabilities | CAP-07-01, CAP-07-02 |

## IF-10 Chain append and Merkle batch proof

**Internal service and background.** Provider M07. Authorized callers or consumers M06, M12, M22, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Append epoch chain, admit leaves, seal batch or return exact proof. |
| Input | Tenant/stream/epoch, manifest digests, expected head/order, deadline policy and proof lookup scope. |
| Output | Guarded checkpoint and immutable batch root/leaves or explicit feasibility/hold; exact index/count proof. |
| Validation and authorization | Validate epoch, approved scope, chaining policy and leaf ordering, verify tree proof bounds and visible metadata. |
| Idempotency and transaction | Serialize chain head update by tenant/epoch and freeze seal. Commit eligible batch and outbox intent consistently; separate signer coordinator later. |
| Error, retry and audit | Conflict, unsupported version or missed deadline produces explicit state without changing sealed root. Retry safe guarded append/authorized reads. Audit batch/receipt/deadline context. |
| Capabilities | CAP-07-03, CAP-07-04 |

## IF-11 Run authorized forensic examination

**Public VERITRACE API and background.** Provider M09. Authorized callers or consumers M08, M10, M11, M15, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Register read-only examination and derived findings/timeline. |
| Input | Exact evidence versions, authorized case, reviewer/purpose, tool version and recipe/interval bounds. |
| Output | Immutable examination, separate derivatives and signed/attributed findings with uncertainty. |
| Validation and authorization | Current evidence scope and safe tool profile before retrieval, execution and delivery. Versioned source clock/offset assumptions preserved. |
| Idempotency and transaction | Dedup by run intent, preserve checkpoints under authorized lease; commit findings and references together; object storage recovery separate. |
| Error, retry and audit | Unsupported/partial reading retains original. Retry scoped safe work after verifying authority/input. Audit examiner and tool versions, provenance and discrepancy. |
| Capabilities | CAP-09-01, CAP-09-02 |

## IF-12 Append and traverse typed provenance

**Public VERITRACE API and internal.** Provider M10. Authorized callers or consumers M09, M11, M15, M16, M19, M22, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Attach authorized assertion or resolve bounded path. |
| Input | Typed immutable endpoints, evidence and actor context, event/receipt interval or scoped traversal request. |
| Output | Appended assertion/conflict or constrained versioned projection with truncation. |
| Validation and authorization | Check both endpoint tenancy and allowed types/intervals; require authorization at every hop. |
| Idempotency and transaction | One logical assertion per immutable binding; atomically guard DAG/custody reachability for concurrent writes. Bounded versioned read cursor. |
| Error, retry and audit | Reject invalid/cyclic/foreign nodes, preserve disputed claims. Retry expected version or safe bounded query. Audit append/denial and scope. |
| Capabilities | CAP-10-01, CAP-10-02 |

## IF-13 Custody action and disclosure authority

**Public VERITRACE API and internal.** Provider M11. Authorized callers or consumers M03, M09, M10, M15, M22, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Propose, record or read exact custody transfer and receipt. |
| Input | Actor, intended action/recipient, item versions, predecessor/checkpoint and separate approval. |
| Output | Custody event, scope-fenced transfer or receipt assertion, dispute or typed deny. |
| Validation and authorization | Enforce identity, item/scope and expected predecessor. Separate recorded disclosure and actual acknowledgment evidence. |
| Idempotency and transaction | Stable action intent plus predecessor guard; commit custody and audit atomically. Receipt and external transfer are separate effects. |
| Error, retry and audit | Expired approval or uncertain receipt holds further action. Append correction or secure authorized resend with fresh authority. Audit requester, approver, actor and counterpart. |
| Capabilities | CAP-11-01, CAP-11-02 |

## IF-14 Registry durable commitment intent and result access

**Internal service and background.** Provider M12. Authorized callers or consumers M06, M07, M11, M17, M22, M23, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Queue approved projection, resolve observed status or admit reconciliation. |
| Input | Typed profile/context and expected TAR version, payload digest/bytes, authorization, signer/instance guard & durable operation ID. |
| Output | Immutable intent, scoped status/attempt references, verified binding or unresolved category. |
| Validation and authorization | Minimize payload, validate approved profile/wire environment, policy and scope. One shared write admission boundary for affected operations. |
| Idempotency and transaction | Write intent/outbox commit before provider effect. Only one admitted write sharing Registry persistence or signer scope. No assumed upstream idempotency. |
| Error, retry and audit | Unknown effect opens SM-05; only proven nonexecution and approval permit retry. Audit context, lease, profile, exact observation refs and outcome. |
| Capabilities | CAP-12-01, CAP-12-03, CAP-12-04 |

## IF-15 Compellio Registry transport

**External Compellio interface.** Provider Compellio Registry (via M12). Authorized callers or consumers M12, M22.

| Contract part | Required behavior |
| --- | --- |
| Operation | Create/update staged TAR, retrieve exact authorized current/history or receipt observations. |
| Input | Versioned admitted local payload/profile, verified adapter protocol revision and bounded scope for expected reference. |
| Output | Observed wire response, receipt and exact reference/version or classified unresolved dependency; no authoritative local result until checked. |
| Validation and authorization | Selected image/provenance, account isolation and known wire/byte bindings from approved runtime. Check ID encoding, bounds, authorization and current vs historical mode. |
| Idempotency and transaction | Use internal intent for lifecycle. Provider calls are outside PostgreSQL; writes coordinated across actual instance/signer scope and read/reconcile after uncertainty. |
| Error, retry and audit | Unknown wire, ambiguous write, unavailable or incompatible exact payload returns pending/indeterminate. Retry bounded read only by default. Redacted version/receipt evidence and aggregate health. |
| Capabilities | CAP-12-01, CAP-12-02, CAP-12-03 |

## IF-16 Independent chain observation

**External Compellio support boundary and verifier.** Provider Authorized chain RPC (M12 and separate M22 configuration). Authorized callers or consumers M12, M22, M17.

| Contract part | Required behavior |
| --- | --- |
| Operation | Read independently trusted chain state for exact authorized TAR/checksum scope. |
| Input | Trusted chain identity/checkpoint and contract address, known explicit index/mapping and exact expected digest scope. |
| Output | Observed fixed-width checksum and block/ref, policy result or invalid/missing/unavailable/indeterminate. |
| Validation and authorization | Validate the chain ID and independent chain context and ABI scope from approved observations. Never substitute current index or unrelated network. |
| Idempotency and transaction | Read-bound operation has no chain mutation. Capture exact observation and local proof result atomically in the check record. |
| Error, retry and audit | RPC retry only in bounded authorized network/checkpoint. Unavailable and unresolved mapping preserve scope. Audit timestamps and protected checkpoint refs. |
| Capabilities | CAP-12-04, CAP-22-02 |

## IF-17 Transactional outbox and job effects

**Background processing and internal.** Provider M24 job control and scoped domain owners. Authorized callers or consumers M06, M07, M12, M17, M18, M19, M20, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Commit work event and acquire bounded worker lease or resume eligible job. |
| Input | Exact domain intent, tenant scope, expected state, approved handler, incarnation/fence and safe retry classification. |
| Output | Durable work identity, lease/attempt and confirmed result/reconcile/hold outcome. |
| Validation and authorization | Restrict handler and tenant per operation. Revalidate permission/lease before each external or sensitive side effect. TX/event scope must match. |
| Idempotency and transaction | Domain update and outbox in same local database transaction. Consumer deduplicates logically and stores effect disposition. External writes reconcile when uncertain. |
| Error, retry and audit | Stale fence and failed guard prevent commit. Retry bounded safe local effects or hold. Audit attempt, leased scope and evidence of safe disposition. |
| Capabilities | CAP-06-03, CAP-12-03, CAP-24-02 |

## IF-18 Authorized SOC queries and rule evaluation

**Public VERITRACE API and background.** Provider M13. Authorized callers or consumers M04, M06, M14, M15, M16, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Query scope and apply an approved rule version to a fixed observation window. |
| Input | Tenant case and permitted event/asset scope, cursor/time window, detector revision and derived evidence refs. |
| Output | Permitted projection or typed detection with evidence references and observed coverage. |
| Validation and authorization | Check role, tenant/scope, snapshot and rule/resource bounds before prefiltered query. Evidence downstream remains attributable. |
| Idempotency and transaction | Read with versioned cursor; event/Rule-window-evaluation key dedups result before event dispatch. |
| Error, retry and audit | Unsupported evidence/rule or lag → classified scoped incomplete. Safe requery or restart fixed input approved job. Audit query scope/correlation and rule revision. |
| Capabilities | CAP-13-01, CAP-13-02 |

## IF-19 Alert and gap state interface

**Public VERITRACE API and background.** Provider M14. Authorized callers or consumers M05, M06, M13, M15, M21, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Ingest candidate, review alert, and evaluate observable gap against current scope. |
| Input | Approved detector result or accepted epoch/time/liveness input, actor/purpose and expected state/version. |
| Output | Deduped alert or gap classification, evidence/policy refs and permissible state transition. |
| Validation and authorization | Validate tenant evidence and allowed triage/expectation state before transition. Keep sequence/health and statistical assertions distinct. |
| Idempotency and transaction | Unique intake or evaluation intent with exact evidence and guarded revision; atomic state/audit/outbox update per alert or scoped gap revision. |
| Error, retry and audit | Stale role or conflict denies mutation; missing signals produce unknown/hold. Retry safe reads or append authorized refinement. Audit state/basis and scope. |
| Capabilities | CAP-14-01, CAP-14-02, CAP-14-03 |

## IF-20 Incident work and evidence linkage

**Public VERITRACE API and internal.** Provider M15. Authorized callers or consumers M09, M10, M11, M13, M14, M16, M21, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Open, assign, revise and review an investigation or propose authorized handoff. |
| Input | Tenant case, attributable trigger or result, actor/profile/access scope, expected revision and exact evidence refs. |
| Output | Current case/finding revision, status, authorized review/handoff intent or denied/hold. |
| Validation and authorization | Check indexed evidence/case ownership, precise decision and actor, duties separated for sensitive operations. |
| Idempotency and transaction | Write guarded by case and finding version. Commit conclusion/disposition and audit; disclosure lifecycle belongs to M11/M23. |
| Error, retry and audit | Stale version or absent evidence yields conflict/awaiting evidence. Refresh or amend via authorized case version. Audit assignment and case state change. |
| Capabilities | CAP-15-01, CAP-15-02 |

## IF-21 Private CTI intake, assessment and correlation

**Public VERITRACE API and internal.** Provider M16. Authorized callers or consumers M13, M15, M17, M19, M21, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Store and resolve private CTI versions, quality factors and scoped matches. |
| Input | Authorized CTI object or assessment scope, source/class/time, exact asserted version and eligible event refs. |
| Output | Accepted/quarantined indicator, factor assessment or evidence-linked match/conflict. |
| Validation and authorization | Enforce collection and tenant visibility, shape, origins, freshness and trusted/untrusted distinctions. |
| Idempotency and transaction | Unique version per tenant/collection/source. Store conflicts atomically with version ref. Cross-component calls use versioned references. |
| Error, retry and audit | Malformed input/conflict isolated; safe read retries and append corrections under authority. Audit source, approved purpose, version and class. |
| Capabilities | CAP-16-01, CAP-16-02, CAP-16-03 |

## IF-22 Genuine BCBCTI TAXII communication

**External Compellio interface.** Provider Genuine BCBCTI (via M17). Authorized callers or consumers M17, M22.

| Contract part | Required behavior |
| --- | --- |
| Operation | Submit private STIX 2.1 object and monitor per-item status and manifest via TAXII 2.1. |
| Input | Frozen authorized object/version, allowed collection/route, exact protected intent and selected checked profile/wire policy. |
| Output | Observed acceptance or state/manifest response and exact STIX-to-TAR evidence, or explicit unresolved dependency. |
| Validation and authorization | Keep collection private, use approved transport scope and source/image policy. Validate object version/receipt/manifest within tested boundaries. |
| Idempotency and transaction | Provider external to PostgreSQL. Durable submit intent pre-effects and immutable observation journal. Enforce shared Registry admission before mutation. |
| Error, retry and audit | Batch partial, ambiguous, unavailable or unresolved per-item outcomes are distinct. Resume bounded authorized reads, never blind resend. Audit source/object version and allowed target. |
| Capabilities | CAP-17-01, CAP-17-02, CAP-17-03 |

## IF-23 CTI share and exact linkage in product

**Internal service and background.** Provider M17. Authorized callers or consumers M12, M16, M22, M23, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Request authorized disclosure, query share or read exact object-to-TAR binding. |
| Input | Current publication approval, private object/version, purpose, collection and provider evidence. |
| Output | Durable workflow state, exact scoped binding and separately qualified digest results or missing/unavailable/ambiguous. |
| Validation and authorization | Authorize exact collection membership and object/version; separate local CTI authority from external scope and digest check. |
| Idempotency and transaction | Bind one intent per exact effective release scope. Commit state and audit/dispatch atomically; correlate provider status via read observations. |
| Error, retry and audit | Unverified status, manifest or privacy causes hold and authorized reconciliation, append expiry without altering older bindings. Audit sanitized attempts and disposition. |
| Capabilities | CAP-17-01, CAP-17-02, CAP-17-03 |

## IF-24 ML training, inference and drift

**Background processing and internal.** Provider M18. Authorized callers or consumers M13, M14, M21, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Train authorized candidate, score approved input or monitor model scope. |
| Input | Qualified tenant dataset/labels, approved allowed feature and model versions, split/lease settings and purpose. |
| Output | Versioned model/evaluation, inference or explicit unknown/drift state. |
| Validation and authorization | Authorized lineage and dataset policy; seal holdouts and guard feature/model scope. Human approval before promotion. |
| Idempotency and transaction | Stable dataset/recipe/split/intent refs; store model artifact and scoped run results with audit; repository atomic publish only after evidence persisted. |
| Error, retry and audit | Abstain on unsupported inputs or unapproved model. Re-evaluate with new version/versioned fallback and audit error/status/lineage. No automatic promotion. |
| Capabilities | CAP-18-01, CAP-18-02, CAP-18-03 |

## IF-25 NLP extraction and relation attribution

**Background processing and internal.** Provider M19. Authorized callers or consumers M08, M15, M16, M20, M21, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Extract typed entities and indicators or normalize/attribute relation. |
| Input | Authorized text snapshot, bytes-to-character mapping, purpose and versioned pipeline settings. |
| Output | Typed spans and structured extraction or relation, uncertainty, abstention or partial/error status. |
| Validation and authorization | Recheck tenant/visibility before obtaining text and before exposing results; validate offset/scope, normalization and kind. |
| Idempotency and transaction | Exact job and extractor recipe key dedups optional repeat; commit derived artifact and original refs without mutation. |
| Error, retry and audit | Unsupported encoding or ambiguous extraction remains explicit. Safe fallback records method and scope; audit actor, source/offset and error without arbitrary raw text. |
| Capabilities | CAP-19-01, CAP-19-02 |

## IF-26 Authorized retrieval and cited explanation

**Public VERITRACE API and background.** Provider M20. Authorized callers or consumers M03, M15, M16, M19, M21, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Request scoped retrieval, explanation or report draft under nonprivileged policy. |
| Input | Case/purpose and current version-bound grant, approved corpus/query/model/prompt context and protected deterministic results. |
| Output | Versioned quotes/source spans, grounded claims or refusal, validation/review attestation or unavailable. |
| Validation and authorization | Filter tenant before ranking, recheck sources before hydration and delivery, untrusted text and tool restrictions, human consequential-use approval. |
| Idempotency and transaction | Scoped job with immutable snapshot and generation attempt refs. Read-only retrieval and separate review/mutation; tenant-specific cache if approved. |
| Error, retry and audit | Invalid citations or leaks are withheld, unavailable can use approved extractive/failure path. Audit lawfully permitted claim refs, abstention, review and scope. |
| Capabilities | CAP-20-01, CAP-20-02 |

## IF-27 Trust and separate risk analysis

**Public VERITRACE API and internal.** Provider M21. Authorized callers or consumers M13, M14, M15, M18, M20, M22, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Evaluate per-dimension trust policy and separate threat/asset risk. |
| Input | Versioned authorized evidence, proof observations, auth and completeness facts, attributed model/CTI and predeclared policy. |
| Output | Immutable T vector and separate risk with reasons, scope, unknowns and bound related evidence. |
| Validation and authorization | Protected deterministic results, explicit unknown/conflict/failed states, permissions on supporting refs and access filters. |
| Idempotency and transaction | Snapshot and policy identify repeatable evaluation; persist assessment and audit, never alter previous result or risk context. |
| Error, retry and audit | Unresolved input remains typed. Reassess under new authorized observations when available. Audit if proof fails and reason codes for dimensions. |
| Capabilities | CAP-21-01, CAP-21-02 |

## IF-28 Independently executable verifier

**Independent verifier interface.** Provider M22. Authorized callers or consumers ACT-VERIFIER, ACT-AUDITOR, M23.

| Contract part | Required behavior |
| --- | --- |
| Operation | Run authorized local and external checks without producer verdict authority. |
| Input | Exact package/ref, independently configured trust/policy and where needed approved separate Registry/RPC or CTI access. |
| Output | Per-check structured statuses with scoped immutable report and process disposition. |
| Validation and authorization | Bound input/path sizes and exact version; authorize references and network destinations independently and preserve private source policy. |
| Idempotency and transaction | Local and remote verification reads do not mutate evidence. Write optional local result under verifier scope; new observations create linked runs. |
| Error, retry and audit | Invalid/missing/untrusted/unavailable/indeterminate distinct. Retry only safe reads and keep prior results; audit local allowed run/inputs and network observations. |
| Capabilities | CAP-22-01, CAP-22-02, CAP-22-03 |

## IF-29 Controlled package export and recipient read

**Public VERITRACE API and internal.** Provider M23. Authorized callers or consumers M03, M08, M11, M15, M22, ACT-VERIFIER.

| Contract part | Required behavior |
| --- | --- |
| Operation | Compile, approve release and retrieve exact package slice. |
| Input | Exact allowed evidence/proof/cases, bound recipient grant, requested purpose, approval digest and package policy. |
| Output | Immutable versioned package or protected reference, receipt or explicit withheld/expired/incomplete state. |
| Validation and authorization | Verify exact audience, classification, version/digest and dual authority. Recipient grant does not expose source tenant listing. |
| Idempotency and transaction | Version packages by frozen scope, approval binds digest. Commit effective release intent and audit before external delivery; later receipt independent. |
| Error, retry and audit | Withhold invalid or stale grant, retry scoped authorized read, reconcile ambiguous external deliveries. Audit approval, actual recipient, access and retention. |
| Capabilities | CAP-23-02 |

## IF-30 Reports, audit and release evidence

**Public VERITRACE API and internal.** Provider M23. Authorized callers or consumers M11, M15, M20, M21, M22, M24, ACT-AUDITOR.

| Contract part | Required behavior |
| --- | --- |
| Operation | Build permitted report and audit evidence, record protocol/commercial and release preflight review. |
| Input | Actor/purpose and scopes, exact report type and references, independent review or required official source/verification fields. |
| Output | Versioned report/audit projection, evidence/decision dossier and review accountability. |
| Validation and authorization | Enforce read scope, history/version and allowed redaction at each included ref. Require approval for consequential publication. |
| Idempotency and transaction | Audit/audit-resistant writes are durable with protected domain transitions. Report publication digests versioned, no overwrite. |
| Error, retry and audit | Missing evidence reported as incomplete/withheld; safe snapshots/rebuild with new versions and explicit approval. Audit accesses and reviewed assertions. |
| Capabilities | CAP-23-01, CAP-23-03, CAP-23-05, CAP-23-06 |

## IF-31 Dashboard authorized projection

**Public VERITRACE API.** Provider M23 and canonical section owners. Authorized callers or consumers M01, M02, M03, M04, M08, M10, M11, M12, M13, M14, M15, M16, M17, M18, M19, M20, M21, M22, M24.

| Contract part | Required behavior |
| --- | --- |
| Operation | Resolve section and permitted interactions for a session and resource scope. |
| Input | DASH identifier, actor tenant/recipient context, search/filter scope, cursor and allowed evidence citation. |
| Output | Accessible scoped projection and authoritative permission, version, empty/stale/degraded/verified outcomes. |
| Validation and authorization | Enforce target module's action and data grants per field; hidden data unavailable in counts/search and not revealed by app navigation. |
| Idempotency and transaction | Bound query and preserve named snapshot/cursor; actions route through original domain operation with scoped idempotency. |
| Error, retry and audit | Partial data, authorization and external errors differentiated through sanitized states. Retry safe reads and audit material access or action. |
| Capabilities | CAP-23-04 |

## IF-32 Isolated operations, backup, recovery and release preflight

**Public VERITRACE API and background.** Provider M24. Authorized callers or consumers M02, M06, M08, M12, M17, M23, ACT-PLATFORM, ACT-AUDITOR.

| Contract part | Required behavior |
| --- | --- |
| Operation | Inspect service readiness, prepare reviewed operational changes, back up/restore and assess release readiness. |
| Input | Scoped operator authority, prior versions, protected project/service targets, phase authority and backup/restore manifest. |
| Output | Sanitized status and environment evidence or approved activity, tested restoration report or blocked/unknown status. |
| Validation and authorization | Explicit operations scopes, separated approval, dashboard/health without evidence payload, no shared host mutation by product privilege. |
| Idempotency and transaction | Version config changes and commit audited intent; backups store exact manifests and independent recovery observations. External effects gated and tracked. |
| Error, retry and audit | No application-consistent restore proof or maintenance authorization means held. Reconcile exact recovered bytes and work before resuming. Audit target/config/checkpoint. |
| Capabilities | CAP-24-01, CAP-24-02, CAP-24-04, CAP-24-05, CAP-24-06 |

## IF-33 Authentic Compellio Asset Explorer access

**External Compellio interface.** Provider Compellio Asset Explorer (operated under M24). Authorized callers or consumers M24, M12, ACT-PLATFORM, ACT-AUDITOR.

| Contract part | Required behavior |
| --- | --- |
| Operation | Permit reviewed Registry receipt/asset visualization on restricted private route. |
| Input | Authentic patched build/digest, approved route and audience, permitted receipt or asset selector and scoped operator context. |
| Output | Visualization and separate receipt/path observation, not a proof; blocked/unavailable until genuine artifact and route checked. |
| Validation and authorization | Verify patched dependency provenance, environment, allowed targets, authorization and private route/port scope; disallow tenant-wide or raw private data exposure. |
| Idempotency and transaction | Read-only product integration obligation; do not coordinate writers through Explorer. Configuration acceptance versioned; observe real receipt access independently. |
| Error, retry and audit | Unavailable or unapproved build/route holds feature. Retry approved reads only when authority and scope hold. Audit route/principal and exact build provenance. |
| Capabilities | CAP-24-03 |

## Genuine Compellio responsibilities and limitations

- **Registry create, update and read.** The guide describes an illustrated TAR creation (201 with id, version, checksum and data), latest retrieval, historical retrieval and update. Treat response members and exact routes in P02 as documented or source-observed until mapped against the selected runtime. M12 chooses an approved type/profile context for the minimum authorized projection, preserves exact transmitted bytes, records durable intent and local digest, and validates the retrieved exact version and chain. Keep the Registry on controlled private routing and prove compatible deployment, isolated writes, health, funding/connectivity diagnostics and historical version behavior through real evidence. [CMP and BLK requirements](../requirements/TECHNICAL_CONSTRAINTS.md) · [Registry architecture](../integrations/COMPELLIO_REGISTRY_ARCHITECTURE.md) · [Profiles](../integrations/VERITRACE_TAR_PROFILES.md)
- **Serialization and history.** Guide RFC 8785 JCS and the pinned Registry's `RootElement.ToString()` bytes are conflicting evidence. Record exact transmitted, stored/retrieved and reported representations and on-chain result. Do not assume order/numeric/Unicode equivalence, endianness conventions beyond tested artifacts, digest envelope, index offset or live route capability. The documented TAR identity binds the intended chain and per-record contract. M22 needs independently trusted chain/checkpoint and exact logical version/index evidence. A chain reset, wrong address/version, reorganization or unknown trust provenance yields scoped unavailable, mismatch or indeterminate as applicable. Local chain PoC results disclose reset and provenance limitations. Optional testnet/fee conditions follow BLK-03–05 and SEC-01 and require separate authorization and isolated test wallet/network. [Hash scope](../integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md) · [Chain contract](../integrations/BLOCKCHAIN_CONTRACT_SPECIFICATION.md)
- **Write coordination and recovery.** Serialize approved writes across actual shared Registry persistence and signer usage, including BCBCTI writes. Do not assume configured BCBCTI concurrency alone coordinates separate writers. Hold until a verified shared admissions mechanism or separately approved, isolated persistence and signer scopes are demonstrated. Persist old attempt and check actual chain, receipt, expected version, status and permitted payload before resolving uncertain effects. Registry/transport outage, funds and storage faults have explicit operational reasons and distinct indeterminate proof outcomes. [Concurrency and recovery](../integrations/REGISTRY_CONCURRENCY_AND_RECOVERY.md)
- **BCBCTI.** Preserve genuine STIX 2.1 over TAXII 2.1, async status and per-item success, authorized exact manifest version lookup across approved page boundaries, native STIX-to-TAR version and same-ID update verification, and independent private artifact digest and separate outer TAR checks. Keep the private source off-chain. Never infer completion from 202, latest version substitution or documentation-only profile. The native `StixBundle` documentation versus pinned lower-case profile placeholder/casing requires runtime confirmation. P03.01 corroborated selected blobs between rc.3 and the P02 revision, with the image/build, provenance and contract behavior still unverified. Maintain private service boundary and separate tenant instance/storage scope where needed. [BCBCTI verification](../integrations/BCBCTI_VERIFICATION_SPECIFICATION.md) · [External security baseline](../integrations/EXTERNAL_INTEGRATION_SECURITY.md)
- **Asset Explorer.** Preserve the official supporting visualization client and approved private Registry receipt lookup, with independent M22 verification separate. P03.01 recorded outstanding authentic image or approved reviewed build, unresolved provenance and the pinned framework advisory, CVE-2025-66478. Require a maintained patched revision or approved reviewed dependency reconciliation and digest-locked supply-chain, verified routes and authorized deployment tests. Asset Explorer cannot replace genuine BCBCTI, Registry or the independent verifier. Otterscan remains a separate example component, not the approved Asset Explorer. Preserve expected deployment roles and the upstream example's port collision evidence. Current operation of the integrated Registry, BCBCTI and Explorer remains unverified. [Image and advisory provenance](../integrations/runtime/IMAGE_PROVENANCE.md) · [Deployment isolation](../integrations/runtime/DEPLOYMENT_ISOLATION.md)

### Individually open external contract occurrences

The 19 canonical occurrences remain OPEN. The original ledger and exact image/source test remain authoritative for closure. Capabilities retain their pending external contract where the effect depends on one of these observations. These are dependency references, with no change to the external issue namespace.

| Occurrence | Status | Dependent capabilities | Existing test and required evidence |
| --- | --- | --- | --- |
| REG01.1 wire errors and limits | OPEN | CAP-12-01 | R09 · redacted request/response and recorded assertions under the exact locked image. |
| REG01.2 image provenance | OPEN | CAP-12-01, CAP-24-03 | R01 · OCI digests and authenticated source-to-build evidence match the selected pin. |
| REG01.3 effective checksum contract | OPEN | CAP-12-01, CAP-12-04, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| REG02.1 wire encoding of TAR ID | OPEN | CAP-12-02, CAP-22-02 | R04 · redacted request/response and recorded assertions under the exact locked image. |
| REG03.1 chain failure wire mapping | OPEN | CAP-12-01, CAP-12-03 | R11 · redacted request/response and recorded assertions under the exact locked image. |
| REG03.2 effective checksum contract | OPEN | CAP-12-01, CAP-12-03, CAP-12-04, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| REG04.1 deployed envelope-to-chain index binding | OPEN | CAP-12-02, CAP-12-03, CAP-12-04, CAP-17-02, CAP-22-02 | V01 · multiple Registry versions independently matched to observed contract indices. |
| REG05.1 deployed receipt lookup parity | OPEN | CAP-12-02, CAP-12-03, CAP-22-02 | R04 · redacted request/response and recorded assertions under the exact locked image. |
| REG06.1 result size and performance bounds | OPEN | CAP-12-02, CAP-22-02 | R04 · bounded approved fixture sizing and response limits characterized without overload. |
| REG07.1 wire text media and exact bytes | OPEN | CAP-12-02, CAP-17-02, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| REG08.1 effective checksum contract | OPEN | CAP-12-02, CAP-12-03, CAP-12-04, CAP-17-02, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| REG10.1 wire text media and exact bytes | OPEN | CAP-12-02, CAP-12-03, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| REG11.1 effective checksum contract | OPEN | CAP-12-02, CAP-12-03, CAP-12-04, CAP-22-02 | R07 · transmitted bytes, runtime payload, independent digest and chain read all explained. |
| CTI01.1 error envelope | OPEN | CAP-17-01 | T02 · redacted request/response and recorded assertions under the exact locked image. |
| CTI01.2 complete STIX validation semantics | OPEN | CAP-17-01 | T02 · redacted request/response and recorded assertions under the exact locked image. |
| CTI02.1 missing status wire behavior | OPEN | CAP-17-01, CAP-17-02 | B03 · redacted request/response and recorded assertions under the exact locked image. |
| CTI03.1 page boundary and error wire formatting | OPEN | CAP-17-02 | T01 · redacted request/response and recorded assertions under the exact locked image. |
| CTI04.1 page boundary and error wire formatting | OPEN | CAP-17-02 | T01 · redacted request/response and recorded assertions under the exact locked image. |
| CTI08.1 unknown collection wire behavior | OPEN | CAP-17-01, CAP-17-02, CAP-17-03 | B01 · redacted request/response and recorded assertions under the exact locked image. |

Q03 versioned wire/limits, Q04 exact profile/digest/chain version, Q05 shared write coordination and ambiguous effects, Q06 TAXII validation/status/pagination, Q07 actual private isolation, and Q11 optional authorized live-network policy remain separate questions. They describe cross-cutting evidence needs in addition to the individually tracked occurrences. P02 and P03 remain NOT_PASSED and P04 remains NOT_READY. The previously verified Anvil private observation remains historical. [Canonical open ledger](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md) · [P02 decisions](../governance/P02.00_ARCHITECTURAL_DECISIONS.md) · [P04 protocol](../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md)
