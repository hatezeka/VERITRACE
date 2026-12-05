# State machine specification

These states are internal functional contracts. Enum names are product-local. Compellio and TAXII wire states require the approved external mapping. Each write carries tenant or authorized project scope, object/revision, actor, policy, intent, previous state and correlation. Authorization, guard and expected version are checked at the transition boundary. Persist the decision and required audit/dispatch obligations atomically for sensitive changes. Retry appends attempts under the original intent. A terminal version can be observed or superseded by an explicitly linked later version where specified.

## SM-01 Evidence ingestion

Original publication, preservation and parsing are separate. Timestamp observed accept when durable staging and database intent are both confirmed.

- **Entity and initial state** ENT-INTAKE, ENT-EVIDENCE · RECEIVED.
- **Valid states** RECEIVED, STAGED, DURABLE, SEALED, PUBLISHED, REJECTED, QUARANTINED.
- **Terminal scope** PUBLISHED, REJECTED and QUARANTINED for this intake attempt.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| RECEIVED → STAGED | Receiver M06 under ACT-WORKER validates actor/tenant/profile and a new replay identity. Hash and stage exact bytes under bounded access. |
| RECEIVED → REJECTED or QUARANTINED | Receiver records invalid/denied input or conflicting replay digest. Keep minimal safe evidence and deny acceptance. |
| STAGED → DURABLE | Ingestion coordinator checks stable storage, digest, uniqueness and transaction fence. Atomically persist evidence metadata, replay result and outbox, then send a matching receipt. |
| DURABLE → SEALED → PUBLISHED | M07 verifies and seals the exact bytes and canonical manifest. M08 checks policy and read-back preservation before publishing vault references. Capture closure audit. |
| Any same-scope delivery → existing state | Same replay identity and digest returns saved receipt or current pending state. Distinct bytes retain a separate conflict attempt without changing the original. |

**Retry and recovery.** Retry the same intent when pre-commit state is uncertain. Clean orphan staging only after proving no committed owner under retention and after required safe review. Recheck durable links before process resume. An unavailable signer delays seal but preserves the accepted original.

**Invalid transition.** PUBLISH without readable durable bytes, SEALED without exact original and authorized signature, or overwrite of an accepted digest is invalid.

## SM-02 Independent verification run

An authorized independent actor or configured verification worker creates an exact input snapshot and trusted policy selection.

- **Entity and initial state** ENT-VERIFY · CREATED.
- **Valid states** CREATED, LOCAL_CHECKED, EXTERNAL_PENDING, COMPLETED, FAILED, ABORTED.
- **Terminal scope** COMPLETED, FAILED and ABORTED for a given run. Outcome validity remains per check.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| CREATED → LOCAL_CHECKED | ACT-VERIFIER/ACT-AUDITOR or approved worker parses and checks scoped local byte, manifest, key, signature, membership, chain and custody inputs. Record every check, including missing/unsupported. |
| LOCAL_CHECKED → EXTERNAL_PENDING | Required external reads apply. M22 records exact requested TAR/version and network checkpoint policy prior to independent reads. |
| LOCAL_CHECKED or EXTERNAL_PENDING → COMPLETED | Record local-only result or finalize allowed external reads including typed invalid/missing/unavailable/indeterminate outcomes. Emit immutable run with explicitly checked scope. |
| CREATED, LOCAL_CHECKED or EXTERNAL_PENDING → FAILED/ABORTED | Record unreadable/unrecoverable input or authorized cancellation, preserving available checked subresults. Never fabricate completion. |

**Retry and recovery.** Retry safe reads within an approved deadline and scope, or create a new linked run when inputs, checkpoints or policy change. An external outage still permits separately scoped local observations.

**Invalid transition.** Replacing a prior result, trusting an application verdict as proof, or marking full validity despite a required negative or unavailable check is invalid.

## SM-03 Merkle batch

Each batch has a single tenant, versioned ordered policy and immutable root after seal. Deadline feasibility and misses are separate recorded attributes.

- **Entity and initial state** ENT-BATCH · OPEN.
- **Valid states** OPEN, SEALED, HELD, QUEUED, BLOCKED, ANCHORED, REJECTED.
- **Terminal scope** ANCHORED or REJECTED for the immutable batch version.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| OPEN → HELD or OPEN → SEALED | M07 worker evaluates scope, count and deadline feasibility. Hold for ambiguity/quota or freeze root, size/order and inclusion paths. |
| HELD → OPEN | Authorized correction of unsealed admission scope or scheduling after guarded review. Retain delay/deadline records. |
| SEALED → QUEUED | Durable approved outbox ties sealed root to immutable commitment intent. M12 applies actual writer and profile policy. |
| QUEUED → BLOCKED/ANCHORED/REJECTED | M12 yields ambiguity/outage, verified exact genuine anchoring, or permanent authoritative rejection. M07 records correlated state and deadlines. |
| BLOCKED → QUEUED | Use the same sealed batch and reconciled intent if safe and authorized. A mutable effect cannot be inferred from batch reread. |

**Retry and recovery.** Buffer eligible evidence safely with a measured bound. Mark overload and missed deadlines explicitly. Regroup only previously unsealed content or use an explicit new version after resolved failure without overwriting historical seal.

**Invalid transition.** Changing leaves after seal, anchoring a different root/version or declaring ANCHORED from receipt or nonverified callback is invalid.

## SM-04 Registry commitment request

Use durable immutable request, exact intended bytes/profile, expected prior version and verified admission under actual persistence and signer scope.

- **Entity and initial state** ENT-REG_INTENT · QUEUED.
- **Valid states** QUEUED, LEASED, SUBMITTED, BLOCKED, VERIFIED, REJECTED, INVALID, AMBIGUOUS, MANUAL_REVIEW.
- **Terminal scope** VERIFIED, REJECTED and INVALID for this intent's resolved effect. Later observations may supersede current trust exposure.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| QUEUED → LEASED/BLOCKED | M12 coordinator acquires bounded/fenced internal lease under authorized shared writer guard only after prerequisites. Missing profile/wire/availability or unmet scope holds without dispatch. |
| LEASED → SUBMITTED/AMBIGUOUS | Record dispatch intent durably before network call. On clear response record response observation; timeout/lost fence/uncertain effect becomes AMBIGUOUS. |
| SUBMITTED → VERIFIED/REJECTED/INVALID/AMBIGUOUS | Qualified comparison verifies exact version/checksum/network. Definitive rejected no-effect may close; confirmed incompatible effect is INVALID. Unclear response/commit stays AMBIGUOUS. |
| AMBIGUOUS/BLOCKED → MANUAL_REVIEW or resolved outcome | Use SM-05 authorized receipt and exact version/chain observation. Persist conflicting/version result or unresolved review. |
| BLOCKED/MANUAL_REVIEW → QUEUED | Only if pre-dispatch hold ended, or exact authorized evidence establishes nonexecution and guarded replay can be resumed. Preserve idempotent operation identity. |

**Retry and recovery.** Recover leases based on durable send state and resolve uncertain external effects before reuse. Check shared signer/instance and coordinate BCBCTI writers before resuming writes. Safe retry applies to bounded reads, not blindly to writes.

**Invalid transition.** Blind replay, uncoordinated dual writers, substituting current TAR for expected historical, or marking verified from HTTP/receipt alone is invalid.

## SM-05 External effect reconciliation

Start when Registry or BCBCTI attempt effect is uncertain. Scope observation to original request digest, collection/network and expected version.

- **Entity and initial state** ENT-EXT_ATTEMPT · OPEN.
- **Valid states** OPEN, OBSERVING, INDETERMINATE, MANUAL_REVIEW, RESOLVED_NO_EFFECT, RESOLVED_MATCHED_EFFECT, RESOLVED_INVALID_EFFECT.
- **Terminal scope** The three RESOLVED states for the attempt; irreconcilable MANUAL_REVIEW remains open.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| OPEN → OBSERVING | Authorized coordinator leases read-only reconciliation and binds exact request, status candidate, issuer, clock/window and target. |
| OBSERVING → RESOLVED_NO_EFFECT/RESOLVED_MATCHED_EFFECT/RESOLVED_INVALID_EFFECT | Use approved exact receipt, network, version, manifest or status observations. Record rationale and verified scope, then publish disposition to SM-04/SM-11. |
| OBSERVING → INDETERMINATE/MANUAL_REVIEW | Missing, inconclusive, conflicting provider state or exhausted observation budget. Persist observations and keep write guard. |
| INDETERMINATE/MANUAL_REVIEW → OBSERVING | Further independently authorized evidence or restored dependencies permit a new bounded lookup under same attempt. |

**Retry and recovery.** Only RESOLVED_NO_EFFECT can support a retry proposal, with renewed authority and shared guard. A deterministic mismatch is retained and investigated. Unavailable status is never enough to establish nonexecution.

**Invalid transition.** Automatic retry when receipt is missing, evidence from a mismatched chain/tenant, or changing attempt identity after effects is invalid.

## SM-06 Missing evidence assessment

Scope by tenant/source/stream/epoch and authenticated expectations. Time, volume and cross-source anomalies alone cannot confirm absence of an expected record.

- **Entity and initial state** ENT-GAP · PENDING.
- **Valid states** PENDING, DELAYED_RESOLVED, UNKNOWN, CONFIRMED_OBSERVABLE, REOPENED, CLOSED_SCOPE.
- **Terminal scope** DELAYED_RESOLVED or CLOSED_SCOPE for that observation version, subject to appended reconsideration.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| PENDING → DELAYED_RESOLVED | M14 observes exact qualified matching late input within the same scope. Save receipt and resolution reason. |
| PENDING → CONFIRMED_OBSERVABLE | Deadline/grace passed and current authenticated protocol, clock and health still substantiate expected record. Append interval/limits and eligible proof references. |
| PENDING/CONFIRMED_OBSERVABLE → UNKNOWN/REOPENED | New conflict, unavailable health, authenticated reset or late arrival changes confidence. Preserve previous basis and premature-confirmation metric if applicable. |
| UNKNOWN/REOPENED → PENDING/DELAYED_RESOLVED/CLOSED_SCOPE | Authorized same-epoch evidence supplies revised basis, explicit late resolution or closes an unobservable scope with reason. |

**Retry and recovery.** Retain pending intervals as bounded sparse records and timestamp revisiting. Only an authenticated new epoch can reset continuity. Human review adds an adjudication record without deleting evidence.

**Invalid transition.** Confirming an unsequenced gap from a rate/heartbeat alone, crossing epochs without proof or counting duplicate as recovery is invalid.

## SM-07 Custody action

Require exact item version, responsible actor, prior record and a qualified authorized request.

- **Entity and initial state** ENT-CUSTODY · PROPOSED.
- **Valid states** PROPOSED, AUTHORIZED, RECORDED, REJECTED, DISPUTED.
- **Terminal scope** RECORDED or REJECTED for the immutable action. A later conflict forms an appended disputed observation.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| PROPOSED → AUTHORIZED/REJECTED | Separate authorized custodian/approver checks purpose, recipient and evidence version; record consent or sanitized denial. |
| AUTHORIZED → RECORDED/DISPUTED | Worker checks current approval/predecessor, actor and exact scope, transactionally appends action with audit or stores dispute under competing facts. |
| RECORDED → DISPUTED | An authorized reviewer adds an immutable challenge with supporting evidence. Preserve observed earlier receipt independently. |
| DISPUTED → PROPOSED [successor] | Record a new corrective proposal referencing affected action, prior conflict and reviewer. Old custody action remains. |

**Retry and recovery.** Retry same action identity after authority/version validation. If external receipt is unknown after attempted transfer, do not reissue blindly; retain release and receipt as separate events.

**Invalid transition.** Receipt inferred from sending, stale predecessor or self-approval of restricted transfer is invalid.

## SM-08 Security alert

Alert keyed by tenant, rule and assessed finding/window with exact event references and case scope.

- **Entity and initial state** ENT-ALERT · OPEN.
- **Valid states** OPEN, TRIAGED, ESCALATED, CLOSED, REOPENED.
- **Terminal scope** CLOSED per review revision, with future linked reopen permitted.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| OPEN → TRIAGED | Authorized analyst records identity, category, scope evidence and priority. Duplicate triggering observations attach references only. |
| TRIAGED → ESCALATED/CLOSED | Authorized analyst/manager escalates to case or records disposition and reason including false positives. |
| ESCALATED → CLOSED | Permitted reviewer resolves alert scope and records linked incident disposition. |
| CLOSED → REOPENED → TRIAGED | New qualifying evidence/approved review adds a new assertion and preserves past status. |

**Retry and recovery.** Idempotently reuse the alert key after worker retry; use version guards for conflicting human state.

**Invalid transition.** Unauthorized closure, synthetic no-alert during missing telemetry or erasing scoped prior evidence is invalid.

## SM-09 Incident

Authorized tenant case, actor and attributable trigger with an initial evidence scope.

- **Entity and initial state** ENT-INCIDENT · OPEN.
- **Valid states** OPEN, TRIAGE, INVESTIGATING, REVIEW, HOLD, CLOSED, REOPENED.
- **Terminal scope** CLOSED per approved case revision. Reopen retains the closure as history.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| OPEN → TRIAGE → INVESTIGATING | Case owner assigns actor and validates case scope. Investigator creates evidence-linked findings and records managed follow-up. |
| INVESTIGATING → REVIEW/HOLD | Submit exact findings, authorized linked evidence and limitations to review or hold for missing approvals/inputs. |
| REVIEW → CLOSED/INVESTIGATING/HOLD | Authorized reviewer accepts documented case disposition, returns for changes or holds. Evidence/custody remain preserved. |
| CLOSED → REOPENED → INVESTIGATING | New evidence or approved review justifies a new revision and preserves previous case disposition. |
| HOLD → INVESTIGATING/REVIEW | Restore permitted missing evidence or approval at existing revision after checks. |

**Retry and recovery.** Retry applicable safe reads and avoid overwriting concurrent reviewer mutations. Case review may state incomplete evidence while release obligations remain separately scoped.

**Invalid transition.** Closure that invents evidence, out-of-scope action or removal of original proof is invalid.

## SM-10 Threat indicator and assertion version

Store private original and separate observed/reported/inferred attribution; preserve owner, collection and exact version.

- **Entity and initial state** ENT-CTI · RECEIVED.
- **Valid states** RECEIVED, ACCEPTED, QUARANTINED, ACTIVE, STALE, SUPERSEDED, REVOKED.
- **Terminal scope** SUPERSEDED or REVOKED for this assertion; quarantine remains isolated pending authorized review.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| RECEIVED → ACCEPTED/QUARANTINED | M16 validates shape, ownership, approved classification and identity. Quarantine invalid, ambiguous or conflicting version with evidence. |
| ACCEPTED → ACTIVE | Authorized CTI reviewer admits locally with documented source/quality policy. This does not register or validate an external proof. |
| ACTIVE → STALE/SUPERSEDED/REVOKED | Time expiry, approved replacement assertion or revocation updates visible status with reason and retained version. |
| QUARANTINED/STALE → RECEIVED [successor] | Approved corrected version or authorized reassessment with original lineage; prior asserted bits unchanged. |

**Retry and recovery.** Deduplicate exact same scoped version/digest. A changed digest on a claimed identical version remains conflict rather than overwriting.

**Invalid transition.** Cross-tenant publication, changing prior private indicator or inferring checksum from quality score is invalid.

## SM-11 BCBCTI sharing and per-item linkage

Bind collection, approved owner/audience, STIX object/version and native profile under real runtime contract.

- **Entity and initial state** ENT-CTI_SHARE, ENT-CTI_BIND · PREPARED.
- **Valid states** PREPARED, QUEUED, STATUS_PENDING, MANIFEST_PENDING, PARTIAL, VERIFIED, REJECTED, BLOCKED, AMBIGUOUS.
- **Terminal scope** VERIFIED or REJECTED per exact item. PARTIAL is a batch projection retaining per-item outcomes.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| PREPARED → QUEUED/BLOCKED | Separate approver verifies permitted payload/disclosure and guarded write admission. No actual send when unverified. |
| QUEUED → STATUS_PENDING/AMBIGUOUS | Admitted M17 worker records exact submit intent, observes acknowledgment/status reference or uncertain effect. Status acknowledgment alone is pending. |
| STATUS_PENDING → MANIFEST_PENDING/PARTIAL/REJECTED | Read per-item statuses within bounded policy. Successful items await observed matching manifest. Group partial reports separate not-yet-verified and failure reasons. |
| MANIFEST_PENDING → VERIFIED/BLOCKED | Confirm exact object version and binding to defined TAR/chain version, separate digests and approved profile, or hold missing/incompatible observations. |
| BLOCKED/AMBIGUOUS → STATUS_PENDING/MANIFEST_PENDING/QUEUED | Resume protected read path when observable; only proven nonexecution and approved scope allow resending via SM-05. |

**Retry and recovery.** Persist cursor, status ID, exact version and attempt context before loss of connectivity. A superseding object version creates new intent; previous bindings are preserved. Reconcile using approved channels.

**Invalid transition.** Resending on timeout only, latest-version substitution, accepting a private leak, or marking verified from HTTP status alone is invalid.

## SM-12 ML, NLP or LLM analysis job

Operation kind and exact input set are fixed for the job. Model, extractor or retrieval paths are distinct and carry scoped role guards.

- **Entity and initial state** ENT-AN_JOB, ENT-ML_RESULT, ENT-NLP_RESULT, ENT-LLM_RESULT · REQUESTED.
- **Valid states** REQUESTED, QUEUED, RUNNING, RESULT_READY, REVIEWED, ABSTAINED, FAILED, UNAVAILABLE, CANCELLED.
- **Terminal scope** REVIEWED, ABSTAINED, FAILED, UNAVAILABLE or CANCELLED per job outcome; RESULT_READY may be terminal for an authorized nonconsequential output.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| REQUESTED → QUEUED/ABSTAINED | Check current purpose, dataset/model/version/corpus and allowed input. Freeze approved work or record denied/inapplicable reason. |
| QUEUED → RUNNING | Leased scoped worker obtains authorized inputs; inference/extraction/generation cannot access protected tools or other tenants. |
| RUNNING → RESULT_READY/ABSTAINED/FAILED/UNAVAILABLE | Validate typed result, referenced source/spans and independent verifier field immutability. Publish supported draft, explicit unknown or normalized processing failure. |
| RESULT_READY → REVIEWED/CANCELLED | Authorized reviewer confirms eligible output use or withholds/cancels with reason. Review never alters deterministic proof state. |
| REQUESTED/QUEUED/RUNNING → CANCELLED | Revoke authority or record explicitly authorized cancellation before publishing any later results. |

**Retry and recovery.** Recheck scope and known effects before safe retry of immutable task. Use new version on model/data/policy change. A versioned fallback or late result is labeled and gated. Drift evaluation does not automatically promote a model.

**Invalid transition.** Unknown input treated as valid proof, LLM mutates evidence or privileges, bypassed reviewer, or stale authorization on delivery is invalid.

## SM-13 Verification package

Declare package, exact scope, approved purpose, recipient, retention/delivery policy and immutable content digest.

- **Entity and initial state** ENT-PACKAGE · DRAFT.
- **Valid states** DRAFT, APPROVAL_PENDING, APPROVED, RELEASED, RECEIPT_RECORDED, EXPIRED, REVOKED, SUPERSEDED, WITHHELD.
- **Terminal scope** EXPIRED, REVOKED, SUPERSEDED or WITHHELD for this online grant/version. Offline disclosure remains independently logged.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| DRAFT → APPROVAL_PENDING | Compile sanctioned version scope, evidence, required proofs, unknowns and package digest before requesting dual approval. |
| APPROVAL_PENDING → APPROVED/WITHHELD | Verify distinct approval, authorized exact audience, custody and no restricted data beyond scope. |
| APPROVED → RELEASED/WITHHELD | Recheck approval, access and integrity. Publish only authorized disclosed bytes or exact references and record attempt. |
| RELEASED → RECEIPT_RECORDED | Record separate visible evidence of permitted recipient acknowledgment, leaving prior attempt authoritative. |
| APPROVED/RELEASED/RECEIPT_RECORDED → EXPIRED/REVOKED/SUPERSEDED | Current policy restricts online access and historical audit remains available only under purpose grant. |

**Retry and recovery.** Retry permitted online reads only under current exact version/grant. Uncertain offline delivery requires recheck of receipt and fresh approval for a new package projection.

**Invalid transition.** Self-approved or stale publication, broad link access, editing a released package or claiming remote copy erasure on revocation is invalid.

## SM-14 Background job and transactional outbox

Domain mutation and outbox intent commit together. Operation may repeat, so idempotency or explicit external reconciliation is required.

- **Entity and initial state** ENT-WORK · QUEUED.
- **Valid states** QUEUED, LEASED, RUNNING, RETRY_WAIT, RECONCILE, HOLD, COMPLETED, FAILED, CANCELLED.
- **Terminal scope** COMPLETED, FAILED or CANCELLED for the immutable work intent; RECONCILE/HOLD remain nonterminal.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| QUEUED → LEASED | Authorized worker acquires transactional lease with fence, exact handler and persisted context. |
| LEASED → RUNNING | Recheck tenant, grant, policy, dependency readiness and fence prior to effect. |
| RUNNING → COMPLETED/RETRY_WAIT/RECONCILE/HOLD/FAILED | Record successful guarded effect, safe retryable technical failure, ambiguous external effect, dependency hold, or permanent input error. |
| RETRY_WAIT → QUEUED | Bound retry/backoff, unchanged approved intent and safe side effect/idempotency check. |
| RECONCILE/HOLD → QUEUED/COMPLETED/FAILED | Authorized disposition based on SM-05 or corrected guard; prohibit blind re-execution of unresolved writes. |
| QUEUED/LEASED/RETRY_WAIT/HOLD → CANCELLED | Authorized cancel before externally uncertain effect. Running jobs preserve already observed effects and cancel visibility separately. |

**Retry and recovery.** Expired leases are fenced. Restore durable snapshot and job markers, then reconcile old activity before granting a different worker epoch. Complete each internal job exactly once logically despite repeated delivery.

**Invalid transition.** Unfenced commit, blind lease restart with unknown external effect or side effect before durable intent is invalid.

## SM-15 Evidence retention and legal hold

Retention and hold consult evidence class, policy authority and independent approval. Metadata, backups and released copies have their own applicable conditions.

- **Entity and initial state** ENT-RETENTION, ENT-VAULT · RETAINED.
- **Valid states** RETAINED, HOLD, DISPOSAL_PENDING, DISPOSED.
- **Terminal scope** DISPOSED for the specific governed bytes/version. Authorized metadata and external proof may remain.

| Allowed transition | Actor, trigger, guard and side effect |
| --- | --- |
| RETAINED/DISPOSAL_PENDING → HOLD | Authorized custodian records holds by exact resource and policy. Pause any irreversible effect until valid decision. |
| HOLD → RETAINED | Separate authorized release clears last applicable hold, with recorded ownership/authority and time. |
| RETAINED → DISPOSAL_PENDING | Retention reached, no hold constrains it, explicit requester plus independent approval where required and classified scope. |
| DISPOSAL_PENDING → DISPOSED/RETAINED | Revalidate active holds/version and apply only approved scoped disposal or abort to retention. Record protected audit/tombstone and keep permitted historical references. |

**Retry and recovery.** Freeze disposal on unavailable hold state, review expired approval, reconcile backup and dependent history separately. When effect uncertain preserve metadata and reconcile with approved operator before reporting status.

**Invalid transition.** Disposal under hold, irreversibility without permit, or a claim that externally released copies/public anchors were erased locally is invalid.

[Workflow register](WORKFLOW_REGISTER.json) · [Domain catalog](DOMAIN_ENTITY_CATALOG.json) · [Recovery contract](FAILURE_AND_RECOVERY_SPECIFICATION.md)
