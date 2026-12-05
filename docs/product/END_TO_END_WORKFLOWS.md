# End-to-end workflows

The following WF identifiers organize stable product workflows. They are separate from the P06 marketing handoff steps, canonical phase and canonical requirement IDs. The [workflow register](WORKFLOW_REGISTER.json) defines the structured workflow. The actor IDs are grantable profiles and every action remains subject to tenant, purpose, policy and version. Prerequisite capability phase and external status determine execution eligibility.

## WF-01 Organization, user and role administration

An approved project needs a tenant, member, service identity, scoped recipient or revocation. Bootstrap controlled by platform owner. Subsequent operations use an authenticated authorized requester, intended tenant and approved policy.

1. Open tenant provisioning under a stable intent.
2. Activate tenant with owned persistence context and dual control.
3. Enroll principal or service, grant an operation in that tenant or issue a named recipient grant.
4. Authenticate into selected context and enforce grant on access.
5. Apply revoke/expiry prospectively and record history.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Use suspension for uncertain authority or known incident. A recipient case uses a bounded package context without tenant-wide membership. A role update closes stale grants and sessions. Tenant proposed → active → suspended; membership proposed → active → revoked/expired; identity lifecycle retains old public trust records. |
| Failure and recovery | Identity or scope conflict, self-approval or invalid issuer denies effect. Reconcile transaction by ID and request renewed approvals after a version or role change. After identity or policy recovery, re-read the tenant/role state and complete only the previously authenticated stable provisioning intent. Deliver a new grant only after the relevant approval. |
| Security enforcement | M01 authentication, M02 tenant binding, M03 object grant, RLS at persistence, separate approvals and scoped service permissions. |
| Evidence and audit | Versioned membership/grant, authorization evidence, revocation/check evidence. Tenant creation/activation, principal enroll, grant/revoke, session risk and sanitized deny. |
| Completion | Authorized member can perform only allowed actions. Unauthorized and suspended contexts are denied and attributable. |
| Capability references | CAP-01-01, CAP-01-02, CAP-02-01, CAP-02-02, CAP-03-01, CAP-03-02, CAP-07-02, CAP-23-01, CAP-23-04, CAP-24-05 |

## WF-02 Asset and collector registration

A scoped security source or asset needs authorized monitoring. Tenant active, asset owner and purpose known, scoped transport, approved source profile and named collector identity.

1. Version asset registration.
2. Record stable source, aliases and permitted acquisition scope.
3. Approve collector enrollment and credential issuance.
4. Associate stream identity, epoch policy, sequence/heartbeat semantics and cadence to source.
5. Publish a scoped configuration and verify receiver has acknowledged profile.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Existing asset aliases may change under a new version. Unknown sequence semantics enable bounded collection with unknown continuity. Authentication renewal increments credential version without rewriting prior data. Asset proposed/active/suspended; collector enrolled/active/disabled; stream profile version is immutable. |
| Failure and recovery | Duplicate scope or conflicting principal/asset ownership holds admission. Revoke unsafe credential and request new enrollment. Retry same provisioning intent idempotently. After approval or restored access, use the same asset and enrollment tuple to reconcile. Record new credential/profile revisions without reusing old source identities. |
| Security enforcement | Supervisor/owner approval, least-privilege scope, tenant-qualified identity and configuration residue protection. |
| Evidence and audit | Asset record, enrollment, credential reference, stream profile and initial health outcome. Asset version, profile approval, enrollment, credential rotation and scoped rejection. |
| Completion | Collector can submit only the enrolled stream and effective profile, and later replay or epoch ambiguity is attributable. |
| Capability references | CAP-01-02, CAP-03-02, CAP-04-01, CAP-04-02, CAP-05-01, CAP-24-01, CAP-24-05 |

## WF-03 Secure evidence collection

Approved sources produce event bytes, manual forensic acquisition or authenticated liveness. Enrolled collector or approved supervised acquisition, source authorization and known tenant, class limits and assigned profile.

1. Capture exact bytes with source time and uncertainty.
2. Record actor, source, stream, epoch, sequence or stable acquisition ID and original byte count.
3. Authenticate envelope under current collector profile.
4. Persist bounded local spool.
5. Send to M06 and retain until matching durable receipt.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | For liveness send an authenticated heartbeat/epoch record in the designated stream. When offline retain an authorized spool; note buffer limits, delays and observation scope. Collector pending capture → spooled → submitted → matched receipt. Server ingestion begins at SM-01 RECEIVED. |
| Failure and recovery | Rejected or missing receipt leaves spool pending if permitted. Duplicate sends reuse identity. Spool exhaustion and loss of observability become explicit status and alarm. Resume a healthy enrollment and replay only the original spool items, checking matching receipts. Preserve lost or unobservable ranges and escalate quota changes. |
| Security enforcement | Scoped credentials, authenticated transport, bounded queues, policy on binary input and no original byte transformations. |
| Evidence and audit | Exact raw artifact, stamped acquisition context, delivery and liveness evidence. Collection identity, epoch/heartbeat, spool condition, submission and receipt correlation. |
| Completion | Matching acceptance receipt, or an explicit authorized unresolved/refused acquisition with retained context. |
| Capability references | CAP-01-02, CAP-05-01, CAP-05-02, CAP-06-01, CAP-14-02, CAP-24-02, CAP-09-01 |

## WF-04 Evidence ingestion and normalization

M06 receives authenticated input or resumes a previously accepted event. Current tenant and source scope, envelope limits, digest input and stable replay key known.

1. Validate transport, context and initial shape.
2. Persist exact bytes with digest in protected staging.
3. Commit metadata and dispatch intent together.
4. Issue matching durable receipt.
5. Parse allowed fields into a versioned normalized derivative linked to accepted original.
6. Emit immutable observation to SOC, gaps and provenance consumers.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Same replay key and digest returns existing receipt. Same key/different digest opens a conflict. An unsupported parser still leaves the accepted original and a parse outcome. SM-01 RECEIVED → STAGED → DURABLE → SEALED/PUBLISHED when later phases complete; normalization is separate derived state. |
| Failure and recovery | Transient store/DB failure before durable acceptance leaves protected staged object with reconciliation; no acceptance before bytes and domain intent exist. A failed derivative may rerun with versioned parser. Resolve same-key storage/DB state before issuing receipt. Resume only against checked staging and durable metadata/intent. Add a new derivative revision for parser recovery. |
| Security enforcement | Validation, quota and idempotency applied before receipt. One tenant per persistence operation with checked original/derived provenance ids. |
| Evidence and audit | Durable receipt, original hash/version, parser lineage, typed event and outbox link. Shape/permission disposition, replay/conflict, staging/commit, parse outcome and consumer checkpoint. |
| Completion | Accepted original remains retrievable by immutable identity or a typed failure is queryable. Normalization attaches result/version or reason without replacing bytes. |
| Capability references | CAP-03-01, CAP-05-02, CAP-06-01, CAP-06-02, CAP-06-03, CAP-08-01, CAP-13-01, CAP-14-02 |

## WF-05 Evidence hashing and digital signatures

After durable ingest, seal the captured artifact and evidence manifest. Exact bytes present and allowed. Approved canonicalization, schema, signer, scope and key context apply.

1. Recompute SHA-256 of captured bytes.
2. Validate metadata and produce unsigned JCS manifest.
3. Hash canonical bytes under versioned rule.
4. Sign the approved domain-separated digest with scoped key.
5. Store exact signed components and public key reference.
6. Independently verify bytes and signer trust for requested proof.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | An authorized source signature present in the input stays an attributable upstream statement distinct from the application manifest seal. A key rotation uses explicit trust/version history. SM-01 DURABLE → SEALED; key states current, rotated, revoked or unresolved with effective interval. |
| Failure and recovery | Invalid metadata, untrusted key or signer unavailable keeps prior evidence and explicit incomplete proof; retry only the blocked step under the same allowed identity/epoch and record outcome. Retry safe hashing or query current signer trust under the same authorized manifest. Require new approval when the exact manifest or purpose changes. |
| Security enforcement | Protected key access, strict decode, tenant/source-bound provenance, idempotent signer intent and audit. |
| Evidence and audit | Original digest, canonical bytes/digest, signature envelope, key authority scope and signing observations. Hash version, signing decision and effective key ID, signature check reason, failed/held operation. |
| Completion | Reviewer can rederive raw and manifest digests and check the correct signing identity under versioned trust policy. |
| Capability references | CAP-07-01, CAP-07-02, CAP-07-03, CAP-08-01, CAP-22-01 |

## WF-06 Hash-chain and Merkle batch formation

An eligible signed manifest needs a scoped log position and possible anchoring batch. Authorized tenant and epoch, validated manifests, ordered admission policy and configured boundaries.

1. Append manifest digest to the epoch chain with version guard.
2. Sign checkpoint with scoped identity.
3. Record batch admission time and deadlines.
4. Select admissible ordered leaves and seal root and count.
5. Produce exact inclusion proof and immutable outbox intent for approved anchoring.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Observe provisional or overdue batch when commitment unavailable. Preserve explicit failed/expired deadlines and retain eligible work. Scope is tenant and tree version. SM-03 OPEN → SEALED → QUEUED → ANCHORED when external verified; deadline missed or review hold remains visible. |
| Failure and recovery | Concurrency retries only with same logical identity and checked head/version; invalid leaf without rewriting sealed set; application waits on real writer policy. Resume unsealed membership admission after limits and authority check. For sealed work recover the original root, proof and intent before re-admission. |
| Security enforcement | Atomic head updates, tree membership bounds, no cross-tenant leaves, preserve proof versions and exact receipt identity. |
| Evidence and audit | Chain position/head, signed checkpoint, ordered leaf list, root/proof and queued anchor reference. Sequence and batch admissions, seal/queue, rejection/mismatch and deadline observations. |
| Completion | M22 can recompute applicable checkpoint/member and observe genuine anchor only at independently verified state. |
| Capability references | CAP-06-03, CAP-07-03, CAP-07-04, CAP-12-01, CAP-12-04, CAP-22-01 |

## WF-07 Evidence vault storage and retrieval

Accepted evidence is promoted to managed vault, requested by authorized reviewer, or enters retention review. Known durable original or authorized derivative; active storage, specific policy and access context.

1. Read exact evidence version from staging.
2. Authorize vault object purpose and encrypt/store under governed key.
3. Publish verified original or separate derivative reference.
4. Serve exact requests only after authorization/RLS and audit.
5. Enforce hold, expiry and governed disposal as separate lifecycle.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | An authorized exporter receives scoped reference with expiry. Legal hold takes precedence. Detect an authorized unavailable or disposed item while keeping permitted evidence references. SM-01 SEALED → PUBLISHED; SM-15 RETAINED, HOLD, DISPOSAL_PENDING or DISPOSED tracked separately. |
| Failure and recovery | Checksum mismatch or lost storage stops delivery and triggers evidence preservation/recovery. If DB or key unavailable mark affected outcome and reconcile durable staging. Restore versioned content via authorized vault recovery with independent digest recheck and retention policy; publish a new locator revision only after matching bytes. |
| Security enforcement | Per-tenant keys/access, content encryption, BCBCTI privacy, access/audit and approval-bound retention. |
| Evidence and audit | Vault locator, content digest, versioned evidence access and retention or tombstone evidence. Promotion/digest check, data read/deny, policy transition, disclosure and verification attempts. |
| Completion | Evidence retrieval proves correct bytes under authorized current scope or returns a typed unavailable/denied/missing condition. |
| Capability references | CAP-03-01, CAP-06-01, CAP-07-01, CAP-08-01, CAP-08-02, CAP-08-03, CAP-22-01, CAP-23-04, CAP-24-04 |

## WF-08 Compellio Registry anchoring and reconciliation

An eligible evidence, custody, incident, verification or CTI commitment needs genuine registration or readback. Current policy and authentic authorized external environment; verified compatible profile, shared writer guarding and exact wire/digest binding required for real operations.

1. Store durable intent and data minimization judgment.
2. Admit one authorized write across actual signer/persistence boundary.
3. Keep exact bytes and upstream receipt/response observations.
4. Read exact TAR/version via verified lookup and independently check exact payload-binding and chain index.
5. Record qualified commitment with network/checkpoint/policy evidence.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Reads can retrieve current or historical version distinctly. A timed-out write enters reconciliation; use approved read-only lookup and only resubmit with proven non-execution and direction. If P04 dependency remains open, stay pending. SM-04 QUEUED → LEASED → SUBMITTED → VERIFIED/REJECTED or AMBIGUOUS; SM-05 recovery journal records exact observations. |
| Failure and recovery | Unknown compatibility, missing receipt or conflicting version, chain failure or local reset hold scope. Reconcile lease/receipt/index with authorization, preserving bytes and request versions. Stop affected writers while effect is uncertain. Read the exact authorized receipt/record/version and chain/checkpoint first and retain observations. Resume only qualified decisions under shared coordination. |
| Security enforcement | Approved off-chain projection, private data, genuine authentic endpoints, separately trusted chain identity, coordinated writer and no blind replay. |
| Evidence and audit | Durable intent, profile ref, exact bytes and digests, TAR record/version/address/index and independently observed chain checkpoint. Start/approval and lease, attempt, receipt/response, reconciliation, chain check, timeout and evidence availability. |
| Completion | Either verified exact genuine binding or a named blocked, invalid, unavailable or pending state. Unresolved P02–P04 gates preclude genuine success claims. |
| Capability references | CAP-06-03, CAP-07-04, CAP-12-01, CAP-12-02, CAP-12-03, CAP-12-04, CAP-17-02, CAP-22-02, CAP-23-02, CAP-24-01, CAP-24-02, CAP-24-03 |

## WF-09 Digital forensic investigation

An authorized case requests acquisition review, chronology or derived examination. Assigned case, readable exact original and purpose; approved tool and output policy.

1. Authenticate case and exact evidence version.
2. Record examiner, tool revision, input digest and settings.
3. Examine read-only bytes.
4. Register separately stored derivatives pointing to originals.
5. Correlate independent timestamps and build reviewable findings.
6. Record uncertainty or conflict with evidentiary references.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Authorized staging can preserve original while analysis is delayed. A manual evidence acquisition requires reliable source/time actor context and custody admission. Redaction is a derivative. Case/examination opened → running → findings recorded or failed/paused; derivatives immutable and versioned. |
| Failure and recovery | Inconsistent original digest, unavailable processing or unsupported input preserves original and marks disputed or incomplete result; review and rerun on approved exact version. Preserve originals and derivatives of earlier runs. Re-examine the approved exact versions under a documented corrected tool/clock context and attach a separate reviewed finding. |
| Security enforcement | Approved tenant, role, record and vault controls require scope before examination; no direct changes to original. |
| Evidence and audit | Read-back verification, examiner provenance, derivative inventory, timeline and disputed claims. Evidence accesses, tool inputs/outputs by reference, examiner audit, review and discrepancy transitions. |
| Completion | Independent reviewer can reproduce the approved steps from exact originals and inspect retained limitations and findings. |
| Capability references | CAP-06-02, CAP-08-01, CAP-08-02, CAP-09-01, CAP-09-02, CAP-10-01, CAP-11-01, CAP-15-01, CAP-15-02 |

## WF-10 Evidence provenance reconstruction

An authorized analyst, verifier or auditor needs the origin/derivation trail for exact evidence. Versioned evidence, actor, policy and edge taxonomy; authorized start visibility and traversal budget.

1. Append assertions with scope, actor, interval, supporting refs and type.
2. Validate endpoints and atomic DAG/custody constraints.
3. Traverse allowed typed paths with bounded query and visited IDs.
4. Return conflicts, unknown/truncated links and graph revision.
5. Permit reviewer annotations as new records.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Correlation paths may cycle; obey budgets. Separate unknown endpoints and evidence physically withheld. Append rather than erase corrected link. Graph revisions append; conflicting assertions recorded, reviewed and superseded with reason. |
| Failure and recovery | Cross-tenant or invalid edge is rejected. Concurrent DAG insertion uses serialized/guarded validation. Limit failures yield typed partial result and authorized continuation. Reread required authorized endpoints/current revision with a bounded query. Resume after DAG and authority checks, or append a separately attributable correction. |
| Security enforcement | Tenant-specific graph keys, endpoint constraints, source authorization, RLS and audited read. |
| Evidence and audit | Versioned node/edge references, ordering context, reviewer observation and path projection. Graph append/reject/conflict, import and authorized traversal with scope and budget. |
| Completion | User can reproduce path and unresolved segments with source, edge type and visible evidence. |
| Capability references | CAP-03-02, CAP-07-03, CAP-09-01, CAP-09-02, CAP-10-01, CAP-10-02, CAP-11-01, CAP-15-02, CAP-22-01, CAP-23-06 |

## WF-11 Chain-of-custody management

An authorized actor acquires, accesses, moves, releases or corrects custody of exact evidence. Evidence version exists and current custody actor/version, purpose and required authorization known.

1. Create action bound to actor, evidence, prior custody head and action objective.
2. Validate scope and approve policy separately where applicable.
3. Record effective action under concurrency/version guard.
4. Attribute receiver acceptance or refusal and append consistency/checkpoint.
5. Expose signed/attributed custody view in authorized scope.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Disputed custodians or claimed transfers retain both assertions and explicit conflict. Failed acceptance leaves release/receipt separately marked. An internal access log does not imply transfer. SM-07 PROPOSED → AUTHORIZED → RECORDED or DISPUTED/REJECTED; corrections create new attributable records. |
| Failure and recovery | Reject stale predecessor, invalid signer or missing approval. Retain exception and audit/recover from latest validated head; do not rewrite chronology. Respect current custody version and approval, reconcile actual receipt and append review/correction. An unconfirmed disclosure cannot be silently reissued. |
| Security enforcement | Dual control, key history, scoped visibility, single writer or guarded predecessor expectation and proof checks. |
| Evidence and audit | Versioned handoff, audit action, approval, proof of received scope when available and checkpoint. Propose, approve/reject, apply/receipt, conflict, review/correction and authorized view. |
| Completion | A reviewer can reconstruct what actions and authority are evidenced, with any incomplete custody visible. |
| Capability references | CAP-03-01, CAP-03-02, CAP-08-03, CAP-09-01, CAP-10-01, CAP-11-01, CAP-11-02, CAP-22-01, CAP-23-01, CAP-23-02 |

## WF-12 SOC event detection and correlation

Accepted normalized events are available or a rule is approved or updated. Tenant-normalized event observations and exact rule snapshot/version, authorized terms, event and receipt times.

1. Index authorized observations.
2. Apply rule/window and context.
3. Link events and source evidence.
4. Classify candidate and deduplicate eligible alert.
5. Assign triage and evidence follow-up.
6. Exhibit explicit no-match and unavailable view for each evaluated scope.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | CTI or ML signal may enrich context if available. Recompute with changed rule or evidence as new lineage rather than rewriting. Record revoked rule effective interval. SM-08 OPEN → TRIAGED → ESCALATED/CLOSED, or reopen with new basis. |
| Failure and recovery | Malformed rules are held; degraded ingestion and unsupported fields lower coverage and produce explicit partial/unknown scope. Captured originals remain intact. Restore observation collection or an approved rule revision, and replay only exact bounded inputs. Allow human review of prior partial or conflicting observations. |
| Security enforcement | Restrict searches and buses by tenant, role, approved rules and ingest quotas. Link exact snapshots and preserve reviewer evidence. |
| Evidence and audit | Normalized traces, rule/version and matched evidence, alert case reference, triage and false-positive record. Rule update/approval, evaluation result, alert dedup, escalation and closure. |
| Completion | Operator can review the reason and evidence for alerts or scoped negative outcome under the exact rule/version. |
| Capability references | CAP-04-02, CAP-06-02, CAP-13-01, CAP-13-02, CAP-14-01, CAP-15-01, CAP-16-03, CAP-18-02, CAP-21-02, CAP-23-04 |

## WF-13 Missing evidence detection and gap resolution

Authenticated intake observes sequence jump, late arrival, duplicate, missing heartbeat, unusual volume or declared cross-source inconsistency. Registered stream/epoch with known expectation basis, contextual observation scope, grace policy and time uncertainty where applicable.

1. Update accepted per-stream high-water mark and sparse intervals.
2. Distinguish gap, duplicate, conflict and reorder.
3. Record pending and derive bounded grace.
4. Reassess authenticated coverage, health and clocks at closure.
5. Confirm only observable supported gap or retain unknown.
6. Reconcile late arrival and record reopened/premature confirmation.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Unsequenced or unobservable stream offers suspicion/health only. New epoch requires signed restart evidence. Temporal/volume and cross-source signals do not alone confirm lost records. SM-06 PENDING → CONFIRMED_OBSERVABLE/DELAYED_RESOLVED/UNKNOWN; late arrivals after confirmation → REOPENED → resolved with reason. |
| Failure and recovery | When epoch, authenticated clock or health fails, pause confirmation and request evidence. Retain scope and diagnostic state instead of claiming completeness. Obtain authenticated epoch/expected-sequence support and trusted observation status. Revisit pending/unknown intervals and append late resolution under the same scope. |
| Security enforcement | Verified source identity, no cross-tenant observations, bounded sparse state and auditable resolution. |
| Evidence and audit | Expected interval, source refs, timing and state–reason trail, missing-scope warning and assessment input. Heartbeat/epoch state, duplicate/conflict, pending, confirmation/deadline, late reopen and human adjudication. |
| Completion | Attributable decision identifies covered observations, unresolved scope, and reproducible clock/expectation conditions. |
| Capability references | CAP-05-01, CAP-05-02, CAP-06-01, CAP-06-02, CAP-14-02, CAP-14-03, CAP-21-01, CAP-23-06, CAP-24-02 |

## WF-14 Incident investigation and management

SOC alert, direct evidence or trusted CTI observation opens a case. Authorized case owner and tenant, allowed evidence link, known alert or manually registered issue.

1. Open case and priority/risk context.
2. Assign investigator and review observations.
3. Join authorized exact evidence, provenance, custody and CTI.
4. Record corroborated, disputed and unknown findings.
5. Review dispositions, report and optional controlled handoff.
6. Close or reopen with explicit reason.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Work without AI or external proof shows partial context. Human approver can escalate or request additional evidence. Case changes append audit record. SM-09 OPEN → TRIAGE → INVESTIGATING → REVIEW → CLOSED; explicit REOPENED route. |
| Failure and recovery | Stage blocked workflow if authority or required evidence is missing. Restore case state by version guard and append corrections without rewriting originals. Resume held case after evidence and authorization checks; merge additional exact refs into a new case revision, preserving past closure and reviewer reasons. |
| Security enforcement | Purpose-based reading, classification, no unauthorized release and protected proof states. |
| Evidence and audit | Case timeline, alert/CTI links, findings, review/closure decision and report references. Open, assign, evidence view/link, approvals, escalation, reopen and close. |
| Completion | Incident status, fact/claim distinctions, supporting evidence and unresolved checks are independently reviewable. |
| Capability references | CAP-04-02, CAP-09-02, CAP-10-01, CAP-10-02, CAP-13-01, CAP-13-02, CAP-14-01, CAP-14-02, CAP-14-03, CAP-15-01, CAP-15-02, CAP-16-03, CAP-21-02, CAP-23-01, CAP-23-03, CAP-23-04, CAP-23-05, CAP-23-06 |

## WF-15 CTI ingestion, quality assessment and correlation

Authorized CTI artifact is imported or reviewed alongside tenant security observations. Allowed input source, tenant collection and dissemination scope, exact identifier/version and artifact access.

1. Validate and register immutable object/source assertion.
2. Normalize observables with exact attribution.
3. Evaluate freshness, provenance, relevance, corroboration and separately assessed reliability.
4. Correlate to eligible scoped events.
5. Present source and conflict states for human review.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Separate observed, reported and inferred intelligence. Deduplicate syndicated claims without removing historical lineage. Stale or incompatible contexts remain visible. SM-10 RECEIVED → ACCEPTED/QUARANTINED → ACTIVE/STALE/SUPERSEDED/REVOKED. |
| Failure and recovery | Malformed or conflicting input is quarantined/versioned with raw record retained. Avoid assertions of truth from valid digest. Review unknown confidence without forcing a number. Reassess private CTI with an approved source and exact version or add a new attributed correction. Maintain a visible trace of disagreements and earlier scores. |
| Security enforcement | Private collection scope, tenant-aware joins, structural validation and approval for later sharing. |
| Evidence and audit | Private object revisions, quality/reliability components and match/conflict evidence. Import/classification, source and assessments, correlation and policy-aware share request. |
| Completion | CTI output is attributable, exact-version, scope-limited and independently distinguishable from proof validity. |
| Capability references | CAP-04-02, CAP-10-01, CAP-10-02, CAP-13-01, CAP-13-02, CAP-16-01, CAP-16-02, CAP-16-03, CAP-17-01, CAP-19-01, CAP-19-02, CAP-21-01, CAP-21-02, CAP-23-04, CAP-23-06 |

## WF-16 BCBCTI intelligence sharing and verification

An eligible private CTI object/version is approved for a defined TAXII collection or exact version verification is requested. Genuine BCBCTI, private access controls, verified STIX/TAXII/profile mapping, authorized roles and approved shared Registry write coordination. Keep pending when prerequisites are open.

1. Freeze approved STIX object and version, classify and bind submission intent.
2. Submit through scoped TAXII adapter.
3. Persist async status and reconcile per object.
4. Read authorized manifest pages and match exact object/version to TAR identity/version.
5. Check private digest and wrapper independently using right Registry/chain scope.
6. Publish only verified proof/reference metadata authorized for that audience.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | When updating keep old STIX/TAR associations. On partially accepted submission process outcomes individually. Resolve revoked or expired audience without erasing historical proof. SM-11 PREPARED → QUEUED → STATUS_PENDING → MANIFEST_PENDING → VERIFIED, with partial, rejected, blocked or ambiguous branches. |
| Failure and recovery | Unverified profile/type casing, inaccessible source, missing status, uncertain page boundary or duplicate update → scoped pending, unavailable or review. Reconcile before any resend. Resume allowed read polls and manifest traversal at the persisted cursor. Reconcile potential effect before any same-ID update or repeat; subject prior holdings to explicit coverage state. |
| Security enforcement | Authorized private ingress/storage and collection policy, scoped service identity, data minimization and guarded external writer scope. |
| Evidence and audit | Submission, status history, exact manifest binding, dual digest results, chain, profile and recipient evidence. Approved publication, attempt, per-item state, manifest cursor, verification, retry and grant changes. |
| Completion | A recipient checks the exact authorized version or sees an explicit unresolved/failed dependency. A mere acknowledgment cannot produce verified sharing. |
| Capability references | CAP-03-01, CAP-03-02, CAP-12-01, CAP-12-02, CAP-12-03, CAP-12-04, CAP-16-01, CAP-17-01, CAP-17-02, CAP-17-03, CAP-22-02, CAP-23-02, CAP-24-02, CAP-24-03 |

## WF-17 Machine Learning analysis

Authorized model work, scoring or calibration update is requested. Scoped feature/label inputs, versioned cohort and model purpose, available approved computation, reviewer controls and validation budget.

1. Register dataset/split and feature schema.
2. Train candidate only on permitted training split.
3. Compare and calibrate under frozen validation.
4. Review and approve model scope.
5. Compute versioned inference for known input with separate anomalies and calibrated output where supported.
6. Monitor shift and request human revalidation.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Benchmark robust/rule baseline on same input scope. Missing labels preclude supervised claim, unsupported or out-of-distribution input yields explicit abstention. SM-12 REQUESTED → QUEUED → RUNNING → RESULT_READY → REVIEWED (where consequential), ABSTAINED, FAILED, UNAVAILABLE or CANCELLED. |
| Failure and recovery | Unknown model/data version, training leak, provider failure or resource limit holds output; retry safe immutable job or use approved labelled fallback. Drift triggers review, without auto-promoting new models. Restore approved model versions and stable features, re-run bounded job or explicit fallback, and require authorized re-assessment after drift. |
| Security enforcement | Dataset permissions, tenant-scoped feature lineage, model registry and separate review, bounded compute. |
| Evidence and audit | Model, feature and split version, inference score and basis, drift/calibration and test evidence. Training initiation/approval, model publish, scoped score request/result, unknown/abort and drift decision. |
| Completion | Users can distinguish a model result and its preconditions from proof or risk, with independently reproducible analysis artifacts. |
| Capability references | CAP-16-02, CAP-18-01, CAP-18-02, CAP-18-03, CAP-21-01, CAP-21-02, CAP-23-04, CAP-23-06 |

## WF-18 NLP-based intelligence extraction

Authorized reports or permissible evidence need typed extraction and normalization. Approved versioned text or derived view, declared language/encoding and authorized task.

1. Resolve exact text and original offset mapping.
2. Parse structured indicators with an approved parser.
3. Run named-entity and relation extraction by approved pipeline.
4. Preserve surface form, exact spans and normalized identity.
5. Separate assertion from inference and register structured artifact with uncertainty and confidence basis.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Unknown language or unstructured input may use an approved deterministic parser for supported spans only. Human reviewers annotate contradictions without modifying originals. SM-12 progresses through extraction to structured result/review or explicit abstention/error. |
| Failure and recovery | Malformed input/decoding failures are typed, preserving original link. Retain partial results as scoped derivatives and restart with corrected trusted decoding/pipeline. Retry permitted extraction after correcting source encoding or parser context under a new method record. Preserve valid partial extraction and original location. |
| Security enforcement | Tenant policy, input safety, offset integrity and versioned ACL. No private corpus disclosure. |
| Evidence and audit | Entities and relations, spans, provenance and exact extractor or fallback version, validation and analyst disposition. Source access, pipeline execution, ambiguity and reviewer outcome. |
| Completion | Every accepted extraction or relation is attributable to an exact source or explicitly marked inferred/unknown. |
| Capability references | CAP-19-01, CAP-19-02, CAP-20-01, CAP-21-01, CAP-23-04, CAP-23-06 |

## WF-19 LLM/RAG evidence-grounded investigation

Authorized analyst requests investigation explanation, CTI interpretation or report assistance. Exact incident/evidence scope, current recipient/tenant grant, approved retrieval/model/prompt/output policy and available data classification.

1. Authorize before retrieval and ranking.
2. Reauthorize before passage hydration.
3. Provide protected deterministic proof status and scoped ML/NLP outputs, keeping retrieved content untrusted.
4. Generate claim-level structured draft with references and uncertainty.
5. Validate citations and schema, recheck permission, abstain where unsupported.
6. Require human approval for consequential output.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Allow scoped lexical/extractive fallback with explicit method and same guards. Carry independent proof even when no AI response exists. Keep unsupported claim and abstention audit separate. SM-12 REQUESTED → RUNNING → RESULT_READY/ABSTAINED/UNAVAILABLE/FAILED → REVIEWED where permitted; refusal remains observable. |
| Failure and recovery | Prompt/data boundary violation, unavailable model or invalid citations → protected rejection or abstention. Retry only current scope with approved versions, no external fallback disclosure. Refresh authorized evidence scopes, retry safe approved retrieval or request extractive fallback. Review exact citations and retain original proof and prior abstentions. |
| Security enforcement | Tenant-aware ACL before ranking and hydration, no credential/tool actions, protected output and human review. |
| Evidence and audit | Structured cited claims, source spans, retrieval trace, uncertainty, model/tool version, proof refs and review. Query/request, scoped retrieval, validation/abstention, output review, scope change and sanitized denial. |
| Completion | Every publishable claim is scoped and supported or explicitly withheld/qualified, with no AI authority over security state. |
| Capability references | CAP-03-01, CAP-03-02, CAP-08-02, CAP-15-02, CAP-19-01, CAP-19-02, CAP-20-01, CAP-20-02, CAP-21-01, CAP-23-02, CAP-23-03, CAP-23-04, CAP-23-06, CAP-24-05 |

## WF-20 Multidimensional trust assessment

A reviewer asks for trust evaluation of an evidence or incident snapshot. Versioned evidence, independently sourced proof checks where available, bounded source scope and approved decision policy.

1. Compute I and A from deterministic inputs.
2. Determine C for observable expectations.
3. Record R and Q from attributed adjudication/CTI and relevant analysis.
4. Record U from absent/conflicting/censored inputs.
5. Apply noncompensatory gate and retain per-dimension reasons.
6. Record RISK as a separate assessment if enough context exists.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Permitted partial evaluation exposes dimensions explicitly. Preserve contradictory signals, disclose unresolved evidence and allow review without flattening to a single score. Assessment immutable snapshot version; reasons change only in new assessment. Bad proof remains FAILED for that exact input context. |
| Failure and recovery | Invalid required proof blocks validity. An unavailable proof, contradictory attribution or missing labels yields typed missing/unavailable/conflict/unknown and prevents ungrounded claims. Reassess immutable snapshot with new authorized evidence or record missing sources and reason. Preserve prior per-dimension outcomes and separate risk. |
| Security enforcement | Tenant/purpose checks, protected deterministic verdict, versioned source inputs and report review. |
| Evidence and audit | Trust vector, scoped verification/risk record, evidence reasons, policy version and review context. Trigger, input refs, deterministic outcome, unknown/sensitivity and disposition. |
| Completion | Every dimension has scoped reason plus evidence or explicit absence. Separate risk and unresolved proof are visible. |
| Capability references | CAP-14-03, CAP-15-01, CAP-15-02, CAP-16-02, CAP-16-03, CAP-18-01, CAP-18-02, CAP-18-03, CAP-19-01, CAP-19-02, CAP-20-01, CAP-20-02, CAP-21-01, CAP-21-02, CAP-22-03, CAP-23-03, CAP-23-04, CAP-23-05, CAP-23-06 |

## WF-21 Independent evidence verification

An authorized verifier receives a release, exact reference or independently collected observations. Authorized exact package/access, independent verifier build/policy, independently trusted signer and applicable chain configuration.

1. Parse package locally with version and profile guards.
2. Verify raw bytes, manifest, trusted signer and local proof types.
3. Evaluate custody chronology and exact version.
4. Independently retrieve genuine TAR/version and chain checksum as applicable.
5. Check CTI binding when required.
6. Return structured checks and scoped verdict with reasons.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Offline checks can succeed for local sub-scope when external check is unavailable. Historical exact version never falls back to current. Unsupported versions require explicit revised policy or indeterminate. SM-02 CREATED → LOCAL_CHECKED → EXTERNAL_PENDING where applicable → COMPLETED with scoped statuses, or terminal unreadable/aborted. |
| Failure and recovery | Explicitly distinguish invalid, untrusted, missing, unavailable and indeterminate. Retry only safe, scoped reads or new append-only run, and track changed checkpoints. Resume approved bounded independent reads with exact version inputs or create a new linked verification run. Do not assume provider recovery confirms the required proof. |
| Security enforcement | Independent CLI and independently configured trust. Producer verdict and Explorer display are informational. Scope is exact package, tenant disclosure and identity. |
| Evidence and audit | Independent report, per-check evidence and verified/rejected byte/version bindings, checkpoint and tool version. Verifier run, requested/observed checks, dependency status and export notice; keep offline logging under verifier control. |
| Completion | A third party can reproduce permitted checks, interpret every limitation, and cannot classify a wrong/unavailable proof as valid. |
| Capability references | CAP-03-01, CAP-07-01, CAP-07-02, CAP-07-03, CAP-07-04, CAP-08-02, CAP-10-01, CAP-10-02, CAP-11-01, CAP-12-02, CAP-12-04, CAP-14-02, CAP-17-02, CAP-17-03, CAP-21-01, CAP-22-01, CAP-22-02, CAP-22-03, CAP-23-02, CAP-23-03, CAP-23-04, CAP-23-06, CAP-24-03, CAP-24-06 |

## WF-22 Evidence package export and controlled sharing

An authorized requester submits a need to transfer a selected evidence package or approved report. Approved intent with exact evidence versions, recipient, purpose and classification, retention and approvals. Required proof and access scope declared.

1. Compile minimum permitted originals/references and proof/custody information.
2. Generate signed or independently trusted reference manifest and package digest.
3. Submit exact package to separate approver.
4. Release by approved audience and identifier.
5. Record receipt proof or uncertain delivery and allow independent recheck.
6. Expire or revoke access with retained audit.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Share a redacted derivative with parent identity where authorized. Offline release separates actual disclosure from further revocable online access. Redacted package can state explicitly omitted original scope. SM-13 DRAFT → APPROVAL_PENDING → APPROVED → RELEASED → RECEIPT_RECORDED/EXPIRED/REVOKED; correction creates successor version. |
| Failure and recovery | Wrong recipient, missing metadata, failed proof requirement or expired grants hold release. Reissue only after correction and new approval. Preserve receipt and reconcile uncertain transfer. After correcting content or recipient scope, freeze a new approved version, record actual release and continue only under current permission. |
| Security enforcement | Data minimization, digest-bound approval, recipient-scoped credential, disclosure review and off-chain privacy. |
| Evidence and audit | Package version, manifest, authorized purpose/audience and evidence omissions, delivery/receipt and recheck references. Draft, approve/reject, release, actual access and receipt, expiry/revocation and any correction. |
| Completion | Authorized recipient can retrieve only the approved materials and a reviewer can identify withheld or unavailable checks. |
| Capability references | CAP-02-02, CAP-03-01, CAP-03-02, CAP-08-01, CAP-08-02, CAP-08-03, CAP-11-02, CAP-15-02, CAP-17-03, CAP-20-01, CAP-20-02, CAP-22-01, CAP-22-02, CAP-22-03, CAP-23-01, CAP-23-02, CAP-23-03, CAP-23-05, CAP-24-05, CAP-24-06 |

## WF-23 Reporting and security audit

Stakeholder requests an approved report, security audit, verification report or compliance/release evidence. Reporting scope, approved role and access, exact supporting evidence references, review and publication controls.

1. Bind report scope to versioned incident, audit and verifier sources.
2. Separate observed findings, summaries, uncertainty and unsupported or previous results.
3. Attach permitted data and required review.
4. Record generation, redaction, review and access.
5. Return reproducible projection and retained audit path.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Reports can use deterministic output if AI is unavailable. Competition dossier reuses real observed results, adoption hypotheses and artifact obligations under P39/P40. Report draft → reviewed → disclosed/withheld; audit append-only, with superseding correction record and versioned publication. |
| Failure and recovery | Audit-store interruption for sensitive effects holds the action. Limit disclosure and mark stale/missing data, then retry safe reads when restored. Restore audited resources and rebuild authorized projection from exact eligible source versions, with independent approval before publication. |
| Security enforcement | Publish minimal authorized projection with no raw secrets; independent signoff, policy and evidence reference audit. |
| Evidence and audit | Reproducible report version, release checklist, policy decision and auditable evidence path. Report build, evidence query, redaction/approval, publication and audit access. |
| Completion | Authorized viewer sees accurate evidence and can trace result scope and any unavailable/blocked checks. |
| Capability references | CAP-03-01, CAP-03-02, CAP-08-02, CAP-08-03, CAP-09-02, CAP-10-02, CAP-11-01, CAP-11-02, CAP-14-01, CAP-15-01, CAP-15-02, CAP-18-03, CAP-20-02, CAP-21-01, CAP-21-02, CAP-22-01, CAP-22-03, CAP-23-01, CAP-23-02, CAP-23-03, CAP-23-04, CAP-23-05, CAP-23-06, CAP-24-04, CAP-24-05, CAP-24-06 |

## WF-24 External service outage and recovery

An attempt times out, a protected dependency fails or a lease expires before certainty. Durable outbox and job/attempt state, approved response plan, no new approval inferred from liveness or this specification.

1. Classify outage and pause affected admission.
2. Record pending work and ambiguous attempts under correct signer/collection.
3. Preserve independent local checks and original data.
4. Recover lease/observability, then reconcile through authorized saved receipt, version, chain and manifest lookups.
5. Resume confirmed non-executed safe work under guard or hold manual review.
6. Verify before publishing state.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Read-only queries use bounded independent retry. If a service reports health before the exact result is observed, the commitment remains unresolved. Treat confirmed network reset as distinct trust checkpoint change. SM-04, SM-05, SM-11 and SM-14 route to blocked/ambiguous/reconcile/wait, followed by verified, rejected or manual-review outcomes. |
| Failure and recovery | Avoid blind write replay and duplicate commitment. Validate durable evidence, tenancy and outcome visibility before resume. Escalate if limits or approvals cannot resolve effect. Fence workers and recover shared observation before resuming; explicitly resolve each affected pending intent and preserve evidence of ambiguous effects. |
| Security enforcement | Authenticated scoped operators, no fallback to unauthorized endpoints, durable outbox and secret-free diagnostics. |
| Evidence and audit | Outage timeline, queue/lease/intents, independent readback and resolution records, data preservation evidence. Health transitions, lease expiry, failure class, observed external result, authorization and disposition. |
| Completion | Evidence is preserved, each intent has a visible state, and external proof succeeds only when independently observed. |
| Capability references | CAP-06-03, CAP-07-04, CAP-12-01, CAP-12-02, CAP-12-03, CAP-12-04, CAP-17-01, CAP-17-02, CAP-17-03, CAP-22-02, CAP-24-02, CAP-24-03, CAP-24-04, CAP-24-05 |

## WF-25 System administration, monitoring and recovery

Approved configuration, resource condition, performance review or recovery request. Approved isolated project, pinned artifacts/policy and explicit owner authority. Data safeguards and maintenance prerequisites apply to recovery.

1. Select scoped administration task and verify compensation/safety plan.
2. Observe health, queue and isolation state through approved telemetry.
3. Apply approved configuration prospectively or stage a consistent backup.
4. Verify restore independently in isolated scope, recompute evidence and reconcile external intent.
5. Review logs, resource budget and release-gate evidence.

| Aspect | Expected behavior |
| --- | --- |
| Alternate paths and state changes | Observe read-only status without maintenance approval. With missing external provenance leave integrated component disabled. Resource pressure pauses admission with preserved originals and monitored backlog. SM-14 queued/leased/running/retry/hold states and SM-15 retention; config revision active or rolled back with retained audit. |
| Failure and recovery | Failed backup or unknown side effects prevent promotion/recovery. Restore requires measured destination, app-consistent backup and independent tests under approved window. Do not impact unrelated workloads. Apply scope-approved rollback/restore only after independent readable backup and authorization. Validate tenant and outbox consistency before declaring readiness. |
| Security enforcement | Project network and storage isolation, least privilege, distinct approval, audit and signed backup/restore evidence. |
| Evidence and audit | Run/environment version, permissioned health and capacity observations, backups and verified restore references, authorized release disposition. Configuration/credential changes, backup/restore approvals, recovery checkpoint, quota alarms and release review. |
| Completion | Operational outcome reproducible under authorized scope, with scoped readiness or unresolved condition distinctly recorded. |
| Capability references | CAP-01-02, CAP-02-01, CAP-03-02, CAP-06-03, CAP-08-03, CAP-12-03, CAP-18-01, CAP-18-03, CAP-23-01, CAP-23-04, CAP-23-05, CAP-23-06, CAP-24-01, CAP-24-02, CAP-24-03, CAP-24-04, CAP-24-05, CAP-24-06 |

[Capability register](PRODUCT_CAPABILITY_REGISTER.json) · [State machines](STATE_MACHINE_SPECIFICATION.md) · [Authority](ACTORS_AND_PERMISSIONS.md)
