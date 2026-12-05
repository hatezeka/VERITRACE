# Functional module specification

All modules use their canonical names and stable identifiers. The [module functional contracts](MODULE_FUNCTIONAL_CONTRACTS.json) provide the structured representation. Operation IDs resolve to the [capability register](PRODUCT_CAPABILITY_REGISTER.json) for grants, control conditions, planned validation and phase assignment. Mutual connections between modules describe logical interactions. Per-capability prerequisites and the [roadmap](../architecture/ENGINEERING_ROADMAP.json) govern build order.

## M01 Identity

Issue attributable human and service identities and scoped session references. M02 owns membership, M03 grants operations and M07 owns verification trust policy. Login supplies identity and context, never resource authority.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-01-01 Authenticate principal and scope the session · CAP-01-02 Manage principal, credential and service identity lifecycle. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-ORG-ADMIN, ACT-PLATFORM, ACT-SOC-MANAGER, ACT-STAKEHOLDER, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Approved principal enrollment, issuer, credential or recipient grant, tenant selector and current revocation context. Approved issuer and credential/recipient challenge. A scoped service and active membership/recipient grant exist where needed. |
| Output and postcondition | Principal, scoped session or rejection, credential/public binding lifecycle and evidence of revocation. Subsequent services can independently check expiry, scope, tenant/recipient and current principal status. |
| Entities | ENT-PRINCIPAL, ENT-SESSION, ENT-MEMBERSHIP, ENT-GRANT, ENT-KEYREF |
| Business policy and lifecycle | Service identities are distinct from interactive users; recipient sessions carry the exact package audience without ambient membership. Invalidate sessions after revocation/policy change. Principal enrolled/active/suspended/revoked; session issued/expired/revoked. |
| Dependencies and trust boundary | Internal collaborators M02, M03, M07, M24. Identity provider and credential custody are implementation choices under PD-01. Untrusted client credentials enter via authenticated issuer and transport. Tokens, recovery factors and secret material stay outside logs. |
| Security | Verify issuer and scope, bind audience, keep tokens ephemeral and audit denial/revocation; require separate privilege approver. SC-02, SC-03, SC-07, SC-08, SC-11, SC-17, SC-19. |
| Failure and recovery | Expired token, revoked issuer, ambiguous identity or unavailable verifier yields deny. Reauthenticate from approved issuer or revoke and re-enroll; preserve historical public trust refs. |
| Audit and observability | Issue/revoke event, scoped actor/audience, anonymized denial and propagation measurement. |
| Requirements and phases | ARCH-03, INN-04, SEC-01, SEC-02. Implementation P12. Initial or later validation P12, P36, P38. |

## M02 Tenancy

Provide tenant lifecycle and scoped ownership contexts for all product operations. M01 authenticates actor and M03 authorizes actions. Tenant policies are separate from cloud/operator global metadata.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-02-01 Establish tenant and data ownership context · CAP-02-02 Manage organization membership and scoped sharing context. Authorized profiles are ACT-AUDITOR, ACT-ORG-ADMIN, ACT-PLATFORM, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Approved tenant intent, owned resources, authenticated principal or precisely granted recipient, governance policy revision. Defined tenant authority and scoped project persistence; membership mutation must match an active tenant. |
| Output and postcondition | Tenant context and immutable ownership, membership versions and scoped provisioning disposition. All subsequent objects retain tenant ownership. Suspension and revocation are observable. |
| Entities | ENT-ORG, ENT-MEMBERSHIP, ENT-GRANT, ENT-VAULT, ENT-WORK |
| Business policy and lifecycle | Use tenant-qualified keys and RLS consistently. Changing a principal's tenant does not migrate objects or share evidence. No operational worker bypasses current authorization. Tenant proposed/active/suspended/archived; membership proposed/active/revoked/expired. |
| Dependencies and trust boundary | Internal collaborators M01, M03, M08, M24. Private PostgreSQL primary persistence; actual physical namespace layout deferred to P11. Platform allocation vs tenant data plane; external recipient context explicitly partitioned. |
| Security | Tenant isolation, least privilege, data-classified membership access and scope verification on recovered sessions. SC-02, SC-03, SC-04, SC-05, SC-11, SC-19. |
| Failure and recovery | Inconsistent ownership, tenant unknown or incompatible membership yields denied or held provisioning. Reconcile same tenant intent with audit, renew authorization and preserve prior resource refs. |
| Audit and observability | Owner and policy change, active tenant indicator, RLS failure denial and audit evidence. |
| Requirements and phases | ARCH-03, SEC-02. Implementation P11, P13. Initial or later validation P11, P13, P38. |

## M03 Authorization

Decide operation and resource access, enforce separation and bind approval. M01 authenticates, M02 supplies ownership, and domain modules manage transitions. Policy never changes proof validity.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-03-01 Evaluate resource- and operation-level authorization · CAP-03-02 Authorize sensitive decisions with separated duties. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-ORG-ADMIN, ACT-PLATFORM, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Authenticated principal/job, tenant and resource/version, action, purpose/classification and approval context. Current actor and tenant scope plus checkable policy version; sensitive operation names requester and distinct approving actor. |
| Output and postcondition | Permit/deny and allowed projection; immutable scoped decision for sensitive intent. Domain action has auditable grant fingerprint and policy context or sanitized denial. |
| Entities | ENT-GRANT, ENT-APPROVAL, ENT-PRINCIPAL, ENT-PACKAGE, ENT-CTI_SHARE, ENT-CUSTODY |
| Business policy and lifecycle | Default deny. Bind operation to exact tenant and object. Check at ingress and effect with per-item boundary. Separation of requester, approver and executor for protected decisions. Grant proposed/approved/effective/revoked or expired; approval decision append-only. |
| Dependencies and trust boundary | Internal collaborators M01, M02, M08, M11, M20, M23. None at contract level; issuer and policy framework choice deferred. Untrusted arguments from API/jobs, search indices and renderer cannot authorize the data plane. |
| Security | Apply access filters before query/ranking, RLS, least privilege, restricted audit and grant revocation. SC-02, SC-03, SC-04, SC-05, SC-09, SC-11, SC-17, SC-19. |
| Failure and recovery | Policy, ownership, scope or independent approval missing denies effect. No fallback to global admin. Prompt correct scope or seek approved positive grant; reread per operation. Previously approved effect cannot be repeated after revocation unless safe policy permits. |
| Audit and observability | Decision log includes purpose, actor, resource reference, policy version, outcome and safely redacted denial. |
| Requirements and phases | ARCH-03, ARCH-05, BCB-06, SEC-02. Implementation P13. Initial or later validation P13, P38. |

## M04 Assets

Register stable scoped assets and make aliases reproducibly resolvable as of a time. Sources and collection rights are M05, case identity is M15. Asset association is attributed context, separate from proof of origin.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-04-01 Register and version tenant assets · CAP-04-02 Resolve tenant asset aliases by effective time. Authorized profiles are ACT-ANALYST, ACT-COLLECTOR, ACT-CTI, ACT-FORENSIC, ACT-INCIDENT, ACT-ORG-ADMIN, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Tenant registration with owner/type, aliases, effective intervals, scope and supporting registration evidence. Valid tenant owner and a distinguishable identity or explicit alias dispute. |
| Output and postcondition | Stable asset version, authorization-scoped projection and resolved/unknown/conflicting alias. Evidence can refer to exact asset version; unresolved aliases remain distinct and attributable. |
| Entities | ENT-ASSET, ENT-SOURCE, ENT-EVENT, ENT-INCIDENT |
| Business policy and lifecycle | Uniqueness scoped by tenant, type and effective interval. Preserve historical alias binding. Event consumers may request provenance and document assumptions. Asset proposed/active/suspended/retired; alias versions append. |
| Dependencies and trust boundary | Internal collaborators M02, M05, M13, M15. Existing endpoint/asset systems via authorized profiles; no general discovery required. External names or identifiers are untrusted hints and must pass scope/lifecycle checks. |
| Security | Guard ownership and classified asset identity; deny cross-tenant and overbroad joins. SC-03, SC-04, SC-05, SC-09, SC-11. |
| Failure and recovery | Stale, conflicting and unresolved aliases yield scope-safe outcomes. Authorize explicit correction and preserve old classifications for historic events. |
| Audit and observability | Asset registration/version, alias status/owner, authorization decisions and source-reference trail. |
| Requirements and phases | ARCH-02, ARCH-03, OFF-03, SEC-02. Implementation P11. Initial or later validation P11, P36, P38. |

## M05 Secure Collectors

Enroll least-privilege collectors and produce attributable acquisition and liveness. M06 owns ingest receipt and normalization, M07 signs manifests, M14 estimates observable gaps. A heartbeat conveys liveness evidence under its profile.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-05-01 Enroll collector, source and observation profile · CAP-05-02 Acquire original bytes and deliver authenticated stream observations. Authorized profiles are ACT-COLLECTOR, ACT-CUSTODIAN, ACT-ORG-ADMIN, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Enrolled source/asset/stream, approved protocol, scoped credentials, exact bytes, sequence/epoch and observation clocks. Authorized collection scope, transport and expected source behavior. Clock and sequence assumptions are declared per profile. |
| Output and postcondition | Captured material and authenticated envelope or liveness record, stable retry identity, spool and matching receipt. Exact bytes delivered and kept until accepted receipt or bounded failure, with unavoidable loss reported. |
| Entities | ENT-COLLECTOR, ENT-SOURCE, ENT-STREAM, ENT-EPOCH, ENT-OBSERVATION, ENT-INTAKE |
| Business policy and lifecycle | Authenticated epoch changes require prior/new relation and restart evidence. Preserve exact capture, bounds, no invented timestamps or contiguous sequence for unsupported sources. Collector enrolled/active/disabled; spooled source attempt pending/sent/accepted; liveness observation attributable. |
| Dependencies and trust boundary | Internal collaborators M01, M03, M04, M06, M07, M14. Approved existing SIEM/log/forensic sources; connector profiles pending P14/P15. Source, collector device, spool and intake are distinct trust boundaries. |
| Security | Transport authentication, scoped credential, secure spool, allowed input/size and replay protection. SC-01, SC-02, SC-03, SC-06, SC-07, SC-08, SC-09, SC-10, SC-11, SC-12, SC-17. |
| Failure and recovery | Expired identity, duplicate/reorder, network outage or spool exhaustion may affect covered observations. Keep same retry identity, preserve spool within approved limits and notify outage/unknown source contract. Rotate/re-enroll under policy. |
| Audit and observability | Collect acquisition identity, scope/clock evidence, send/retry and receipt, admitted epoch and gap-monitoring inputs. |
| Requirements and phases | ARCH-02, ARCH-03, INN-03, SEC-02. Implementation P14. Initial or later validation P14, P36, P38. |

## M06 Evidence Ingestion

Durably accept exact bytes and emit versioned derivative observations and work. M08 owns final vault storage/retention and M07 owns sealed manifest proof. M12 owns Registry-specific replay and M14 interprets missing observations.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-06-01 Validate and durably accept evidence intake · CAP-06-02 Normalize events as versioned derivatives · CAP-06-03 Deliver durable analytical and commitment work. Authorized profiles are ACT-ANALYST, ACT-COLLECTOR, ACT-CUSTODIAN, ACT-FORENSIC, ACT-PLATFORM, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Authenticated capture envelope and bytes, stable replay key, staging coordinator, parser profile and operation intent. Source grant, transport and format bounds apply. Staged bytes must be checked and recoverable before durable accept. |
| Output and postcondition | Durable receipt, preserved original handle and immutable normalized derivative, outbox/job checkpoint or conflict disposition. A committed row/outbox and durable bytes support receipt. Parsing failure leaves original intact, with exact upstream scope. |
| Entities | ENT-INTAKE, ENT-EVIDENCE, ENT-EVENT, ENT-WORK, ENT-CONFLICT |
| Business policy and lifecycle | Atomic accepted metadata and job intent. Same key plus digest returns existing state; different digest holds a conflicting attempt. Derived shape scoped by version. SM-01 and SM-14. Parser derivative partial/unsupported independent of accepted receipt. |
| Dependencies and trust boundary | Internal collaborators M03, M05, M07, M08, M13, M14, M24. Source formats/profiles; no actor controls unknown upstream event semantics. Ingress and storage cross explicit authenticated boundaries; original hash uses exact untrusted byte stream. |
| Security | Bounds, secure staging, no input execution, tenant-qualified uniqueness and logged retry attempts. SC-01, SC-03, SC-04, SC-05, SC-06, SC-09, SC-10, SC-11, SC-12, SC-16. |
| Failure and recovery | Invalid/malformed input, cross-tenant source, corrupt staging, DB outage or resource saturation. Store protected diagnostics. Use identical acquisition token to resume, verify durable staging and reconcile displayed receipt before accepting new target. |
| Audit and observability | Correlation, replay decision, ingest state/digests by reference, parser and queue versions, denied requests, latency and staleness. |
| Requirements and phases | ARCH-02, ARCH-03, CMP-07, INN-02, INN-03, INN-05, SEC-02. Implementation P15. Initial or later validation P15, P36, P38. |

## M07 Cryptography

Define local deterministic hashes, signature, key trust, chain and Merkle functions. M12 validates external Registry and chain observations, M22 owns independent verdict, M08 preserves bytes. Local digest policy remains distinct from Registry serialization.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-07-01 Hash exact originals and produce a canonical signed manifest · CAP-07-02 Resolve signing trust and historical key validity · CAP-07-03 Maintain per-epoch tamper-evident chains · CAP-07-04 Seal Merkle batches with deadline-aware selection. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-FORENSIC, ACT-PLATFORM, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Exact raw bytes, authorized canonical manifest fields, eligible key history, tenant/epoch, ordered digests and bound batch deadlines. Strict parser, approved schema, exact source, authorized signing purpose/keys, sequence context and leaf scope. |
| Output and postcondition | Raw and manifest hashes, signature envelope, signed checkpoint, batch root and typed proof or deterministic failure. New immutable version scoped to signing policy and coherent chain/tree, or no proof emitted. |
| Entities | ENT-MANIFEST, ENT-KEYREF, ENT-CHAIN_ENTRY, ENT-BATCH |
| Business policy and lifecycle | Use P05 byte contract, immutable batch leaf order, chain head transaction guard, signed scope and explicit algorithm ids. Generate proof outside the raw payload. Credential history; SM-03 batch; chain positions immutable and checkpoints pending/sealed. |
| Dependencies and trust boundary | Internal collaborators M01, M05, M06, M08, M12, M22, M24. Approved key provider/trust distribution, external historical digest compatibility used only through M12. Trusted key storage/issuer and independent verifier trust are separate. Neither caller nor model may assert proof success. |
| Security | Key lifecycle with rotation, revocation, distinct purpose, signed checkpoint scope, strict size/range and replay guards. SC-06, SC-07, SC-08, SC-09, SC-10, SC-11, SC-12, SC-17, SC-19, SC-20. |
| Failure and recovery | Unavailable signer, unauthorized algorithm/key, malformed schema, conflict or already sealed leaf. Keep original protected, retry safe canonical preparation or generate approved new proof version; restore latest valid head idempotently. |
| Audit and observability | Algorithm versions, cryptographic stage/result code, protected key identifiers, batch admission/size and proof provenance. |
| Requirements and phases | ARCH-02, ARCH-03, CMP-05, CMP-07, INN-04, INN-05, SEC-01, SEC-02. Implementation P16, P17. Initial or later validation P16, P17, P36, P38. |

## M08 Evidence Vault

Own encrypted evidence vault and authorization of exact object/version retrieval and retention. M06 accepts into durable staging, M07 seals proof, M09 derives, M11 tracks custody, M03 makes grant decisions. Vault status is a storage observation.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-08-01 Publish encrypted original and derived vault objects · CAP-08-02 Retrieve exact evidence versions and record access · CAP-08-03 Apply retention and holds with safe disposal. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-COLLECTOR, ACT-CTI, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-ORG-ADMIN, ACT-PLATFORM, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Accepted evidence and derived objects, immutable digest, policy/class/hold, authorized resource, staging and key binding. Stable tenant identity and verified expected bytes at publish; approved read grant and key/read context. |
| Output and postcondition | Encrypted published object version, authorized bytes/ref, retention/tombstone and typed storage outcome. Original and derived versions kept separately, with durable availability and attributable retention changes. |
| Entities | ENT-EVIDENCE, ENT-DERIVED, ENT-VAULT, ENT-RETENTION |
| Business policy and lifecycle | Publish only after verified digest/readability and controlled key. Hold overrides disposal. Custody/proof records can survive content deletion when policy allows. SM-01 PUBLISHED, SM-15 retention; object staged/published/quarantined/unavailable/disposed. |
| Dependencies and trust boundary | Internal collaborators M02, M03, M06, M07, M09, M11, M24. Approved isolated vault/storage and key management; PostgreSQL private metadata boundary. Vault data plane never accessible from public services or by opaque locator alone. |
| Security | Tenant-specific access and encryption, proof/byte preservation, controlled deletion and secure restoration. SC-01, SC-03, SC-04, SC-05, SC-06, SC-07, SC-08, SC-09, SC-11, SC-16, SC-18, SC-19. |
| Failure and recovery | Missing/damaged bytes, unavailable keys/store or conflicting retention plan returns unavailable and blocks mutation. Restore checked bytes from authorized backup, resolve hold/retention and prevent lower-trust data fallback. |
| Audit and observability | Record read/write/hold and access attempts, restore and verification references with safe retention facts. |
| Requirements and phases | ARCH-02, ARCH-03, ARCH-05, BLK-02, CMP-05, INN-04, SEC-02. Implementation P18. Initial or later validation P18, P36, P38. |

## M09 Digital Forensics

Perform versioned forensic acquisition examination, transformation and timeline work. Read originals through M08. M10 owns graph topology, M11 appends custody, M15 owns case assignment and closure.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-09-01 Register forensic acquisitions and derived examinations · CAP-09-02 Reconstruct forensic timelines and discrepancies. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Authorized case/scope, exact draft or accepted evidence version, tool/recipe, examiner, clock and actors. Authorized examination or assigned case context, declared examination, fixed input digest and approved tool profile. P19 examination is usable in its own scoped case evidence context before P25 incident linking. |
| Output and postcondition | Examination record, derived output/timeline with explicit disagreements, supporting evidence and version status. Original preserved; each derivative and finding attributable to exact processing and authentic or unknown custody basis. |
| Entities | ENT-EVIDENCE, ENT-DERIVED, ENT-FORENSIC, ENT-INCIDENT, ENT-PROV_NODE, ENT-CUSTODY |
| Business policy and lifecycle | No cross-tenant joins. Keep clock intervals/disputes and account for redaction separately. Findings never overwrite originals or assert legal admissibility. Examination proposed/running/paused/completed/failed/reviewed; new runs versioned. |
| Dependencies and trust boundary | Internal collaborators M03, M07, M08, M10, M11, M15, M23. Approved forensic tooling/inputs; assessment may rely on authorized examiner. Read-only original access, untrusted files and reviewer identity separate from release approver. |
| Security | Least-privilege tool inputs, classified output and examiner/custody provenance. SC-03, SC-04, SC-06, SC-07, SC-09, SC-11, SC-18, SC-19. |
| Failure and recovery | Tamper, missing permissions or unknown format produces bounded unsupported/partial interpretation. Preserve originals and earlier derivatives and rerun authorized recipe with new result and audit. |
| Audit and observability | Tool/version, source refs and digest, status, observations, conflicts, access, mitigation and reviewer. |
| Requirements and phases | ARCH-02, ARCH-03, INN-02, OFF-01, SEC-02. Implementation P19. Initial or later validation P19, P36, P38. |

## M10 Evidence Provenance

Store and provide typed temporal provenance and competing assertions. M11 owns custody action authority, M09 owns case evidence analysis. Graph traversal reports relations, not factual adjudication or access beyond visibility.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-10-01 Append typed tenant-scoped provenance · CAP-10-02 Reconstruct graph paths with explicit conflict boundaries. Authorized profiles are ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Scoped immutable endpoints, asserting actor/type, interval/receipt times, evidence reference and threshold policy. Authorized both endpoints, compatible types and tenant, supported rule and consistent graph revision. |
| Output and postcondition | Versioned nodes, appended edges, bounded paths, conflict/rejection and search scope evidence. Append accepted attribution or retain typed rejection/disputed record. Paths identify truncation, unknown and visible scope. |
| Entities | ENT-PROV_NODE, ENT-PROV_EDGE, ENT-CONFLICT, ENT-EVIDENCE, ENT-DERIVED, ENT-CUSTODY, ENT-CTI, ENT-VERIFY |
| Business policy and lifecycle | Acyclic derivation/custody relations with atomic concurrency guard. Correlation may cycle with visited IDs and bounds. No forced total order for overlapping clocks. Append graph versions and assertion conflicts; dispute/review does not rewrite earlier edge. |
| Dependencies and trust boundary | Internal collaborators M03, M06, M08, M09, M11, M15, M16, M22. None for graph computation; upstream observations keep original bounds and provenance. Tenant and authorized graph scope apply at every hop. Actor/claim authority comes from signed or attributable input. |
| Security | Scope joins, ids and depth/fan-out, protect hidden endpoints and audit both accepted and denied changes. SC-03, SC-04, SC-05, SC-09, SC-10, SC-11, SC-19. |
| Failure and recovery | Cross-tenant, unlawful edge or cycle denied. Dependency/time uncertainty stays visible. Retry versioned transaction, restrict path budgets or append authorized correction preserving counterevidence. |
| Audit and observability | Input/edge exact context, actor and validation code; path specificity, cost, truncation and conflict record. |
| Requirements and phases | ARCH-02, ARCH-03, INN-02, SEC-02. Implementation P20. Initial or later validation P20, P36, P38. |

## M11 Chain of Custody

Record accountable authorized custody changes and checkpoints for evidence versions. M03 grants and M23 reports. M10 models relationships, M22 independently verifies assertions under trust. Custody record alone is an observation about authorized actions.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-11-01 Record and verify attributable custody actions · CAP-11-02 Approve and attest controlled evidence transfer. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-ORG-ADMIN, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Scope, actor, supported predecessor, authorization, custody transition/time and receipt or dispute. Exact evidence scope and current custody context. Transfer has separate approved requester and recipient projection. |
| Output and postcondition | Append-only custody action, checkpoint/receipt or conflict and correction evidence. Next lawful action is attributable and auditable against prior custody and released scope. |
| Entities | ENT-CUSTODY, ENT-APPROVAL, ENT-EVIDENCE, ENT-PROV_EDGE, ENT-CONFLICT, ENT-PACKAGE, ENT-AUDIT |
| Business policy and lifecycle | Reject differing actors or stale authority. Preserve partial receipts and disputed paths. Versioned validation or serialization for custody chronology. SM-07; separate append-only corrected/superseded records and acknowledged or uncertain receipt. |
| Dependencies and trust boundary | Internal collaborators M03, M07, M08, M09, M10, M22, M23. External receipt or reviewer confirmation where applicable, provenance recorded separately. Source, recipient, approver and recorder are separate identity contexts; cross-tenant release uses bounded package, not merged custody. |
| Security | Dual approval, traceable actor identity, exact evidence and policy/reference binding; loss of audit prevents protected mutation. SC-03, SC-04, SC-06, SC-07, SC-09, SC-11, SC-18, SC-19. |
| Failure and recovery | Unauthorized access/forged identity, wrong version, stale head or unresolved receipt retains explicit dispute/deny. Reconcile verified prior custody; append reviewed correction or unresolved receipt. Reissue only fresh authorization. |
| Audit and observability | Record old/new custodian, reason, offered/accepted time, predecessor, denied scope and exact evidence references. |
| Requirements and phases | ARCH-03, INN-02, INN-04, SEC-02. Implementation P21. Initial or later validation P21, P36, P38. |

## M12 Registry Gateway

Own genuine Registry adapter, exact history/read observations and guarded external commitment lifecycle. M07 computes local cryptographic materials, M17 owns STIX/BCBCTI object workflow, M22 independently adjudicates proof, M24 owns integration environment and Explorer routing.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-12-01 Prepare and register genuine scoped TAR commitments · CAP-12-02 Resolve current, historical and receipt TAR references · CAP-12-03 Coordinate write admission, recovery and ambiguous effects · CAP-12-04 Verify chain observations and retain trusted commitment bindings. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-INTEGRATION, ACT-PLATFORM, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Approved typed projection and declared profile, auth/target, expected version, durable intent, receipt and independent chain observations. Exact locked runtime evidence, compatible profile and byte/checksum/chain semantics required before dispatch. Shared writer controls and policy approval apply. |
| Output and postcondition | Scoped Registry attempt journal, exact TAR mapping, reaffirmed commitment binding or typed external/pending/indeterminate state. Durable local tracking without premature success; verified binding only with scoped genuine evidence. |
| Entities | ENT-REG_INTENT, ENT-EXT_ATTEMPT, ENT-EXT_BIND, ENT-MANIFEST, ENT-BATCH, ENT-CTI_BIND, ENT-WORK |
| Business policy and lifecycle | Serial writes across actual Registry/signing guard. Lease/fence internal effects; require read-only reconciliation before safe controlled retry. Separate raw digest, TAR representation, chain observation and exact index. SM-04 and SM-05; explicit blocked/ambiguous/manual review and exact observation context. |
| Dependencies and trust boundary | Internal collaborators M06, M07, M08, M17, M22, M24. Genuine Registry and approved chain RPC; P02/P04 unresolved REG occurrences and Q03–Q05/Q11. Private Registry, wallet and chain facts separate. Unconfirmed upstream messages are observations. Product fields do not define vendor wire. |
| Security | Safe off-chain projection, least privilege credentials/checkpoints, redact payloads and keys, shared write coordination and authenticated transport. SC-03, SC-04, SC-07, SC-08, SC-09, SC-10, SC-11, SC-12, SC-16, SC-17, SC-20. |
| Failure and recovery | Incompatible contract/profile, timeout, partial persistence, wrong chain or exact version mismatch. Never fabricate successful verification. Pause signer/instance if effect unclear, inspect old receipt/chain/version within approved profile, resume only approved safe intent after proof of nonexecution. |
| Audit and observability | Scope/attempt, acquired guard/fence, sanitized observed outputs, rationale and version/digest/chain evidence; health lag and outbox metrics. |
| Requirements and phases | ARCH-03, ARCH-07, BLK-01, BLK-02, BLK-03, BLK-04, BLK-05, CMP-02, CMP-03, CMP-04, CMP-05, CMP-06, CMP-07, CMP-08, INN-05, OFF-02, SEC-01. Implementation P22, P23. Initial or later validation P22, P23, P36, P38. |

## M13 SOC/SIEM

Normalize SOC-facing interpretation through authorized event views and rule correlations. M06 produces normalized derivative events, M14 owns alerts and gaps, M15 owns incident truth and response decisions.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-13-01 Index and query authorized SOC observations · CAP-13-02 Evaluate versioned detections and event correlations. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CTI, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Versioned normalized events and parser refs, asset/link context, configured authorized rules, timing and correlation policy. Tenant-filtered query or approved rule, exact input window and permitted scope. |
| Output and postcondition | Scoped event/search projection or typed detection match/no-match/unknown with evidence and rule version. M14 can independently trace a candidate to rule revision and observed inputs; consumer views disclose scope limitations. |
| Entities | ENT-EVENT, ENT-ASSET, ENT-RULE, ENT-ALERT, ENT-CTI, ENT-INCIDENT |
| Business policy and lifecycle | Rule version and time/tolerance preserved, rule search scoped before aggregating. Inference unavailable does not represent a clean negative. Rule draft/approved/active/disabled/superseded; event view snapshots stable. |
| Dependencies and trust boundary | Internal collaborators M03, M04, M06, M14, M15, M16, M18. Authorized SIEM/log context; support limited to documented source profiles. Incoming events and alerts from external tools are attributed claims and parsed, never command authority. |
| Security | Resource bounds, safe parse/config validation, scoped search and operation audit. SC-03, SC-04, SC-05, SC-09, SC-10, SC-11, SC-12. |
| Failure and recovery | Rule conflict, input malformed/degraded or query unavailable yields scoped status; preserve event versions. Revalidate rule or rerun identified snapshot and retain original evaluation scope/coverage. |
| Audit and observability | Source/parser, rule and observations, evaluation counts, scoped query, mismatch and lag. |
| Requirements and phases | ARCH-02, ARCH-03, OFF-01, SEC-02. Implementation P25. Initial or later validation P25, P36, P38. |

## M14 Detection

Manage alerts and infer missing observable evidence from eligible stream evidence. M05 owns observation/health, M06 owns ingest replay and source conflict, M13 performs correlation, M21 consumes completeness. Statistical signals remain distinct.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-14-01 Deduplicate, route and triage alerts · CAP-14-02 Detect and resolve confirmed observable sequence gaps · CAP-14-03 Evaluate timing, volume and cross-source anomalies. Authorized profiles are ACT-ANALYST, ACT-COLLECTOR, ACT-CTI, ACT-CUSTODIAN, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Normalized events and exact detector results; authenticated epoch/sequence, timing profiles and evidence of stream health or expected heartbeat. Tenant-visible observation and policy, known basis for any confirmed gap. Approved triage or reason to reopen. |
| Output and postcondition | Versioned alerts and status, qualified expected gap/suspicion with origin and scope, resolved or unknown result. Alerts remain linked to original evidence; gap statuses characterize only instrumented expectations. |
| Entities | ENT-ALERT, ENT-GAP, ENT-EPOCH, ENT-OBSERVATION, ENT-EVENT, ENT-CONFLICT, ENT-TRUST |
| Business policy and lifecycle | Dedup same rule/object/window. Store sparse expected intervals and bounded grace. Confirm only if authenticated scope and health justify. Late arrival can reopen and correct visible result. SM-06 gaps and SM-08 alerts, chronology preserves reopen and late resolution. |
| Dependencies and trust boundary | Internal collaborators M03, M05, M06, M13, M15, M16, M18, M21. Only documented observation/clock/source behavior. No universal visibility. Source assertions and statistical signals distinct; tenant-specific watermarks and liveness. |
| Security | No cross-tenant inference, protect source hashes and expected identity, cap interval backlog. SC-03, SC-04, SC-09, SC-10, SC-11, SC-12. |
| Failure and recovery | Source health or sequence unknown, conflicting digest, approximated clocks/outage yield unknown or disambiguation; no false completeness. Hold for confirmed epoch and scope or explicitly reopen with authorized late evidence. Apply bounded retry on soft inputs. |
| Audit and observability | Rule IDs, sequence/health cause and state, hold/reopen, late/duplicate rates and observed window liveness. |
| Requirements and phases | ARCH-02, ARCH-03, INN-01, INN-03, OFF-01. Implementation P25, P26. Initial or later validation P25, P26, P36, P38. |

## M15 Incident Management

Manage assigned incident from evidence-based triage through reviewed resolution. Evidence remains immutable under source owners. M23 assembles reports and M11 controls transfer. Incident decisions are human-attributed.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-15-01 Open, triage and govern incidents · CAP-15-02 Attach investigation conclusions and evidence handoff request. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Assigned tenant case, alert or intake evidence, eligible findings, risk and trust projections, relevant information and review policy. Tenant context and actor authority, owning case and visible references. |
| Output and postcondition | Incident revision, assignment, versioned findings/decision, handoff or reporting request and unresolved states. Instrumented progression or explicit partial/awaiting-evidence state; date and origin for decisions preserved. |
| Entities | ENT-INCIDENT, ENT-ALERT, ENT-EVENT, ENT-FORENSIC, ENT-TRUST, ENT-RISK, ENT-CTI, ENT-CUSTODY, ENT-REPORT |
| Business policy and lifecycle | Case correlation and closure carry exact evidence versions. Human decisions and factual assessment separate from deterministic proofs. Reopening references new or reviewed grounds. SM-09; attached findings versioned, closure/reopening reason retained. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M09, M10, M11, M13, M14, M16, M21, M23. Existing owner systems and approved evidence from authorized sources only. Case intent and recipient role separate. Sharing requires independent approval and package scope. |
| Security | Least privilege case membership, sensitive action approval and audit, no unapproved evidence release. SC-03, SC-04, SC-05, SC-06, SC-09, SC-11, SC-19. |
| Failure and recovery | Wrong authority, stale case state or lack of relevant evidence blocks/holds sensitive operations. Re-read case revision, preserve admitted evidence, authorize changed approval or reopen on new inputs. |
| Audit and observability | Case, last action actor/status, evidence scope, assessment refs and timely action/decision lag. |
| Requirements and phases | ARCH-02, ARCH-03, EVAL-01, INN-02, INN-06, OFF-01. Implementation P25. Initial or later validation P25, P36, P38. |

## M16 Cyber Threat Intelligence

Preserve versioned private CTI, grade source quality and match relevant authorized observations. M17 performs genuine transport and external version binding. M21 applies trust rules. Producer confidence and factual corroboration remain distinguishable.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-16-01 Validate and version private CTI assertions · CAP-16-02 Assess CTI quality and source reliability · CAP-16-03 Correlate tenant CTI to observed security context. Authorized profiles are ACT-ANALYST, ACT-CTI, ACT-CUSTODIAN, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Permitted STIX/other scoped CTI source, type/version/time/provenance, event observations and quality comparator. Tenant and collection rights, identifiable exact object/assertion, known source legitimacy scope. |
| Output and postcondition | Attributable, versioned CTI assertions, factor view and authorized matches/conflicts. CTI remains evidence-linked and distinguishable as observed, reported or inferred. Unverified histories stay explicit. |
| Entities | ENT-CTI, ENT-CTI_SHARE, ENT-CTI_BIND, ENT-EVENT, ENT-INCIDENT, ENT-NLP_RESULT, ENT-CONFLICT |
| Business policy and lifecycle | Do not inflate corroboration with copied reports. Apply time and relevance policy, preserve alternatives, never rewrite previous indicator version. SM-10; quality and correlation as versioned assessments. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M10, M13, M15, M17, M19, M21. STIX compatibility at proposed export and BCBCTI profile dependencies through M17. Private collections, disclosure rules and external reference boundary. Source claims cannot request new access. |
| Security | Least-privilege collection, validation, classification, expiry/retention, no raw private indicator leakage. SC-03, SC-04, SC-05, SC-06, SC-09, SC-10, SC-11, SC-12, SC-18. |
| Failure and recovery | Invalid type/unsupported scope/stale/unattributable indicator or conflicting source leads retention/unknown or quarantine. Mark conflict and append approved correction, retain private source contexts for later review. |
| Audit and observability | CTI version and source, authorized ingestion and quality result, conflict reason, scope and share attempt references. |
| Requirements and phases | ARCH-02, ARCH-03, BCB-01, BCB-04, BCB-05, BCB-06, INN-01, OFF-05. Implementation P27. Initial or later validation P27, P36, P38. |

## M17 BCBCTI

Operate genuine BCBCTI exchange with private, exact-version lifecycle and verification trace. M16 governs CTI assertions, M12 governs Registry/chain admission and records, M22 independently checks exact proof. Official BCBCTI remains mandatory in architecture.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-17-01 Submit authorized STIX to genuine private BCBCTI · CAP-17-02 Track per-object status and verify STIX–TAR version bindings · CAP-17-03 Enforce private CTI access and revocable audience policy. Authorized profiles are ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-INTEGRATION, ACT-ORG-ADMIN, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Approved STIX object/version and collection, transport/status/manifest observations, verified active profile and Registry evidence. Genuine approved isolated service, eligible permissions, selected deployed image/wire, coordinated Registry write and profile confirmed for real effects. |
| Output and postcondition | Durable submission/per-item state, authorized manifest binding and distinct object and wrapper checks or unresolved dependency. Original private CTI retained; exact object–TAR–chain evidence attached only after actual scoped verification. |
| Entities | ENT-CTI, ENT-CTI_SHARE, ENT-CTI_BIND, ENT-EXT_ATTEMPT, ENT-EXT_BIND, ENT-WORK |
| Business policy and lifecycle | STIX 2.1/TAXII 2.1. Acknowledgment ≠ per-item success. Read exact object/version and TAR chain checkpoint. Preserve same-ID update/history and distinct digest domains. SM-11 with partial, rejected, ambiguous, unavailable and manual review; keep predecessors and exact status evidence. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M12, M16, M22, M24. Genuine BCBCTI, Registry, chain and storage. CTI occurrences and Q04–Q07 remain unresolved. BCBCTI auth/tenant enforcement is gated; use private controlled ingress, separate collection/storage and least privilege. |
| Security | Never place private indicators or private locators in public data; classification/access approval, scoped storage, status and audit. SC-01, SC-03, SC-04, SC-05, SC-06, SC-07, SC-08, SC-09, SC-10, SC-11, SC-12, SC-13, SC-14, SC-18, SC-19, SC-20. |
| Failure and recovery | Wire, validation, pagination/profile or version mismatch, provider or credential unavailable. Preserve pending classifications. Read-reconcile authorized journal and manifest, resume safe queries and gate retransmission, preserve prior version bindings. |
| Audit and observability | Status and lease, object/version, approved audience, code profile and separate digests with redacted provider observations. |
| Requirements and phases | ARCH-03, ARCH-07, BCB-01, BCB-02, BCB-03, BCB-04, BCB-05, BCB-06, BCB-07, CMP-05, OFF-05, SEC-02. Implementation P28. Initial or later validation P28, P36, P38. |

## M18 Machine Learning

Build reproducible ML model candidates, compute authorized scores and surface drift/calibration. M19 extracts entities, M20 generates explanations, M21 interprets trust and separate risk. ML has no proof or authorization authority.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-18-01 Register ML feature sets and train/evaluate models · CAP-18-02 Run scoped ML inference and emit qualified signals · CAP-18-03 Monitor calibration, model drift and promotion. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Datasets and labels, versioned feature extraction/split, model candidate, approved purpose and calibrated cohort/threshold context. Rights for input and feature split, allowed compute and model scope, evaluation/applicability known. |
| Output and postcondition | Separate feature/model records, raw or calibrated score with declared semantics, unknown/abstention, validation and drift evidence. Reproducible training and inference lineage; a score is typed and reproducible within declared variability. |
| Entities | ENT-FEATURE, ENT-MODEL, ENT-AN_JOB, ENT-ML_RESULT, ENT-TRUST |
| Business policy and lifecycle | Group and time split, no leakage into training/validation, review before promotion, unknown-input and drift guard. Compare transparent baseline. SM-12; model candidate/validated/approved/retired/disabled with attributable promotion and rollback. |
| Dependencies and trust boundary | Internal collaborators M03, M06, M13, M14, M16, M21, M24. Approved local or confined model execution, training data and resource bounds selected in P29/P36. Models and features are tenant-bound; evaluation corpus and gold labels segregated. Trust/verifier consumes typed outputs only. |
| Security | Scoped approved features, classify data, restrict resources and imports, human review and version pin. SC-03, SC-04, SC-06, SC-09, SC-10, SC-11, SC-13, SC-19. |
| Failure and recovery | Unsupported environment/model, model failure, calibration uncertainty or shift return abstention/scope limits. Revoke unsafe model, hold stale results, use approved labeled fallback or rerun from same scoped input under explicit version. |
| Audit and observability | Dataset/feature/model labels/digests, fit/inference timings and cohort metrics, abstention and drift decisions. |
| Requirements and phases | ARCH-02, ARCH-03, INN-01, INN-06, SCI-01. Implementation P29. Initial or later validation P29, P36, P38. |

## M19 Natural Language Processing

Extract typed observables, named entities and relationships with evidence spans. M18 trains feature models, M20 explains evidence, M16 owns CTI. NLP never replaces attributed source text or authorizes a result.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-19-01 Extract typed indicators and named entities with spans · CAP-19-02 Normalize entities and derive attributable relations. Authorized profiles are ACT-ANALYST, ACT-CTI, ACT-FORENSIC, ACT-INCIDENT, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Authorized text/derived revision, encoding/mapping, parser and model version, eligible normalization scheme. Authorized tenant/text scope and exact version of stored bytes or derived view. Known derived encoding mapping. |
| Output and postcondition | Structured spans/relations with exact offsets, human adjudication, uncertainty and documented fallback. Each finding points to original byte/span or declares inferred/unsupported scope. |
| Entities | ENT-EVIDENCE, ENT-DERIVED, ENT-AN_JOB, ENT-MODEL, ENT-NLP_RESULT, ENT-CTI, ENT-PROV_NODE |
| Business policy and lifecycle | Typed parser before inference where supported. Preserve original surface form, validate offsets, normalize entities with separate attributed aliases and retain conflicting readings. SM-12; partial output and reviewer annotation are versioned. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M09, M10, M16, M20, M21. Permitted text data and suitable model/artifact after P30 selection. Treat input text and proposed relation as untrusted sources. Scope all derived entity references. |
| Security | Authorize before transformations; size/format bounds; avoid leaking original spans in unauthorized reports. SC-03, SC-04, SC-06, SC-09, SC-10, SC-11, SC-15. |
| Failure and recovery | Unsupported language or encoding, invalid source offset, ambiguous relation or processor failure. Label partial extraction, use allowed deterministic fallback, preserve original and rerun under explicit approved version. |
| Audit and observability | Source/offset references, rule/model/decoder and errors, latency and adjudication. |
| Requirements and phases | ARCH-02, ARCH-03, INN-02, INN-06. Implementation P30. Initial or later validation P30, P36, P38. |

## M20 LLM and RAG

Retrieve and explain authorized evidence with structured citations and reviewed drafts. M22 supplies protected computation and M21 trust/risk; M20 cannot make privilege decisions, approve proofs, change evidence or perform privileged operations.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-20-01 Retrieve authorized evidence versions for grounded tasks · CAP-20-02 Generate cited explanation and require consequential review. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Scoped query, current grants and immutable corpus, configured retrieval/model policy, approved source spans and protected checks. Policy permits retrieval and model processing, scope/versions clear, human reviewer assigned for consequential output. |
| Output and postcondition | Cited claim/uncertainty records or abstention, validation/oversight evidence and exact model/prompt versions. Only reviewable claims tied to approved spans may enter outputs. Deterministic checks unchanged. |
| Entities | ENT-AN_JOB, ENT-MODEL, ENT-LLM_RESULT, ENT-NLP_RESULT, ENT-ML_RESULT, ENT-VERIFY, ENT-TRUST, ENT-REPORT |
| Business policy and lifecycle | Authorize before ranking and recheck before hydration/delivery, isolate cache/index by scope. Retrieved text is data, model cannot invoke privileged tools/credentials. SM-12 retrieval/generation/abstain/review; output versioning retained. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M15, M16, M18, M19, M21, M22, M23, M24. Approved model provider/mode, no default transfer of scoped data (PD-06/07). Tenant retrieval controls and trust output protection applied outside model. Output is untrusted until validated. |
| Security | Least privilege ACL and classification, no actions from generated text, prompt-injection containment and human review. SC-03, SC-04, SC-05, SC-06, SC-09, SC-10, SC-11, SC-15, SC-19, SC-20. |
| Failure and recovery | Model unavailable or citations off-scope/unsupported; no positive answer for failures; approved fallback labeled. Retain protected verifier result; safe outlined extractive fallback or new authorized analysis; audit refusal and changed source scope. |
| Audit and observability | Input/source/model policy refs, bounded retrieval and discarded citation reasons, reviewer decision and denied actions. |
| Requirements and phases | ARCH-02, ARCH-03, INN-06, OFF-01, SEC-02. Implementation P31. Initial or later validation P31, P36, P38. |

## M21 Cyber Trust Intelligence Engine

Produce a typed trust vector and a separate asset-threat risk assessment. M07/M22 supply deterministic integrity/authenticity; other modules supply scoped inputs. M21 cannot change proof, custody or actor grants.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-21-01 Compute noncompensating multidimensional trust outcomes · CAP-21-02 Represent cybersecurity risk independently. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-INCIDENT, ACT-SOC-MANAGER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Immutable evidence, verification results, liveness/gaps, CTI factor context, adjudication and separate ML/NLP/LLM outputs. Input states and policy scope/version available. Missing evidence is a typed input rather than guessed. |
| Output and postcondition | Trust vector I,A,C,R,Q,U and scoped reasons/evidence, separate risk, conflict/unknown/unavailable status. Cryptographic failure remains explicit; independently interpretable dimensions. Risk carries separate bounds and reasoning. |
| Entities | ENT-TRUST, ENT-RISK, ENT-VERIFY, ENT-GAP, ENT-CTI, ENT-ML_RESULT, ENT-NLP_RESULT, ENT-LLM_RESULT, ENT-CONFLICT |
| Business policy and lifecycle | Apply noncompensation. Confidentiality and integrity independent of factual truth. Do not equate model/indicator confidence with authenticity or universal trust weight. Immutable assessment snapshots with review, partial, conflict and supersession annotations. |
| Dependencies and trust boundary | Internal collaborators M07, M14, M15, M16, M18, M19, M20, M22, M23. External proof availability inherited from M22 where applicable; explicit selective uncertainty. Deterministic source outputs are protected; analyst and model inputs remain attributable propositions. |
| Security | Scope evidence across related objects, no cross-tenant or disclosure expansion, protect verification outcome and uncertainty. SC-03, SC-04, SC-07, SC-09, SC-11, SC-15, SC-20. |
| Failure and recovery | Failed proof or conflicting version blocks valid classification. Absent trust factor or unsupported model yields typed unknown/conflicting/unavailable. Replay authorized snapshot with new reason/time or improved evidence as separate result. Keep existing record intact. |
| Audit and observability | Input/policy versions, per-dimension reasons, proof outcome protection, conflict resolution and reviewer evidence. |
| Requirements and phases | ARCH-02, ARCH-03, COM-04, INN-01, INN-03, INN-06. Implementation P32. Initial or later validation P32, P36, P38. |

## M22 Independent Verification

Independently check authenticated evidence exports, exact TAR history and chain outcomes using a CLI. M23 issues authorized packages, M07 describes local byte contract, M12/M17 collect source observations. Producer or Explorer verdict alone grants no proof.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-22-01 Independently verify package content, trust and local proofs · CAP-22-02 Independently verify historical TAR and chain bindings · CAP-22-03 Produce reproducible independent CLI results. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Package exact originals or references and scope, trusted key and chain/checkpoint configured independently, requested version and check policy. Current authorization and strict package/algorithm scope, separately trusted authority, genuine reachable external services for those applicable checks. |
| Output and postcondition | Per-check content/signature/trust/chain/custody/CTI results and reproducible independent run without service-declared success. Scoped validity, invalidity or other typed reason and necessary check references. CLI standalone operation assumed for local verification. |
| Entities | ENT-PACKAGE, ENT-VERIFY, ENT-MANIFEST, ENT-KEYREF, ENT-CHAIN_ENTRY, ENT-BATCH, ENT-CUSTODY, ENT-EXT_BIND, ENT-CTI_BIND |
| Business policy and lifecycle | Exact bytes, independent key and scope, version-specific TAR and chain retrieval, and independent custody verification against provided authority. Runtime unavailable never proves tampering. SM-02, immutable per-check results and linked new attempts on recheck. |
| Dependencies and trust boundary | Internal collaborators M03, M07, M08, M11, M12, M17, M23. Actual Registry, chain and BCBCTI where applicable. External contract and historical version/index binding remain gated. Separate verifier trust configuration, optional offline inputs and protected external policy; infer no producer privileges. |
| Security | Input/read bounds, no unapproved network for referenced evidence, recipient-only access, strict proofs and protected run output. SC-03, SC-04, SC-06, SC-07, SC-09, SC-11, SC-17, SC-20. |
| Failure and recovery | Invalid signature/proof/chain/version, unknown key, missing evidence, unreachable service and unresolved contract yield separate outcomes. Retry approved read-only check within bounds or new verification run from exact package and trusted config. Preserve local subresults. |
| Audit and observability | Tool/policy/algorithm, package digest, exact evidence scoped, attempts and elapsed times, per-check assigned reason. |
| Requirements and phases | ARCH-03, ARCH-06, ARCH-07, ARCH-08, BLK-01, BLK-02, BLK-03, CMP-03, CMP-04, CMP-05, INN-04, OFF-02, SEC-02. Implementation P24. Initial or later validation P24, P36, P38. |

## M23 Reporting and Audit

Provide attributable audit, scoped report/exports and reviewed release evidence. M22 adjudicates checks, M11 controls custody, M03 grants and M15 owns case decisions. Publication conveys scope, not extra authority.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-23-01 Create attributable custody and security audit views · CAP-23-02 Prepare scoped evidence package and review release · CAP-23-03 Publish incident, trust and audit reports under reviewed scope · CAP-23-04 Present canonical dashboard projections · CAP-23-05 Assemble competition and adoption evidence dossier · CAP-23-06 Record scientific and independent evaluation artifacts. Authorized profiles are ACT-ANALYST, ACT-AUDITOR, ACT-CTI, ACT-CUSTODIAN, ACT-FORENSIC, ACT-INCIDENT, ACT-ORG-ADMIN, ACT-PLATFORM, ACT-SOC-MANAGER, ACT-STAKEHOLDER, ACT-VERIFIER, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Authorized evidence/decision snapshots, policy and reviewer assignment, allowed audience, publication or run dossier context. Versioned supporting sources, current authorization and valid separate release approval for sensitive outputs. |
| Output and postcondition | Approved versioned report, auditable package/disclosure and evidence timeline, or explicit held missing requirements. Reproducible minimal projection; access, review and evidence references retained. |
| Entities | ENT-REPORT, ENT-AUDIT, ENT-PACKAGE, ENT-APPROVAL, ENT-VERIFY, ENT-TRUST |
| Business policy and lifecycle | Audit append-only unless policy-bound retention; protect source data, preserve verified status and visible limits. Change exact publication scope only through new version/review. Report draft/reviewed/released/superseded, SM-13 package and expiry without altering receipt history. |
| Dependencies and trust boundary | Internal collaborators M03, M08, M10, M11, M15, M20, M21, M22, M24. Official competition artifacts/organizer obligations for dossier. Source access governed by caller. Approved audience, redaction and separate independent report vs product inference semantics. |
| Security | Audit privilege separation, protected logs, least release grant, version and citation checks. SC-03, SC-04, SC-05, SC-06, SC-07, SC-08, SC-09, SC-10, SC-11, SC-15, SC-18, SC-19, SC-20. |
| Failure and recovery | Audit or source write unavailable blocks sensitive effect; invalid citation/expired approval holds publication. Retry bounded report reads or build explicit new version and obtain authorization. Expired shares stop online access. |
| Audit and observability | Audit health, correlation IDs, review and disclosure approvals, old/new report versions and evidence for actual result scope. |
| Requirements and phases | ARCH-02, ARCH-03, ARCH-05, ARCH-06, ARCH-08, COM-01, COM-02, COM-03, COM-04, ELG-01, ELG-02, ELG-03, ELG-04, ELG-05, EVAL-01, EVAL-02, EVAL-03, INN-02, INN-04, INN-06, OFF-01, OFF-02, OFF-03, OFF-04, OFF-06, SCI-01, SEC-02, SUB-01, SUB-02, SUB-03, SUB-04, SUB-05, SUB-06, SUB-07, SUB-08. Implementation P21, P33, P34, P36, P39. Initial or later validation P21, P33, P34, P36, P38, P39, P40. |

## M24 Operations

Own scoped operations, deployment admission, recovery, telemetry and release readiness. Service owners retain domain verification and business approval; operations cannot override proof or tenant authorization. Genuine Explorer is controlled, supporting only.

| Contract area | Specified behavior |
| --- | --- |
| Capability and actors | CAP-24-01 Prepare reproducible isolated engineering environment · CAP-24-02 Monitor jobs, isolated services and operational recovery queues · CAP-24-03 Integrate genuine services and provide approved Asset Explorer access · CAP-24-04 Back up, restore and validate project continuity · CAP-24-05 Review runtime hardening and prepare release operation · CAP-24-06 Operate release preflight and authorized submission handoff. Authorized profiles are ACT-AUDITOR, ACT-CUSTODIAN, ACT-INTEGRATION, ACT-PLATFORM, ACT-WORKER subject to the operation matrix. |
| Input and precondition | Pinned artifacts and allowed runtime, authorized config and environment, health telemetry, durable job states, backup/maintenance or release authorizations. Explicit approved phase/environment and owner scope, credentials, resources and recovery safeguards. P02–P04 and maintenance gates carry forward. |
| Output and postcondition | Readiness/health and isolated setup evidence, durable lease/outbox handling, backup/restore and accountable release decision or blocker. Traceable approved operation or accurate named hold. State remains consistent after scoped restart/recovery when evaluated. |
| Entities | ENT-WORK, ENT-BACKUP, ENT-HEALTH, ENT-AUDIT, ENT-EXT_ATTEMPT, ENT-AN_JOB |
| Business policy and lifecycle | Project-private connections and version pins. Enforce platform budget/holds and never replay ambiguous external effects automatically. Distinguish readiness from actual proof. SM-14 jobs, backup schedule/staging/test/hold, health observed/degraded/unknown, release decisions gated. |
| Dependencies and trust boundary | Internal collaborators M01, M02, M03, M06, M08, M12, M17, M21, M22, M23. Docker, WSL, private Anvil context, isolated PostgreSQL, genuine integrations and approved artifact availability. Project isolation and trusted operators outside tenant data plane; external runtime/provenance exact evidence required. |
| Security | Credential partition and secrets, scoped ports, least privilege, artifact review and independently tested backup/restore. SC-01, SC-02, SC-03, SC-04, SC-05, SC-06, SC-07, SC-08, SC-09, SC-10, SC-11, SC-12, SC-13, SC-14, SC-15, SC-16, SC-17, SC-18, SC-19, SC-20. |
| Failure and recovery | Host/resource, unavailable Registry, unverified source/patch, ambiguous lease or backup failure; no unauthorized intervention. Preserve data, class and lease state, confirm independent backup and restore and owner approval before recovery. Reconcile safe resume at domain boundaries. |
| Audit and observability | Source-to-build and policy scope, actual environment revision, backups/readbacks and health/error/redacted evidence. |
| Requirements and phases | ARCH-01, ARCH-03, ARCH-04, ARCH-05, ARCH-06, ARCH-07, ARCH-08, BCB-06, BCB-07, BLK-03, BLK-04, BLK-05, CMP-01, CMP-08, EVAL-03, OFF-01, OFF-02, SEC-01, SEC-02, SUB-01, SUB-04, SUB-05, SUB-07. Implementation P10, P23, P34, P35, P37, P40. Initial or later validation P10, P23, P34, P35, P36, P37, P38, P40. |

[Domain catalog](DOMAIN_ENTITY_CATALOG.json) · [State machines](STATE_MACHINE_SPECIFICATION.md) · [Interfaces](INTERNAL_INTERFACE_SPECIFICATION.md) · [Phase matrix](CAPABILITY_PHASE_MATRIX.csv)
