# User stories and implementation backlog

P08.00 derives these stories from the P07 capabilities and contracts. The [story register](USER_STORY_REGISTER.json) is the authority for each actor, owner, input, output, condition, failure and evidence obligation. The [scenario register](STORY_BEHAVIORAL_SCENARIOS.json) records the observable Given–When–Then clauses and guards. Scenario entries are planned; execution awaits approval and the applicable phase.

- **Progression.** All 104 stories are specified. 54 have a primary pending prerequisite, 35 a pending design decision, 14 a pending external contract, and 1 a separate specific blocker. The current roadmap has no ready-to-implement story at P08 closure.
- **Ordering.** P0 protects required safety, durable evidence and genuine verification. P1 delivers canonical functional or validation outcomes. P2 sequences dashboard delivery after supporting controls and behavior. Every priority retains its assigned version, scope and release obligations. [Dependency graph](STORY_DEPENDENCY_GRAPH.json) · [Ordered backlog](IMPLEMENTATION_BACKLOG.csv)
- **Story format.** Service identities own automated behavior. Human profiles request, review or operate within their specific grants and scope. Splits are used for independently testable effects such as intake versus replay, prepare versus genuine dispatch, local versus external verification, and per-section display. Prerequisite references preserve architecture and existing phase evidence; later scientific and black-box evaluation is a separate relationship. [Ready](DEFINITION_OF_READY.md) · [Done](DEFINITION_OF_DONE.md)

## EP-01 Identity

Issue attributable human and service identities and scoped session references. Owner M01. 2 scoped stories across P12.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M01-001 Issue a session for the authorized context | Security analyst · SECURITY | The issuer records a time-bounded session reference with exact principal, tenant or package audience, policy and expiry. A recipient session has no ambient tenant membership. | PENDING_DESIGN_DECISION |
| US-M01-002 Enroll and revoke a scoped service identity | Organization administrator · SECURITY | Each binding and expiry is versioned. New use of revoked credentials is denied while historic public trust evidence remains available for authorized review. | PENDING_DESIGN_DECISION |

## EP-02 Tenancy

Provide tenant lifecycle and scoped ownership contexts for all product operations. Owner M02. 2 scoped stories across P11, P13.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M02-001 Provision tenant ownership and guarded persistence | Platform administrator · TECHNICAL | The intent results in one tenant ownership record. Tenant-qualified records and non-owner application roles enforce its row scope. | PENDING_PREREQUISITE |
| US-M02-002 Revoke membership and package-scoped access | Organization administrator · SECURITY | The service versions the change, rejects subsequent use of the revoked or stale context and retains authorized prior grant history. | PENDING_DESIGN_DECISION |

## EP-03 Authorization

Decide operation and resource access, enforce separation and bind approval. Owner M03. 2 scoped stories across P13.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M03-001 Authorize a specific resource operation at effect | Background processing worker · SECURITY | A permit contains the current policy revision and scoped projection. The protected effect stays within the permitted tenant, identity, purpose and version. | PENDING_PREREQUISITE |
| US-M03-002 Bind a sensitive effect to independent approval | Evidence custodian · SECURITY | The approval attaches to the intent, and the separately authorized actor executes only its bound scope while preserving approver and executor attribution. | PENDING_DESIGN_DECISION |

## EP-04 Assets

Register stable scoped assets and make aliases reproducibly resolvable as of a time. Owner M04. 2 scoped stories across P11.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M04-001 Register stable tenant assets and alias history | Organization administrator · USER | The service assigns a stable asset ID, writes distinct alias revisions and preserves prior versions for historical source references. | PENDING_PREREQUISITE |
| US-M04-002 Resolve a tenant alias as of observation time | Security analyst · USER | An as-of lookup returns the earlier scoped reference and its time/version or records ambiguity without changing original evidence. | PENDING_PREREQUISITE |

## EP-05 Secure Collectors

Enroll least-privilege collectors and produce attributable acquisition and liveness. Owner M05. 3 scoped stories across P14.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M05-001 Enroll a collector with exact source and stream scope | Organization administrator · SECURITY | The credential applies only to that tenant, source and stream. The versioned profile records supported epoch, sequence, liveness and clock semantics. | PENDING_DESIGN_DECISION |
| US-M05-002 Deliver exact acquisition bytes with a durable spool | Automated evidence collector · TECHNICAL | The spool preserves exact bytes and clock context until a matching durable intake receipt, with a scoped record when the bound is exhausted. | PENDING_DESIGN_DECISION |
| US-M05-003 Record authenticated restart and heartbeat observations | Automated evidence collector · TECHNICAL | The liveness record and new epoch are independently attributable; prior stream observations remain linked to their original epoch. | PENDING_DESIGN_DECISION |

## EP-06 Evidence Ingestion

Durably accept exact bytes and emit versioned derivative observations and work. Owner M06. 5 scoped stories across P15.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M06-001 Persist an accepted original before issuing a receipt | Background processing worker · TECHNICAL | It emits a matching receipt only after verified bytes and durable metadata and intent. Source bytes, binding and audit remain separately visible. | PENDING_PREREQUISITE |
| US-M06-002 Deduplicate deliveries and quarantine conflicting bytes | Background processing worker · SECURITY | It returns the matching receipt and original evidence and intent identities, with retry lineage and no additional commitment request. | PENDING_PREREQUISITE |
| US-M06-003 Normalize evidence with distinct derivative provenance | Security analyst · USER | The derivative stores the parser revision, source field mapping and clock uncertainty, with a reference to immutable original bytes. | PENDING_PREREQUISITE |
| US-M06-004 Atomically commit work intent and fence execution | Background processing worker · TECHNICAL | The job is keyed to the immutable intent, the authorized worker rechecks grants before effect, and the attempt carries a current fence and scope. | PENDING_PREREQUISITE |
| US-M06-005 Reconcile interrupted database work and partial effects | Background processing worker · RECOVERY | It resumes only a known safe same-intent step under a new fence, reuses a verified receipt, or routes uncertain external work to reconciliation. | PENDING_PREREQUISITE |

## EP-07 Cryptography

Define local deterministic hashes, signature, key trust, chain and Merkle functions. Owner M07. 6 scoped stories across P16, P17.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M07-001 Compute a strictly canonical manifest and separate raw digest | Background processing worker · TECHNICAL | The persisted digest inputs and algorithms reproduce independent vectors; normalization and Registry observations never replace the raw byte digest. | PENDING_DESIGN_DECISION |
| US-M07-002 Seal the canonical manifest with scoped signature authority | Background processing worker · SECURITY | The signature, exact manifest bytes, key reference and signing scope are retained separately and reproduce verification for that authority. | PENDING_DESIGN_DECISION |
| US-M07-003 Resolve current and historical signing-key trust | Independent external verifier · SECURITY | It preserves the supported historic interpretation, distinguishes later untrusted use, and records the observed key history and scope. | PENDING_DESIGN_DECISION |
| US-M07-004 Append an attributable hash-chain checkpoint | Background processing worker · TECHNICAL | The record binds scope, epoch, position, prior/new head and key reference while preserving source sequence and receipt order as distinct observations. | PENDING_DESIGN_DECISION |
| US-M07-005 Seal an ordered Merkle batch and emit inclusion material | Background processing worker · TECHNICAL | The output records immutable member order, root, leaf index and count, algorithm version and allowed proof path. Further reshaping requires another version. | PENDING_DESIGN_DECISION |
| US-M07-006 Admit batch work under bounded deadline policy | Background processing worker · TECHNICAL | It records feasible proposed admission, delays or held work under the correct input and service assumptions, preserving immutable sealed roots. | PENDING_DESIGN_DECISION |

## EP-08 Evidence Vault

Own encrypted evidence vault and authorization of exact object/version retrieval and retention. Owner M08. 3 scoped stories across P18.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M08-001 Publish verified encrypted originals and separate derivatives | Background processing worker · TECHNICAL | It exposes separately named immutable versions bound to the digest and retention class, with no plaintext through an unauthorized detached storage path. | PENDING_DESIGN_DECISION |
| US-M08-002 Retrieve an exact version under current evidence scope | Digital forensic investigator · USER | The service returns only the version and field scope allowed by the grant and writes the security access record. | PENDING_DESIGN_DECISION |
| US-M08-003 Enforce holds and review version-specific disposal | Evidence custodian · SECURITY | The system records active holds, eligible disposal or a protected tombstone, with exact class, policy and authority references. | PENDING_DESIGN_DECISION |

## EP-09 Digital Forensics

Perform versioned forensic acquisition examination, transformation and timeline work. Owner M09. 2 scoped stories across P19.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M09-001 Examine exact originals and retain attributable derivatives | Digital forensic investigator · USER | Original digest and immutable version stay fixed. Each derivative has its own identity, tool context and reviewable source linkage. | PENDING_PREREQUISITE |
| US-M09-002 Reconstruct time-bounded forensic observations | Digital forensic investigator · USER | The revision shows applicable order constraints, source tool/clock and unresolved intervals with references to exact originals. | PENDING_PREREQUISITE |

## EP-10 Evidence Provenance

Store and provide typed temporal provenance and competing assertions. Owner M10. 2 scoped stories across P20.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M10-001 Append authorized typed graph edges with causal guards | Background processing worker · TECHNICAL | The graph records typed endpoints and actor, interval and evidence. Correlation-only links remain distinguishable from causal ones. | PENDING_PREREQUISITE |
| US-M10-002 Traverse permitted provenance with conflict and truncation | Security auditor · USER | The projection retains exact evidence/actor references and flags unresolved, disputed or truncated paths at the checked scope. | PENDING_PREREQUISITE |

## EP-11 Chain of Custody

Record accountable authorized custody changes and checkpoints for evidence versions. Owner M11. 2 scoped stories across P21.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M11-001 Append custody action against the approved predecessor | Evidence custodian · SECURITY | The resulting custody timeline contains exact actor, version, time and approved predecessor, with correction history retained. | PENDING_PREREQUISITE |
| US-M11-002 Attest actual receipt separately from authorized transfer | Evidence custodian · USER | The custody record carries distinct release and receipt references and the observed digest/context, with uncertain delivery explicitly visible. | PENDING_DESIGN_DECISION |

## EP-12 Registry Gateway

Own genuine Registry adapter, exact history/read observations and guarded external commitment lifecycle. Owner M12. 7 scoped stories across P22, P23.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M12-001 Build a private-safe typed TAR intent | Evidence custodian · INTEGRATION | The local intent records the projection and digest boundary and an explicit pending profile or contract state where needed; private bytes and locators are excluded. | PENDING_PREREQUISITE |
| US-M12-002 Submit the exact approved intent to genuine Registry | Integration service account · INTEGRATION | The journal preserves exact permitted bytes, profile, target and receipt or TAR observations. Success remains pending until qualified exact-version evidence. | PENDING_EXTERNAL_CONTRACT |
| US-M12-003 Resolve scoped latest and receipt Registry observations | Background processing worker · INTEGRATION | It identifies whether the read was a receipt or current observation and links it to the immutable intent without producing a historical verdict. | PENDING_EXTERNAL_CONTRACT |
| US-M12-004 Retrieve the exact historic Registry TAR envelope | Background processing worker · INTEGRATION | It exposes separately attributable exact-version observations with receipt and chain context and records limits or unsupported representation. | PENDING_EXTERNAL_CONTRACT |
| US-M12-005 Serialize write admission across shared producer scope | Background processing worker · INTEGRATION | Only one eligible write is admitted for the shared boundary, and coordinated or separately approved isolated producer scope is recorded. | PENDING_EXTERNAL_CONTRACT |
| US-M12-006 Reconcile an ambiguous commitment before any replay | Background processing worker · RECOVERY | It resolves matched-effect, invalid-effect or proven non-execution, or retains manual review. Only evidenced non-execution can support a guarded retry proposal. | PENDING_EXTERNAL_CONTRACT |
| US-M12-007 Bind exact Registry history to trusted chain observations | Background processing worker · INTEGRATION | It records the scoped verified or mismatched binding, with literal observed payload/digest references, supported selector and checkpoint provenance. | PENDING_EXTERNAL_CONTRACT |

## EP-13 SOC/SIEM

Normalize SOC-facing interpretation through authorized event views and rule correlations. Owner M13. 2 scoped stories across P25.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M13-001 Query normalized SOC observations with coverage and clocks | Security analyst · USER | The result shows matching normalized evidence references, time/clock quality and observation scope so the query can be independently reproduced. | PENDING_PREREQUISITE |
| US-M13-002 Evaluate versioned rules for security and integrity indicators | Security analyst · USER | Each applicable match states its mapped evidence and policy. Integrity and signature findings retain the actual deterministic results. Eligible negatives and partial input are distinguishable. | PENDING_PREREQUISITE |

## EP-14 Detection

Manage alerts and infer missing observable evidence from eligible stream evidence. Owner M14. 4 scoped stories across P25, P26.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M14-001 Route and triage deduplicated alerts | Security analyst · USER | One alert preserves distinct linked events and triage decisions with reason and case reference. Authorized new evidence may reopen it. | PENDING_PREREQUISITE |
| US-M14-002 Track known pending sequence holes and exact late arrival | Background processing worker · TECHNICAL | It resolves the matching interval with attributable arrival time, preserving original pending context and distinct replay/conflict status. | PENDING_DESIGN_DECISION |
| US-M14-003 Confirm and reopen only observable gaps | Background processing worker · TECHNICAL | It promotes only the observable supported gap, records timing and then reopens a premature confirmation when the matching receipt arrives. | PENDING_DESIGN_DECISION |
| US-M14-004 Surface timing, unusual access, volume and cross-source signals | Security analyst · USER | The view distinguishes unusual access, abnormal evidence volume, delayed/missing heartbeat and cross-source inconsistency with basis and clock uncertainty. | PENDING_DESIGN_DECISION |

## EP-15 Incident Management

Manage assigned incident from evidence-based triage through reviewed resolution. Owner M15. 2 scoped stories across P25.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M15-001 Govern a case through triage, review and reopen | Incident investigator · USER | The case retains review, hold, closure and reopen reasons and exact evidence while risk and trust remain separate. | PENDING_PREREQUISITE |
| US-M15-002 Attach attributable findings and request a controlled handoff | Incident investigator · USER | The case records exact claim/evidence versions and an attributable request that still requires custodial approval before release. | PENDING_PREREQUISITE |

## EP-16 Cyber Threat Intelligence

Preserve versioned private CTI, grade source quality and match relevant authorized observations. Owner M16. 3 scoped stories across P27.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M16-001 Validate and preserve exact private CTI assertions | Threat intelligence analyst · USER | The durable private assertion retains exact original, collection/version and attribution and separates normalized values. | PENDING_PREREQUISITE |
| US-M16-002 Evaluate CTI freshness, relevance and source reliability | Threat intelligence analyst · USER | It publishes scoped factors, original producer confidence and separate source reliability or unknown reason. Dependent copies do not increase independent corroboration. | PENDING_PREREQUISITE |
| US-M16-003 Correlate an authorized indicator to an exact event scope | Threat intelligence analyst · USER | The derived correlation identifies related evidence and indicator versions, source quality and result explanation. Observed or inferred type remains visible. | PENDING_PREREQUISITE |

## EP-17 BCBCTI

Operate genuine BCBCTI exchange with private, exact-version lifecycle and verification trace. Owner M17. 4 scoped stories across P28.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M17-001 Submit approved STIX versions through genuine private TAXII | Integration service account · INTEGRATION | It retains the actual submission/status observation and flags pending per-item verification alongside source observations. | PENDING_EXTERNAL_CONTRACT |
| US-M17-002 Track asynchronous BCBCTI per-item outcomes and recover cursors | Background processing worker · INTEGRATION | Successful items await exact manifest evidence. Rejected or pending items are explicit; last authorized cursor and attempt scope are recoverable after interruption. | PENDING_EXTERNAL_CONTRACT |
| US-M17-003 Associate exact manifest STIX and historical TAR digests | Independent external verifier · INTEGRATION | The binding identifies object, version, manifest and historical TAR/contract observations, retaining older versions after approved updates. | PENDING_EXTERNAL_CONTRACT |
| US-M17-004 Enforce private BCBCTI collection access and revocation | Organization administrator · SECURITY | Permitted indicators and any public proof projection remain separate. Access revocation removes future retrieval without rewriting past proof and custody observations. | PENDING_EXTERNAL_CONTRACT |

## EP-18 Machine Learning

Build reproducible ML model candidates, compute authorized scores and surface drift/calibration. Owner M18. 4 scoped stories across P29.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M18-001 Version permitted ML features and seal independent data splits | Background processing worker · TECHNICAL | Feature observations point to exact evidence and transform versions, and split records keep protected independent groups and times separate. | PENDING_DESIGN_DECISION |
| US-M18-002 Train and evaluate a versioned ML candidate | Background processing worker · TECHNICAL | It creates a candidate artifact, training/evaluation lineage and measured outputs where later executed, while promotion requires separate current authority. | PENDING_DESIGN_DECISION |
| US-M18-003 Run scoped ML inference and qualify anomaly outputs | Security analyst · USER | The output distinguishes raw novelty or anomaly score from calibrated probability if applicable, with model version, features, support and uncertainty. | PENDING_DESIGN_DECISION |
| US-M18-004 Review calibration, drift and controlled model promotion | SOC manager · USER | The decision retains model/version, cohort, measured uncertainty and reviewer evidence; unresolved drift remains visible. | PENDING_DESIGN_DECISION |

## EP-19 Natural Language Processing

Extract typed observables, named entities and relationships with evidence spans. Owner M19. 2 scoped stories across P30.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M19-001 Extract indicators and named entities with exact offsets | Threat intelligence analyst · USER | Typed values keep original surface, byte and character offsets, source version and method/uncertainty, without replacing source text. | PENDING_DESIGN_DECISION |
| US-M19-002 Normalize entities and record attributable inferred relations | Threat intelligence analyst · USER | The output keeps original and normalized forms, separate inference status and structure validation, and supports reviewer adjudication without source mutation. | PENDING_DESIGN_DECISION |

## EP-20 LLM and RAG

Retrieve and explain authorized evidence with structured citations and reviewed drafts. Owner M20. 3 scoped stories across P31.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M20-001 Retrieve only authorized evidence before ranking and hydration | Background processing worker · SECURITY | The returned references fit exact authorization and can support a later explanation; tenant-scoped cache and retrieval trace preserve leakage boundaries. | PENDING_DESIGN_DECISION |
| US-M20-002 Draft an evidence-grounded explanation or abstain | Incident investigator · USER | The draft retains per-claim source versions, approved spans, protected proof state and uncertainty or abstention, with no privileged actions or evidence mutations. | PENDING_DESIGN_DECISION |
| US-M20-003 Approve consequential explanations as a separate action | SOC manager · SECURITY | The decision binds reviewer, exact output version, remaining limitation and proof status; approval does not modify any evidence or proof. | PENDING_DESIGN_DECISION |

## EP-21 Cyber Trust Intelligence Engine

Produce a typed trust vector and a separate asset-threat risk assessment. Owner M21. 4 scoped stories across P32.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M21-001 Evaluate integrity and authenticity with noncompensation | Security analyst · USER | It preserves explicit reasons and evidence scopes for correct, failed, untrusted, missing, unavailable or indeterminate contributions. | PENDING_PREREQUISITE |
| US-M21-002 Assess completeness and uncertainty over observable scope | Evidence custodian · USER | It reports C and U with evidence/time/method, distinguishing confirmed observable gaps, unknown scope, conflicts and dependency availability. | PENDING_PREREQUISITE |
| US-M21-003 Assess reliability and quality without unsupported aggregation | Threat intelligence analyst · USER | It names input source/version and missing factors and retains provenance; known deterministic failed states and model uncertainty remain explicit. | PENDING_PREREQUISITE |
| US-M21-004 Represent risk separately from evidence trust | SOC manager · USER | The risk result retains method, cohort and rationale; linked trust outcomes and proof validity remain unchanged. | PENDING_PREREQUISITE |

## EP-22 Independent Verification

Independently check authenticated evidence exports, exact TAR history and chain outcomes using a CLI. Owner M22. 6 scoped stories across P24.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M22-001 Accept only the authorized verification package and exact bytes | Independent external verifier · INDEPENDENT_VERIFICATION | It records the precise package/evidence version and a scoped local byte result with authorized omissions. | PENDING_DESIGN_DECISION |
| US-M22-002 Verify canonical manifests and independent signing authority | Independent external verifier · INDEPENDENT_VERIFICATION | It records signature validity and authority with per-check scope, actual observed time and signing key references. | PENDING_DESIGN_DECISION |
| US-M22-003 Check Merkle, hash-chain and custody claims locally | Independent external verifier · INDEPENDENT_VERIFICATION | It returns scoped per-check results and distinguishes omitted/uncertain custody history from checked continuity. | PENDING_DESIGN_DECISION |
| US-M22-004 Read and verify exact historical TAR through independent access | Independent external verifier · INDEPENDENT_VERIFICATION | It records exact target version, payload-bound observations and chain expectations, retaining unsupported interpretation as indeterminate. | PENDING_EXTERNAL_CONTRACT |
| US-M22-005 Verify chain identity and checksum under separate trust | Independent external verifier · INDEPENDENT_VERIFICATION | The report binds checksum, chain/address/checkpoint and version or gives an explicit typed result and preserves credential-free evidence. | PENDING_EXTERNAL_CONTRACT |
| US-M22-006 Emit reproducible machine-readable independent verdicts | Independent external verifier · INDEPENDENT_VERIFICATION | The output holds per-check reason, scope/version, timestamps and policy and expected/observed references where permitted, with a separate overall disposition. Each eligible check uses the P07 vocabulary VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE or NOT_APPLICABLE, with scope and reason. Full required-scope validity requires every applicable required check to be valid. | PENDING_PREREQUISITE |

## EP-23 Reporting and Audit

Provide attributable audit, scoped report/exports and reviewed release evidence. Owner M23. 23 scoped stories across P21, P33, P34, P36, P39.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M23-001 Project attributable audit and custody decisions | Security auditor · SECURITY | The protected output records attributable actor, outcome and evidence versions, allows scoped independent audit evidence and excludes protected raw data and secrets. | PENDING_PREREQUISITE |
| US-M23-002 Freeze a minimally disclosed independent verification package | Evidence custodian · TECHNICAL | The package version fixes permitted bytes or exact resolvable references, explicit omissions and recipient scope, with no unrelated source material. | PENDING_DESIGN_DECISION |
| US-M23-003 Release only the approved version and track receipt and revocation | Evidence custodian · SECURITY | The recipient receives only that version, and release, actual receipt and later access changes remain separate auditable events. | PENDING_DESIGN_DECISION |
| US-M23-004 Publish reviewed incident, trust and audit reports | SOC manager · USER | The report is versioned with review, evidence refs and visible limitations; an eligible stakeholder sees only the authorized published projection. | PENDING_PREREQUISITE |
| US-M23-005 Apply scoped navigation and truthful shared display states | Background processing worker · FRONTEND | The UI uses versioned source status and purpose-scoped links/actions. Independent proof, pending and unavailable states stay distinct. | PENDING_PREREQUISITE |
| US-M23-006 Provide the Command dashboard section | SOC manager · FRONTEND | Per-dimension trust reason/version, separate risk, incident and alert status, unknowns and stale source scope. Read and drill into authorized case/trust; request recalculation through allowed case action. Time, case, source, trust state, risk category and availability. Trust dimension → exact proof run, case or scoped source gap. Assessment IDs, incident/version, proof version and as-of scope. Log material drill-down and recompute request, with proof references and purpose. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-007 Provide the Evidence Vault dashboard section | Evidence custodian · FRONTEND | Original/derived kind, immutable version, expected digest, class, acquisition/retention and availability. Search/view authorized item and request retrieval, hold or release review. Type, source, incident, version, class and retention/hold. Original/derived row → digest, manifest, source authority, protected vault access and retention. Evidence/manifest version, vault locator only if granted, retention/hold reference. Log sensitive reads, downloads, disclosure requests, holds and denied operations. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-008 Provide the Evidence Provenance dashboard section | Digital forensic investigator · FRONTEND | Scoped nodes/edges, intervals, attribution and confidence basis, competing claims and truncation. Traverse permitted paths, inspect competing assertions and propose corrections where authorized. Version, edge type, source/actor, clock interval and traversal depth/limit. Edge → endpoints, asserting actor and source evidence with type/clock context. Graph version, edge/evidence/actor, checkpoint and conflict refs. Audit scoped traversal, proposed corrections and protected edge accesses. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-009 Provide the Chain of Custody dashboard section | Evidence custodian · FRONTEND | Actions with actor/time/roles, predecessor/checkpoint, approval, release and actual receipt scopes. Propose and, if independently eligible, approve transfers; inspect dispute or receipt. Evidence version, action, actor, time, status/dispute and recipient type. Action → predecessor, approval, signer/actor authority, scoped receipt and correction. Custody/action/version, bytes/reference, trusted checkpoint and receipt ref. Audit actions/reads, approving actor, purpose and withheld scope. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-010 Provide the Incident Management dashboard section | Incident investigator · FRONTEND | Case status, assignments, findings, alert and CTI context, independent checks and redacted reports. Open, assign, link, annotate or review/close as authorized; request scoped handoff. Case, time, status, owner, severity, rule and evidence state. Finding → exact evidence, attributed assertion, proof and review path. Case/version, finding/source, proof/trust refs and action timestamps. Audit case changes, evidence access, review, case close/reopen and proposed handoff. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-011 Provide the SOC dashboard section | Security analyst · FRONTEND | Normalized event revision and clock scope, rule result, alert state, late/pending/unknown gap or source health. Filter observations, triage/escalate authorized alerts and inspect gap evidence. Asset, rule, time, stream/epoch, status, gap and ingestion availability. Event → raw/source ref; alert → specific rule/input; gap → expectation and health timeline. Event revision, rule version, observation and linked gap/case ref. Audit rule decisions, material queries, triage and evidence accesses. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-012 Provide the Threat Intelligence dashboard section | Threat intelligence analyst · FRONTEND | Origin, indicator/assertion type, freshness and quality, exact object version, BCBCTI per-item state, manifest/TAR evidence. Prepare and review scoped CTI, request sharing, check exact external version subject to permissions. Collection, ID/type/version, source quality/freshness, correlated incident, sharing and proof state. Indicator → source assertion and CTI version; sharing result → per-item status and historical binding. STIX object version, quality refs, status/collection and permitted TAR/chain proof. Audit disclosure intent, grant, projection, failed reads and external versions. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-013 Provide the Artificial Intelligence dashboard section | Security analyst · FRONTEND | ML score and version/cohort, NLP spans and inferred relations, LLM claims/citations/proof linkage and uncertainty. Request eligible inference/extraction/explanation, approve or withhold consequential draft if authorized. Job kind, model/recipe, case, time, review/status and unsupported/abstention reason. Score → model/feature; extraction → source span; claim → authorized evidence plus protected proof outcome. Job/input/model versions and scoped source/claim/evidence spans. Audit job scope, source read, review and abstention, with no raw prompt exposure. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-014 Provide the Registry dashboard section | Evidence custodian · FRONTEND | Intent/attempt, exact scope, pending or verified TAR version, observed chain result and blockers. Read versions, request allowed anchored work or approved reconciliation via a dedicated domain action. Operation type, tenant, state, profile, version, chain and timeframe. Intent → approved payload scope, sanitized observations, exact TAR/history and chain context. Operation/receipt, version, checksum/checkpoint and exact chain identity refs. Audit viewed/requested intent, scope and approved recovery attempt, no secrets. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-015 Provide the Independent Verification dashboard section | Independent external verifier · FRONTEND | Package scope, applicable proof/authority and external check status, tool, policy, issue time and available checks. Read eligible package, use independent CLI, attach consented verifier result or request permitted read recheck. Package ID/version, run, check kind, exact target and reason for failure or omission. Check → exact evidence/proof ref, expected context and independent checkpoint metadata. Package/run digest, evidence, signer/checkpoint and version refs. Audit permitted package/read/report references, distinct from authorized offline verifier record. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-016 Provide the Reports dashboard section | Read-only authorized stakeholder · FRONTEND | Report components, redaction/approval, checked state, claim/citation and authorized release scope. Draft, independently review or download disclosed version based on grant; request scoped package export. Case, version, status, report type, author/reviewer, time and disclosure class. Claim → supporting permitted evidence, validation and precise trust/verification run. Report/digest, source and proof versions, approver and disclosure ID. Audit report build, review and download; custody disclosure remains separate. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-017 Provide the Audit dashboard section | Security auditor · FRONTEND | Actor/purpose, action, resource version, state, timing, access denial and eligible evidence refs. Search/read scoped entries, filter correlation and download approved view. Time, actor class, tenant/case (if eligible), operation ID, result and audit kind. Entry → permitted intent, decision, approved owner and exact evidence link. Audit ID, effective policy, related operation and scoped evidence refs. Log audit query/read and any approved output, with reasons for later checks. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-018 Provide the Assets dashboard section | Organization administrator · FRONTEND | Stable asset ID, owning org, aliases and effective times, linked collector/source and conflict. Register or version permitted asset; inspect linked source or assigned collection. Asset class, origin, alias, status, owner and historical time. Alias → actor/provenance and effective revision; asset → permitted collector/source view. Asset/version, effective alias change and case/source refs. Audit registration, alias changes and authorized access. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-019 Provide the Organizations dashboard section | Organization administrator · FRONTEND | Org status, ownership, authorized allocations and service scopes, memberships when specifically entitled. Submit/approve tenant provisioning, suspend or assign bounded membership through permissioned workflow. Org id (permissioned), status, allowed scope, policy version and activity. Org → own policy/version and eligible members; membership → authorization decision refs. Tenant/policy and membership/approval refs. Audit versioned tenant scope changes, approvals and denied membership requests. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-020 Provide the Users and Roles dashboard section | Organization administrator · FRONTEND | Principal kind, current role/expiry, tenant grants, scoped recipient access and rotation status. Request/approve roles or revoke/rotate scopes within authorized purpose. Role, issuer/status, purpose, tenant, grant expiry and service kind. Principal → eligible session, role/grant and approval reference, no secret. Principal ID, membership and grant/policy/revocation revision. Audit grant/revoke and admin operations, safely redacted credential/error data. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-021 Provide the System Health dashboard section | Platform administrator · FRONTEND | Runtime scope, dependency check timestamp/status, queue age, capacity, isolated restore and authorization blocker. Read scoped health and request authorized operation via independent approval. Service, scope, time, resource metric, outbox disposition and environment/artifact revision. Health → safe logs, actor/permit/target and related operational attempt where granted. Job/attempt and observed environment versions, gated backup/recovery and audit IDs. Audit privileged operations and corroborate check timestamps and results. Keyboard traversal and focus are observable and outcome labels convey state independent of color. | PENDING_PREREQUISITE |
| US-M23-022 Assemble the approved competition and adoption evidence dossier | SOC manager · USER | The dossier records eligibility questions, required artifacts and limits, genuine Registry/verification obligations and qualified prior P06 findings including AC-P06-09. | PENDING_PREREQUISITE |
| US-M23-023 Record independent scientific and black-box observations | Security auditor · TECHNICAL | The record distinguishes planned, executed, failed or inconclusive evidence and links exact protocol, input digest, policy and reviewer attribution. | PENDING_PREREQUISITE |

## EP-24 Operations

Own scoped operations, deployment admission, recovery, telemetry and release readiness. Owner M24. 9 scoped stories across P10, P23, P34, P35, P37, P40.

| ID and title | Actor and type | Observable outcome | Current readiness |
| --- | --- | --- | --- |
| US-M24-001 Plan an isolated, pinned engineering environment | Platform administrator · TECHNICAL | It records reviewed pin/config and separation evidence or an explicit resource/provenance hold, keeping credential and tenant assets scoped. | PENDING_PREREQUISITE |
| US-M24-002 Observe service states with resource backpressure and safe resumption | Platform administrator · RECOVERY | The view distinguishes stale, degraded or unavailable health from commitment validity, and scoped admission may pause without losing original evidence. | PENDING_PREREQUISITE |
| US-M24-003 Join genuine Registry and BCBCTI under private approved operation | Integration service account · INTEGRATION | Observed genuine integration evidence and restricted network/access results are preserved together with exact build, configuration and outstanding scope. | PENDING_EXTERNAL_CONTRACT |
| US-M24-004 Admit only authentic approved Asset Explorer access | Platform administrator · INTEGRATION | The approved visualization stays restricted and records actual build and read scope; independent M22 verification remains separate. | PENDING_EXTERNAL_CONTRACT |
| US-M24-005 Create a protected application-consistent backup | Platform administrator · RECOVERY | The manifest records tenant storage scope, admitted evidence checksums, work state and approvals. Existing unrelated workloads remain outside the operation. | BLOCKED |
| US-M24-006 Verify isolated restore and reconcile durable work | Security auditor · RECOVERY | It records digest and recovery evidence against the backup manifest and reconciles preexisting leases/effects before approved resumption. | PENDING_DESIGN_DECISION |
| US-M24-007 Review pinned dependency and runtime hardening evidence | Security auditor · SECURITY | The record ties scoped results and dispositions to exact artifacts and holds unresolved provenance, vulnerability or private access issues. | PENDING_PREREQUISITE |
| US-M24-008 Require independently reviewable negative security regressions | Security auditor · SECURITY | It records actual cases and scope and requires detection of the known adverse result before accepting the applicable gate. | PENDING_PREREQUISITE |
| US-M24-009 Preflight release and authorized submission handoff | Platform administrator · USER | The record identifies the exact reviewed report, repository and video, phase gate obligations and authentic observation scope before handoff. | PENDING_PREREQUISITE |

The [trace matrix](STORY_REQUIREMENTS_TRACEABILITY.csv) joins official sources and existing requirements to owned capability stories and evidence obligations. The [capability matrix](STORY_CAPABILITY_MATRIX.csv) distinguishes primary coverage from support. [Security scenario mapping](STORY_SECURITY_MATRIX.csv) · [Blocked story inventory](BLOCKED_STORIES_REGISTER.json) · [Phase allocation](STORY_PHASE_ALLOCATION.csv)
