# Frontend functional specification

P33 implements all sixteen canonical dashboard sections. Each section uses a permission-filtered data projection. A page may share layout or components with another section while preserving its distinct navigation, actions and acceptance coverage. Earlier dependencies can be visible as pending design or runtime states; effective actions require the source operation's approval and readiness. [Canonical dashboard sections](../architecture/MASTER_ARCHITECTURE_V3.0.md) · [Interface IF-31](INTERNAL_INTERFACE_SPECIFICATION.md#if-31-dashboard-authorized-projection)

Use keyboard-operable navigation and controls, focus order and recoverable errors. Provide distinct status text and accessible names rather than color-only semantics. Preserve filters, requested version/time and visible scope across drill-down. Loading and empty states precede accurate statuses. Never infer absence or healthy trust from hidden counts, query error, unavailable acquisition or missing proofs. Scope refresh and stale/cached results by observation time. Sensitive displays and actions follow the [access policy](ACTORS_AND_PERMISSIONS.md).

## DASH-01 Command

Summarize evidence and incident state with the operational risk stated separately. Primary users are sOC manager, analyst, incident investigator and authorized stakeholder.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Per-dimension trust reason/version, separate risk, incident and alert status, unknowns and stale source scope. Read and drill into authorized case/trust; request recalculation through allowed case action. |
| Permissions | Tenant summary plus underlying evidence/incident grant for drill-down. Stakeholders see published projection only. |
| Filters, search and drill-down | Time, case, source, trust state, risk category and availability. Trust dimension → exact proof run, case or scoped source gap. |
| Loading and empty | Load summary shells with separate pending dimensions. No permitted incidents in range, with filters and date visible. |
| Error and external unavailability | Show which input or projection could not load, retain only labeled allowed observations. Show unavailable or stale Registry/BCBCTI inputs separately and leave local checks scoped. |
| Evidence references and audit | Assessment IDs, incident/version, proof version and as-of scope. Log material drill-down and recompute request, with proof references and purpose. |
| Supporting modules and capabilities | M21, M23 · CAP-21-01, CAP-21-02, CAP-23-03. |

## DASH-02 Evidence Vault

Locate exact preserved or separately derived evidence and manage authorized lifecycle. Primary users are custodian, forensic/incident investigator and scoped auditor.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Original/derived kind, immutable version, expected digest, class, acquisition/retention and availability. Search/view authorized item and request retrieval, hold or release review. |
| Permissions | Use per-object purpose/version and recipient access. Retention effect requires appropriate custody approval. |
| Filters, search and drill-down | Type, source, incident, version, class and retention/hold. Original/derived row → digest, manifest, source authority, protected vault access and retention. |
| Loading and empty | Load metadata with requested content state separate. Empty authorized scope or no items match; do not reveal hidden counts. |
| Error and external unavailability | Distinguish read unavailable, invalid hash and denied or not visible without leakage. Local evidence view remains useful when a referenced external proof is stale/unavailable; show check type. |
| Evidence references and audit | Evidence/manifest version, vault locator only if granted, retention/hold reference. Log sensitive reads, downloads, disclosure requests, holds and denied operations. |
| Supporting modules and capabilities | M08 · CAP-08-01, CAP-08-02, CAP-08-03. |

## DASH-03 Evidence Provenance

Reconstruct typed relationships and disagreements within an authorized path budget. Primary users are forensic investigator, custodian, analyst, auditor or scoped verifier.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Scoped nodes/edges, intervals, attribution and confidence basis, competing claims and truncation. Traverse permitted paths, inspect competing assertions and propose corrections where authorized. |
| Permissions | Current object grant at every hop. Verifier sees disclosed graph slice. |
| Filters, search and drill-down | Version, edge type, source/actor, clock interval and traversal depth/limit. Edge → endpoints, asserting actor and source evidence with type/clock context. |
| Loading and empty | Show current frontier pending without falsely concluding path is absent. Visible start node with no observed links in chosen scope; unknown/scope reason indicated. |
| Error and external unavailability | Report truncated/invalid input or missing source without hiding eligible partial paths. External anchored_to node shows observed/unavailable proof scope independently of local edge facts. |
| Evidence references and audit | Graph version, edge/evidence/actor, checkpoint and conflict refs. Audit scoped traversal, proposed corrections and protected edge accesses. |
| Supporting modules and capabilities | M10 · CAP-10-01, CAP-10-02. |

## DASH-04 Chain of Custody

Show custody history, authority and transfer receipts for exact version. Primary users are evidence custodian, forensic/incident investigator, auditor and authorized verifier.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Actions with actor/time/roles, predecessor/checkpoint, approval, release and actual receipt scopes. Propose and, if independently eligible, approve transfers; inspect dispute or receipt. |
| Permissions | Case/exact version and role, separated approver to execute protected custody transitions. |
| Filters, search and drill-down | Evidence version, action, actor, time, status/dispute and recipient type. Action → predecessor, approval, signer/actor authority, scoped receipt and correction. |
| Loading and empty | Load timelines per evidence version with incomplete status until available. No observable custody actions within submitted scope; indicate input basis. |
| Error and external unavailability | Treat disputed, missing or stale predecessor as separate cause and show permitted history. If optional external checkpoint is unavailable, retain attributed local timeline with linked check status. |
| Evidence references and audit | Custody/action/version, bytes/reference, trusted checkpoint and receipt ref. Audit actions/reads, approving actor, purpose and withheld scope. |
| Supporting modules and capabilities | M11 · CAP-11-01, CAP-11-02. |

## DASH-05 Incident Management

Triage, track and review an evidence-linked incident. Primary users are sOC manager, incident and forensic investigators, analysts and custodians.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Case status, assignments, findings, alert and CTI context, independent checks and redacted reports. Open, assign, link, annotate or review/close as authorized; request scoped handoff. |
| Permissions | Only assigned tenant cases; review and export rights checked as separate actions. |
| Filters, search and drill-down | Case, time, status, owner, severity, rule and evidence state. Finding → exact evidence, attributed assertion, proof and review path. |
| Loading and empty | Show permitted summary, timeline and evidence loads separately. No assigned cases or filtered matches within active scope. |
| Error and external unavailability | Expose stale case versions or partial evidence and recheck assignments before retry. Show pending/unavailable external commitments, independent local observations and case effects separately. |
| Evidence references and audit | Case/version, finding/source, proof/trust refs and action timestamps. Audit case changes, evidence access, review, case close/reopen and proposed handoff. |
| Supporting modules and capabilities | M15 · CAP-15-01, CAP-15-02. |

## DASH-06 SOC

Inspect observations, detector basis, alerts and observable gaps. Primary users are sOC managers, security analysts and incident investigators.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Normalized event revision and clock scope, rule result, alert state, late/pending/unknown gap or source health. Filter observations, triage/escalate authorized alerts and inspect gap evidence. |
| Permissions | Actor/tenant scope at query and aggregates, rule management only under authorized review. |
| Filters, search and drill-down | Asset, rule, time, stream/epoch, status, gap and ingestion availability. Event → raw/source ref; alert → specific rule/input; gap → expectation and health timeline. |
| Loading and empty | Show snapshot and observed collection scope while updated query runs. No permitted results, label observation window and whether coverage is available. |
| Error and external unavailability | Keep parser lag and query error separate from true no-match. Degraded monitoring or external dependencies display the affected source/CTI link with last checked context. |
| Evidence references and audit | Event revision, rule version, observation and linked gap/case ref. Audit rule decisions, material queries, triage and evidence accesses. |
| Supporting modules and capabilities | M13, M14 · CAP-13-01, CAP-13-02, CAP-14-01, CAP-14-02. |

## DASH-07 Threat Intelligence

Manage private, versioned intelligence and genuine exchange outcomes. Primary users are cTI analysts, incident investigators and authorized auditors.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Origin, indicator/assertion type, freshness and quality, exact object version, BCBCTI per-item state, manifest/TAR evidence. Prepare and review scoped CTI, request sharing, check exact external version subject to permissions. |
| Permissions | Current collection grant and classification, separate CTI release approval and no broad source retrieval. |
| Filters, search and drill-down | Collection, ID/type/version, source quality/freshness, correlated incident, sharing and proof state. Indicator → source assertion and CTI version; sharing result → per-item status and historical binding. |
| Loading and empty | Local CTI and remote status load separately with last observation. No permitted indicators, or no shared/status entry in approved scope. |
| Error and external unavailability | Expose validation/profile/conflict or per-item partial failure without leaking private text. Show unresolved access/status, manifest, Registry or chain separately, with safe bounded read refresh. |
| Evidence references and audit | STIX object version, quality refs, status/collection and permitted TAR/chain proof. Audit disclosure intent, grant, projection, failed reads and external versions. |
| Supporting modules and capabilities | M16, M17 · CAP-16-01, CAP-16-02, CAP-16-03, CAP-17-02. |

## DASH-08 Artificial Intelligence

Request and inspect separately typed model analysis and supporting evidence. Primary users are security/CTI analysts, incident and forensic investigators, reviewers.

| Element | Functional behavior |
| --- | --- |
| Display and actions | ML score and version/cohort, NLP spans and inferred relations, LLM claims/citations/proof linkage and uncertainty. Request eligible inference/extraction/explanation, approve or withhold consequential draft if authorized. |
| Permissions | Current allowed input/corpus/purpose before results; human review with model incapable of privileging itself. |
| Filters, search and drill-down | Job kind, model/recipe, case, time, review/status and unsupported/abstention reason. Score → model/feature; extraction → source span; claim → authorized evidence plus protected proof outcome. |
| Loading and empty | Show job progression by type and leave unpublished drafts private. No permitted jobs or no applicable model, with available options and purpose. |
| Error and external unavailability | Distinguish extraction errors, unknown cohort, invalid citations and refusal. Show model/index/read availability and preserve independently reported verification and licensed fallback label. |
| Evidence references and audit | Job/input/model versions and scoped source/claim/evidence spans. Audit job scope, source read, review and abstention, with no raw prompt exposure. |
| Supporting modules and capabilities | M18, M19, M20 · CAP-18-02, CAP-18-03, CAP-19-01, CAP-19-02, CAP-20-01, CAP-20-02. |

## DASH-09 Registry

Observe Registry commitment and reconciliation for permitted evidence. Primary users are custodian, authorized operator, independent verifier and auditor.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Intent/attempt, exact scope, pending or verified TAR version, observed chain result and blockers. Read versions, request allowed anchored work or approved reconciliation via a dedicated domain action. |
| Permissions | Role and evidence ownership as scoped. Writes require profile, shared guard and genuine contract approval. |
| Filters, search and drill-down | Operation type, tenant, state, profile, version, chain and timeframe. Intent → approved payload scope, sanitized observations, exact TAR/history and chain context. |
| Loading and empty | Query observation with version and time; show intent even if remote pending. No permitted commitments or eligible intent for selection. |
| Error and external unavailability | Distinguish known rejection, conflicting effect and unresolved protocol. Show provider-specific unavailable/ambiguous/outage states and preserve historical prior result label. |
| Evidence references and audit | Operation/receipt, version, checksum/checkpoint and exact chain identity refs. Audit viewed/requested intent, scope and approved recovery attempt, no secrets. |
| Supporting modules and capabilities | M12 · CAP-12-01, CAP-12-02, CAP-12-03, CAP-12-04. |

## DASH-10 Independent Verification

View or reproduce per-check verification for the exact package. Primary users are independent recipient, auditor and scoped custodian.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Package scope, applicable proof/authority and external check status, tool, policy, issue time and available checks. Read eligible package, use independent CLI, attach consented verifier result or request permitted read recheck. |
| Permissions | Named package disclosure and independent trust config, no tenant listing rights for external recipient. |
| Filters, search and drill-down | Package ID/version, run, check kind, exact target and reason for failure or omission. Check → exact evidence/proof ref, expected context and independent checkpoint metadata. |
| Loading and empty | Show local and external checks independently pending, with asserted package scope. No granted package or accessible run; clear non-applicable vs missing. |
| Error and external unavailability | Invalid/unsupported data or scope held, with separate statuses/reasons. Show Registry/RPC/BCBCTI outage per component. Local checks retain results and actual limits. |
| Evidence references and audit | Package/run digest, evidence, signer/checkpoint and version refs. Audit permitted package/read/report references, distinct from authorized offline verifier record. |
| Supporting modules and capabilities | M22 · CAP-22-01, CAP-22-02, CAP-22-03. |

## DASH-11 Reports

Assemble and deliver approved, versioned reports with provenance. Primary users are incident managers, evidence custodians, reviewers and authorized stakeholders.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Report components, redaction/approval, checked state, claim/citation and authorized release scope. Draft, independently review or download disclosed version based on grant; request scoped package export. |
| Permissions | All source references need view/share eligibility and approval at delivery. |
| Filters, search and drill-down | Case, version, status, report type, author/reviewer, time and disclosure class. Claim → supporting permitted evidence, validation and precise trust/verification run. |
| Loading and empty | Show generation/review in progress separately from last approved version. No authorized reports, show selection or allowed draft action. |
| Error and external unavailability | Display generation, citation, redaction or export failure as separate states. Unavailable external proof is reported with exact dependency and no reassigned success. |
| Evidence references and audit | Report/digest, source and proof versions, approver and disclosure ID. Audit report build, review and download; custody disclosure remains separate. |
| Supporting modules and capabilities | M23 · CAP-23-02, CAP-23-03, CAP-23-05. |

## DASH-12 Audit

Trace tenant security, custody, request and proof decisions. Primary users are security auditor, custodian and authorized ops reviewers.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Actor/purpose, action, resource version, state, timing, access denial and eligible evidence refs. Search/read scoped entries, filter correlation and download approved view. |
| Permissions | Audit access is itself restricted, cross-tenant labels and secrets excluded. |
| Filters, search and drill-down | Time, actor class, tenant/case (if eligible), operation ID, result and audit kind. Entry → permitted intent, decision, approved owner and exact evidence link. |
| Loading and empty | Show visible audit cursor and requested time range. No entries visible in scope with no hidden count disclosure. |
| Error and external unavailability | Gap or unavailable audit storage marked, with copyable sanitized correlation ID. Remote last observed attempt shown with labeled pending/unavailable status. |
| Evidence references and audit | Audit ID, effective policy, related operation and scoped evidence refs. Log audit query/read and any approved output, with reasons for later checks. |
| Supporting modules and capabilities | M11, M23 · CAP-23-01, CAP-11-01. |

## DASH-13 Assets

Manage scoped asset identity and time-resolved aliases for collection. Primary users are organization administrator, SOC staff and authorized collectors.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Stable asset ID, owning org, aliases and effective times, linked collector/source and conflict. Register or version permitted asset; inspect linked source or assigned collection. |
| Permissions | Own-tenant admin or case grant. Collector sees only enrollment references. |
| Filters, search and drill-down | Asset class, origin, alias, status, owner and historical time. Alias → actor/provenance and effective revision; asset → permitted collector/source view. |
| Loading and empty | Load scoped asset/aliases with as-of timestamp. No permitted assets or mismatched filters. |
| Error and external unavailability | Mark conflicting alias or stale update with permitted reference only. An optional linked integration reference shows unavailable without affecting recorded asset identity. |
| Evidence references and audit | Asset/version, effective alias change and case/source refs. Audit registration, alias changes and authorized access. |
| Supporting modules and capabilities | M04 · CAP-04-01, CAP-04-02, CAP-05-01. |

## DASH-14 Organizations

Manage scoped tenants, policies and memberships or inspect authorized metadata. Primary users are platform and organization administrators and assigned auditor.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Org status, ownership, authorized allocations and service scopes, memberships when specifically entitled. Submit/approve tenant provisioning, suspend or assign bounded membership through permissioned workflow. |
| Permissions | Platform view only safe operational metadata. Org admin limited to current tenant; roles separate approval. |
| Filters, search and drill-down | Org id (permissioned), status, allowed scope, policy version and activity. Org → own policy/version and eligible members; membership → authorization decision refs. |
| Loading and empty | Load tenant status and scope before granting navigation. No accessible organizations or assignments in current context. |
| Error and external unavailability | Unresolved provisioning or policy conflict with no foreign-tenant disclosure. If integration status associated, show scope and unavailable dependency in tenant operations projection. |
| Evidence references and audit | Tenant/policy and membership/approval refs. Audit versioned tenant scope changes, approvals and denied membership requests. |
| Supporting modules and capabilities | M02 · CAP-02-01, CAP-02-02, CAP-03-02. |

## DASH-15 Users and Roles

Enroll, scope and revoke identities and show effective access. Primary users are organization administrators, scoped platform identity administrators and auditors.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Principal kind, current role/expiry, tenant grants, scoped recipient access and rotation status. Request/approve roles or revoke/rotate scopes within authorized purpose. |
| Permissions | Admin context constrained by tenant, distinct approvals, protect credential data and recipient-only scope. |
| Filters, search and drill-down | Role, issuer/status, purpose, tenant, grant expiry and service kind. Principal → eligible session, role/grant and approval reference, no secret. |
| Loading and empty | Resolve current policy and confirmation before enabling protected action. No eligible members or grants in visible scope. |
| Error and external unavailability | Stale policy, unavailable issuer or unauthorized action disables grant and labels outcome. Show identity/key provider unavailable or outstanding authority for operation. |
| Evidence references and audit | Principal ID, membership and grant/policy/revocation revision. Audit grant/revoke and admin operations, safely redacted credential/error data. |
| Supporting modules and capabilities | M01, M03 · CAP-01-01, CAP-01-02, CAP-02-02, CAP-03-01, CAP-03-02. |

## DASH-16 System Health

Observe isolated services, resource status, queues, recovery and gate evidence. Primary users are platform operators and authorized audit viewers.

| Element | Functional behavior |
| --- | --- |
| Display and actions | Runtime scope, dependency check timestamp/status, queue age, capacity, isolated restore and authorization blocker. Read scoped health and request authorized operation via independent approval. |
| Permissions | Operator/engagement scope, sanitized telemetry; no production action from read role. |
| Filters, search and drill-down | Service, scope, time, resource metric, outbox disposition and environment/artifact revision. Health → safe logs, actor/permit/target and related operational attempt where granted. |
| Loading and empty | Show independent health sample and stale thresholds awaiting data. No verified sample or eligible target disclosed. |
| Error and external unavailability | Specify source outage versus monitoring failure, queue hold and degraded thresholds. Show Registry, chain, BCBCTI and Explorer unavailable or unresolved with named scope. |
| Evidence references and audit | Job/attempt and observed environment versions, gated backup/recovery and audit IDs. Audit privileged operations and corroborate check timestamps and results. |
| Supporting modules and capabilities | M24 · CAP-24-01, CAP-24-02, CAP-24-03, CAP-24-04. |

View states and authorization are specification obligations. Tests must verify that a dependency outage cannot render a verified badge and that a failed deterministic result stays visible wherever the affected trust result appears. [Capability matrix](CAPABILITY_PHASE_MATRIX.csv) · [Non-functional requirements](NON_FUNCTIONAL_REQUIREMENTS.md)
