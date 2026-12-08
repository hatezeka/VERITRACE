# SOC-CTI.01 shared persistence, API and integration contracts

Status: requirements for Master Engineering. None of these routes, migrations or permission entries is wired into `veritrace.api`, `veritrace.permissions` or `veritrace/migrations` by SOC-CTI.01. The domain services they call exist in `product/src/veritrace_soc` and are qualified (see the engineering report).

## 1. Canonical entities → service → persistence

| Canonical entity (P07) | SOC-CTI.01 record (in-memory reference table) | Required table (SOC_CTI_SCHEMA_REQUIREMENTS.sql) | Identity |
|---|---|---|---|
| ENT-SOURCE (parser profile subset) | `source_profile` | `vt.soc_source_profile` | tenant + source + version; one ACTIVE per source |
| ENT-EVENT | `event` | `vt.soc_event` | tenant + UUIDv5(tenant, source, observation) + revision; unique per profile version |
| ENT-CONFLICT (event subset) | `event_conflict` | `vt.soc_event_conflict` | tenant + conflict id; unique (event, competing digest) |
| ENT-RULE | `rule` | `vt.soc_rule` | tenant + rule id + version; definition immutable; one ACTIVE |
| (detection result, M13 output) | `detection`, `evaluation` | `vt.soc_detection`, `vt.soc_evaluation` (append-only) | UUIDv5 over rule, version and exact inputs |
| ENT-ALERT | `alert` | `vt.soc_alert` + `vt.soc_alert_detection` | UUIDv5(dedup key); dedup key unique per tenant |
| ENT-INCIDENT | `incident` | `vt.soc_incident`, `_evidence`, `_finding`, `_decision`, `_handoff` | tenant + incident id; findings (id, version) |
| ENT-STREAM / ENT-EPOCH / ENT-OBSERVATION / ENT-GAP | Engine H in memory | `vt.soc_stream`, `vt.soc_epoch`, `vt.soc_observation`, `vt.soc_gap`, `vt.soc_heartbeat` | tenant + source + stream + epoch (+ gap id) |
| ENT-CTI | `cti_object` (+ `cti_quarantine`, `cti_conflict`) | `vt.cti_object`, `vt.cti_observable`, `vt.cti_quarantine` | tenant + collection + STIX id + version |
| (intelligence match) | `intel_match` | `vt.soc_intel_match` (append-only) | UUIDv5(event revision, STIX version, observable) |
| ENT-CTI_SHARE | `cti_share`, `cti_share_payload` | `vt.cti_share`, `vt.cti_share_item` | tenant + intent id; one ADMISSIBLE per (id, version, digest) |
| ENT-EXT_ATTEMPT (read observations only) | `bcbcti_tracking` | `vt.bcbcti_status_observation` (append-only) | tenant + tracking id + seq |
| CAP-17-03 audience | `cti_audience` | `vt.cti_audience_grant` | tenant + grant id |
| ENT-AUDIT | `MemoryAudit` (same entry hash as `veritrace.audit`) | existing `vt.audit` via `ProductAudit` | unchanged |
| ENT-WORK | `WorkIntent` | existing `vt.work` with the kind CHECK extended | unchanged |

`RECEIVED` and `QUARANTINED` (SM-10) are not states in `vt.cti_object`. RECEIVED → ACCEPTED/QUARANTINED is decided in one transaction. Quarantined versions live in `vt.cti_quarantine`, so an invalid or conflicting version is never stored beside a usable one.

**Migration rule.** The SQL file is not numbered. Master Engineering appends it after the integrated sequence (0001–0005 MEC03/MEC04, 0006 MEC05, F04's optional role setting), gives it the next free number, and records its SHA-256 at that point. It was qualified 20/20 on PostgreSQL 16.15 over both 0001–0005 and 0001–0006, with all 30 tables under FORCE RLS and the migration ledger unchanged (`evidence/SCHEMA_QUALIFICATION.json`).

## 2. Repository and transaction contract

The production repository must give the guarantees the reference `MemoryRepository` gives and the tests assert:

1. Every read and write runs in a tenant transaction (`SET LOCAL veritrace.tenant_id`), so RLS is the second line behind service checks.
2. Inserts conflict on duplicate keys. Updates carry `expected_revision`, and a stale revision is `409 STALE_REVISION`. It is checked before any state rule, so a stale writer always learns to re-read.
3. Each domain mutation and its outbox row commit in the same transaction, and nothing commits on error (`test_repository_port_enforces_expected_revision`).
4. Audit appends use `veritrace.audit.append` in that same transaction (`ProductAudit`). Denials are committed in separate transactions, as in MEC05.

## 3. Roles and permissions

Append `veritrace_soc.authz.SOC_OPERATIONS` (37 operations) to `veritrace.permissions.OPERATIONS` unchanged. Every operation maps to a P07 capability and matrix verbs, and every one is grantable to at least one canonical role (`test_every_operation_is_grantable_and_canonical`). No operation grants a BCBCTI write.

| Operation group | Capability / verbs | Roles granted by the matrix |
|---|---|---|
| `soc.event.read`, `soc.event.ingest` | CAP-13-01 read / execute | SOC manager, analyst, incident, CTI, auditor / worker |
| `soc.rule.prepare`, `soc.rule.approve`, `soc.profile.manage` | CAP-13-02 prepare / approve | analyst / SOC manager (approver ≠ preparer) |
| `soc.detect.execute`, `soc.detection.read` | CAP-13-02 execute / read | worker / analyst, manager, incident |
| `soc.alert.read`, `soc.alert.triage`, `soc.alert.execute` | CAP-14-01 read+adjudicate+manage / adjudicate+manage / execute | incident (read only), analyst, SOC manager / worker. The auditor holds no CAP-14-01 verb. |
| `soc.gap.observe`, `soc.gap.read`, `soc.gap.adjudicate` | CAP-14-02 observe+execute / read / adjudicate | collector, worker / analyst, incident / custodian |
| `incident.open`, `incident.manage`, `incident.read` | CAP-15-01 request+manage / manage / read | analyst / incident, SOC manager / forensic, custodian, auditor |
| `incident.finding.prepare`, `incident.close.approve`, `incident.handoff.review` | CAP-15-02 prepare / approve / review | incident, forensic / SOC manager (≠ submitter) / custodian (≠ requester) |
| `cti.prepare`, `cti.activate`, `cti.revoke`, `cti.read` | CAP-16-01 | CTI / custodian (≠ receiver) / CTI, custodian / analyst, incident |
| `cti.assess`, `cti.correlate.execute`, `cti.match.read` | CAP-16-02 adjudicate / CAP-16-03 execute / read | CTI / worker / CTI, analyst, incident, SOC manager |
| `bcbcti.share.request`, `bcbcti.share.approve` | CAP-17-01 request / approve | CTI / custodian, org admin (≠ requester) |
| `bcbcti.status.execute`, `bcbcti.read` | CAP-17-02 execute / read+verify | integration, worker / CTI, auditor, verifier |
| `bcbcti.audience.*` | CAP-17-03 | CTI, org admin request / custodian, org admin approve |

Denials follow MEC05: a refusal on an addressed resource is a uniform 404, and on a collection operation 403. Separation of duties on a resource the caller can already see is 403 `SEPARATION_OF_DUTIES`. F03 BR-F03-07 questions whether action denials should stay 404. SOC-CTI.01 keeps the MEC05 rule until Master Engineering decides that.

## 4. HTTP API (proposed `/api/v1`, error body `{"error": {code, message, correlation_id, detail?}}`)

Every JSON body goes through `api.json_body`, which under F04 means strict JSON, a 415 media-type check and an early 413. `detail.reason` is the only detail key SOC-CTI.01 emits, so it fits inside the MEC05 ∪ F04 `safe_detail` union.

| Method and path | Operation | Service call | Notes |
|---|---|---|---|
| `POST /soc/profiles` | soc.profile.manage | `EventService.register_profile` | 409 PROFILE_VERSION_IMMUTABLE on a changed version |
| `POST /soc/events:ingest` | soc.event.ingest | `EventService.ingest` | body `{source_id, observation_id, receipt_time, payload_b64, evidence_ref?}`; `json_body(limit=96 KiB)`; 409 NO_APPROVED_PROFILE |
| `GET /soc/events?start&end&source_id&filter.<field>&include_superseded&limit&cursor` | soc.event.read | `EventService.query` → `projections.event_query_view` | window ≤ 31 days, limit 1–200, opaque cursor |
| `GET /soc/events/{event_id}?revision=` | soc.event.read | `EventService.get` | uniform 404 |
| `POST /soc/rules` | soc.rule.prepare | `RuleService.prepare` | 201 DRAFT or QUARANTINED with reasons |
| `POST /soc/rules/{id}/versions/{v}:approve` · `:activate` · `:disable` | soc.rule.approve | `RuleService.*` | `{expected_revision, reason?}` |
| `POST /soc/rules/{id}/versions/{v}:evaluate-window` | soc.detect.execute | `DetectionService.evaluate_window` | worker only |
| `GET /soc/detections/{id}` | soc.detection.read | `DetectionService.get` | |
| `GET /soc/alerts?state&limit&cursor` · `GET /soc/alerts/{id}` | soc.alert.read | `AlertService.list/get` | |
| `POST /soc/alerts/{id}:triage` · `:escalate` · `:close` · `:reopen` · `:retriage` | soc.alert.triage | `AlertService.*` | escalate needs a visible incident; close of ESCALATED needs `incident_disposition_ref` |
| `POST /soc/streams` · `POST /soc/streams/{source}/{stream}/epochs` | soc.gap.adjudicate | `MissingEvidenceBoundary.configure_stream/register_epoch` | grace, heartbeat and clock policy are explicit inputs (PD-03/PD-08 open) |
| `POST /soc/observations` · `POST /soc/heartbeats` | soc.gap.observe | `observe`, `heartbeat` | collector or worker |
| `GET /soc/gaps?source_id` · `GET /soc/streams/{s}/{st}/health?at=` | soc.gap.read | `gaps`, `stream_health` | |
| `POST /soc/gaps/{gap_id}:close-scope` · `:revise-basis` | soc.gap.adjudicate | | |
| `POST /incidents` · `GET /incidents` · `GET /incidents/{id}` | incident.open / incident.read | `IncidentService` | separate from `/forensics/examinations` (MEC05 rule) |
| `POST /incidents/{id}:triage` `:investigate` `:submit-review` `:hold` `:resume` `:reopen` `:resume-after-reopen` | incident.manage | | |
| `POST /incidents/{id}:return` · `:close` | incident.close.approve | | reviewer ≠ submitter |
| `POST /incidents/{id}/evidence` | incident.manage | `add_evidence` | exact refs only |
| `POST /incidents/{id}/findings` | incident.finding.prepare | `add_finding` | `supersedes` → next version |
| `POST /incidents/{id}/handoffs` · `POST /incidents/{id}/handoffs/{hid}:decide` | incident.finding.prepare / incident.handoff.review | | approval queues `INCIDENT_HANDOFF_REQUEST`; nothing is released |
| `POST /cti/collections` · `POST /cti/sources` | cti.prepare / cti.assess | `CtiService` | |
| `POST /cti/collections/{c}/objects?source_id&assertion_kind` | cti.prepare | `CtiService.receive` | TAXII envelope; see F04 requirement IR-SOC-F04-01 |
| `GET /cti/objects?collection_id&state` · `GET /cti/objects/{key}` · `GET /cti/collections/{c}/objects/{stix_id}/versions` | cti.read | | `key` = `collection|stix_id|version`, URL-encoded |
| `POST /cti/objects/{key}:activate` · `:revoke` · `:assess` | cti.activate / cti.revoke / cti.assess | | |
| `GET /cti/matches?classification` · `GET /cti/matches/{id}` | cti.match.read | `MatchService` | |
| `POST /bcbcti/audience-grants` · `POST /bcbcti/audience-grants/{id}:decide` | bcbcti.audience.request / approve | `ShareService` | |
| `POST /bcbcti/intents` · `POST /bcbcti/intents/{id}:approve` · `GET /bcbcti/intents/{id}` | bcbcti.share.request / approve / bcbcti.read | `ShareService` | approval ends in BLOCKED `GENUINE_WRITE_NOT_AUTHORIZED` |
| `POST /bcbcti/status-tracking` · `GET /bcbcti/status-tracking/{id}` | bcbcti.status.execute / bcbcti.read | `ShareService.track_status` | read-only GET polling of an existing status id |

There is no dispatch, submit or POST-to-BCBCTI route, and none may be added without a separate write authorization.

## 5. Outbox (SM-14)

The extended `vt.work.kind` CHECK adds these kinds. None performs an external write.

| Kind | Enqueued by | Handler (Master Engineering worker) |
|---|---|---|
| `SOC_DETECT_EVALUATE` | event ingest (`ACCEPTED`/`NEW_REVISION`) | `DetectionService.evaluate_event`, then `MatchService.correlate_event` |
| `SOC_GAP_EVALUATE` | scheduler | `SocCti.evaluate_gaps` (Engine H time-driven SM-06) |
| `CTI_CORRELATE` | CTI activation | `MatchService.correlate_indicator` over a bounded window |
| `CTI_STALENESS_SWEEP` | scheduler | `CtiService.refresh_staleness` |
| `BCBCTI_STATUS_POLL`, `BCBCTI_MANIFEST_READ` | operator (read-only) | `poll_status`, `read_manifest` through the loopback GET transport |
| `INCIDENT_HANDOFF_REQUEST` | custodian approval of a handoff | MEC05 `custody.request` with the exact evidence refs; the custodian decides there |

`vt.work.subject_id` is a uuid. Keys that are not UUIDs (event revision keys, CTI keys) are mapped to UUIDv5(subject) by the outbox writer, and the domain row keeps the original key.

## 6. Coordination requirements

| Counterpart | Requirement | ID |
|---|---|---|
| MEC05 forensics / custody | Incidents reference examinations, findings, custody actions and provenance nodes by exact id and version (`EvidenceKind.FORENSIC_*`, `CUSTODY_ACTION`, `PROVENANCE_NODE`). Assurance strings such as "pending independent review" pass through unchanged. Handoff approval only enqueues `INCIDENT_HANDOFF_REQUEST` for MEC05 `custody.request`. Incidents are never stored as `/forensics/examinations`. | IR-SOC-MEC05-01 |
| MEC05 Engine G | When integrated, an incident finding should append a `reports` edge (INCIDENT → evidence or derived node) through the MEC05 provenance service. Not done here: OD-G-1 is open. | IR-SOC-MEC05-02 |
| M15 ownership | SOC-CTI.01 implements the SM-09 incident lifecycle (`IncidentService`). F03 DASH-05 depends on its routes. | IR-SOC-M15-01 |
| F01 Engine H | `veritrace_c02/gaps.py` is byte-identical to C02@abc5b7a. If F01 publishes a newer Engine H, re-vendor it byte-identical and re-run `tests/soc/engine_h` and `tests/soc/test_p26_missing_evidence.py`. OD-H-1..9 and PD-03/PD-08 stay open; no grace, heartbeat or capacity value is frozen. | IR-SOC-F01-01 |
| F02 AI services | B02 blobs are shared byte-identical. NLP or LLM output may enter CTI only through `CtiService.receive` with `REPORTED_CONTEXT` or `INFERRED_RELATIONSHIP`, never `OBSERVED_INDICATOR`. Activation always needs a human custodian (CAP-16-01 review), so AI output never activates CTI by itself. | IR-SOC-F02-01 |
| F03 frontend | Consume `veritrace.soc-cti.view/v1` (SOC_CTI_FRONTEND_PROJECTIONS.md). Satisfies BR-F03-06 at library level; the routes in §4 are needed before DASH-05/06/07 leave BACKEND_UNAVAILABLE. | IR-SOC-F03-01 |
| F04 security | (a) The TAXII envelope route must accept `application/taxii+json;version=2.1` as well as `application/json`. F04 `is_json_media_type` accepts only `application/json`, so add a TAXII media check for that one route. (b) Call `json_body(limit=…)` explicitly: 1 MiB for CTI envelopes, 96 KiB for event ingest (the default is 16 KiB). (c) Apply F04 login throttling unchanged. (d) Production PostgreSQL ≥ 16.16 (F04-DEP-01); the schema was qualified on 16.15 in the lab only. | IR-SOC-F04-01..04 |
| Master Engineering | Wire routes (§4), permissions (§3), schema (§1), worker handlers (§5) and `ProductAudit`. Replace `MemoryRepository` with a PostgreSQL repository that meets §2. Replace the in-memory Engine H state with `vt.soc_*` rows; the engine is in-process and must be rebuilt per tenant scope from persisted observations, or its state must be persisted after each call. | IR-SOC-ME-01..04 |
