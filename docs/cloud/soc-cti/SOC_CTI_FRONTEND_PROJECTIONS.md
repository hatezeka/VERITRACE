# SOC-CTI.01 frontend projections (`veritrace.soc-cti.view/v1`) for F03 DASH-05/06/07

Source: `product/src/veritrace_soc/projections.py`. These are library projections. They become HTTP responses only when Master Engineering wires the routes (SOC_CTI_INTEGRATION_CONTRACTS.md §4).

## Envelope

`{"contract": "veritrace.soc-cti.view/v1", "status": "ok|partial|empty|unavailable|denied", "data": …, "missing_parts"?: [...], "dependency"?: "...", "next_cursor"?: "..."}`

* `empty` is returned only when the evaluated coverage is COMPLETE. Otherwise the status is `partial` with `missing_parts: ["COVERAGE_INCOMPLETE"]`, and `data.empty_result_meaning` is `NOT_A_CLEAN_NEGATIVE_COVERAGE_INCOMPLETE`.
* An unavailable dependency returns `unavailable` and names it (`incidents_unavailable()`), never `empty`.

## Entities

Each view carries an `entity` discriminator. The five entities never merge.

| entity | DASH | Key fields | Rules |
|---|---|---|---|
| `EVENT` | 06 | `event_id`, `revision`, `state`, `parse_state` (PARSED/PARTIAL/UNSUPPORTED; A03 UNPARSED = UNSUPPORTED), `parse_issues`, `fields{f: {value, render: TEXT_ONLY}}`, `times{source_time, receipt_time, clock_quality, skew_ms, effective_time, effective_basis}`, `source_attribution`, `uncertainty`, `raw_evidence`, `sequence_observation` | Source time and receipt time are shown separately. Field values are source claims. |
| `DETECTION` | 06 | `rule_id`, `rule_version`, `rule_digest`, `builtin`, `family`, `result` (MATCHED/MISSING_FIELDS/INDETERMINATE), `missing_fields`, `inputs`, `window`, `severity`, `severity_basis`, `uncertainty`, `coverage`, `explanation`, `not_an_alert: true` | |
| `ALERT` | 06 | `state` (SM-08), `revision`, `rule`, `severity`, `severity_basis`, `uncertainty`, `occurrences`, `detections`, `events`, `triage`, `disposition`, `incident_id`, `reopen_candidates`, `history`, `allowed_transitions`, `not_a_confirmed_incident: true` | Send `revision` back as `expected_revision`. A 409 means re-read. |
| `GAP` | 06 | `classification` + `meaning`, `is_missing_evidence`, `interval`, `state` (SM-06), `unknown_cause`, `premature_confirmation`, `history` | Only `MISSING_CONFIRMED_OBSERVABLE` sets `is_missing_evidence: true`. |
| `INCIDENT` | 05 | `state` (SM-09), `case_revision`, `owner`, `assignees`, `alert_ids`, `evidence`, `findings[{…, basis, uncertainty, review_status, is_human_assertion}]`, `decisions`, `hold`, `handoffs[{…, release_performed: false}]`, `history` | Findings with basis HUMAN_CONCLUSION or INFERRED are human assertions, not proof results. |
| `CTI_OBJECT` | 07 | `stix_id`, `stix_type`, `version`, `digest`, `state` (SM-10), `assertion_kind`, `disposition_claim`, `source_attribution{source_id, producer}`, `producer_confidence`, `validity{valid_from, valid_until}`, `revoked`, `revoked_in_source`, `observables[{type, value{value, render}, sco_id, validation, conjunctive}]`, `pattern{value, render}`, `matchable`, `warnings`, `history` | Producer confidence and source reliability are separate; there is no aggregate score. |
| `INTELLIGENCE_MATCH` | 07 | `classification`, `event`, `event_field`, `event_time`, `event_time_basis`, `cti`, `observable{type, value{value, render}, sco_id}`, `assertion_kind`, `disposition_claim`, `producer_confidence`, `source_id`, `validity`, `uncertainty`, `explanation`, `not_proof_of_compromise: true` | |
| `CTI_SHARE` | 07 | `state` (SM-11), `reason`, `upstream_kind`, `upstream`, `items[{local_class, state, reason}]`, `audience`, `envelope_digest`, `genuine_submission_performed: false`, `external_writes: 0` | |
| `BCBCTI_STATUS_TRACKING` | 07 | `upstream_kind` (GENUINE_LAB / RECORDED_GENUINE_REPLAY / TEST_DOUBLE), `aggregate`, `items`, `unexpected_items`, `terminal`, `observations`, `genuine_submission_performed: false`, `verification: "NOT_VERIFIED…"` | Per-item status is not a TAR or chain binding. |

## Indicator values are never links

Every indicator, observable and pattern value is wrapped as `{"value": …, "render": "TEXT_ONLY"}`. No projection has a key named `href`, `link` or `url`, and URL-shaped strings appear only under `.value` of CTI and match views (`test_indicator_values_are_data_and_fields_are_separate`). The A03 reference views (`SocSection`, `ThreatIntelSection`, `IncidentsSection`) give the presentation, and BR-F03-06 says indicators must never be clickable.

## Vocabulary alignment with A03 (`prototypes/frontend/src/domain/a03.ts`)

| A03 token | SOC-CTI.01 value |
|---|---|
| RULE_RESULT MATCHED / NOT_MATCHED / MISSING_FIELDS / NOT_EVALUATED | `DETECTION.result` MATCHED / (per-event summary NOT_MATCHED) / MISSING_FIELDS / no evaluation record |
| PARSE_STATE UNPARSED | `parse_state` UNSUPPORTED (ENT-EVENT lifecycle term) |
| CLOCK_QUALITY SYNCHRONIZED / RECEIPT_ONLY / SKEWED / UNKNOWN | identical |
| QUERY_COVERAGE COMPLETE / PARSER_LAG / SOURCE_UNAVAILABLE / QUERY_ERROR | `coverage.sources[*].status` COMPLETE / PARTIAL / NOT_OBSERVABLE (with reason); query errors are HTTP errors |
| SOURCE_HEALTH REPORTING / LATE / UNKNOWN / NOT_REPORTING | Engine H HEALTHY / (pending gap) / UNKNOWN / SILENT. A03 fixtures declared these; here they are measured heartbeats. |
| CTI_STATE, SHARE_STATE, EXTERNAL_BINDING, CTI_ASSERTION_KIND, INDICATOR_DISPOSITION, CTI_QUALITY_FACTORS | identical names (`REPORTED_RELATIONSHIP` and `REPORTED_CONTEXT` added to the assertion kinds) |
