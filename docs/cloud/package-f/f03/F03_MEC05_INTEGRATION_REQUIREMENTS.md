# F03 frontend integration requirements for MEC05

Prepared 2026-12-08, from the **published** MEC05 candidate `ce489385145c542d5632a876d0c9be9d9988379d` (`feature/veritrace-mec05-forensics-provenance-custody`, "MEC05.PUBLICATION"), read-only.

Sources read:

- `docs/reports/MEC05_API_CONTRACTS.md` (`api_version: mec05.v1`)
- `product/src/veritrace/api_forensics.py` (30 `Route` entries)
- `product/src/veritrace/permissions.py` (11 new operations)
- `docs/handoff/MEC05_INTEGRATION_HANDOFF.md` §1
- `docs/handoff/MEC05_MASTER_INTEGRATION_HANDOFF.md` §5
- published samples in `docs/evidence/MEC05_PUBLICATION/MEC05_WORKFLOW/` (`custody_timeline.json`, `custody_check.json`, `examination_export.json`)

**Status: requirements only.** The published F03 package targets MEC04.02 (`b70c1af`) and calls no MEC05 route. No shared backend source was modified. Section classifications in `F03_DASHBOARD_INVENTORY.json` do not change until the work below is implemented and qualified.

**Sequencing (from the MEC05 master handoff §42):** the F03 MEC05 integration goes after the integrated MEC05 + F04 candidate passes. Implement it against that candidate, not against `ce489385` alone.

## 1. Effects of MEC05 on the existing F03 console (must be handled at merge)

| # | MEC05 change | Effect on F03 | Required F03 change |
|---|---|---|---|
| C1 | `api.ROUTES` appends `*api_forensics.ROUTES` (30) | `inventory.test.ts` parses only `api.py`, so its "every backend route is bound" check would silently ignore 30 routes. | Extend the test to parse `api_forensics.py` too, and track MEC05 routes as bound or explicitly deferred. |
| C2 | `GET /audit` gains optional `action_prefix`, `outcome`, `resource_id`, `before_seq`, `limit`, plus `next_before_seq` | Without parameters the response is unchanged (verified in the diff), so there is no break. | Add `next_before_seq: opt(int)` to `AuditList`; replace browser-side filtering with server filters and a cursor. This closes BR-F03-01 for audit. |
| C3 | Audit `outcome` adds `NOT_FOUND` (and MEC05 commits denial and conflict audits) | Shows today as "Unrecognised value": safe, but not informative. | Add `NOT_FOUND` to `AUDIT_OUTCOME`. |
| C4 | Error `detail` may carry `reason` and `witness` (`PROVENANCE_REJECTED`, 422) | `ErrorBody.detail` is `record(json, 8)`, so decoding passes. | Render `reason` as text and `witness` (a cycle path) as a bounded list. Map `422` to its own kind instead of `SERVER_ERROR`. |
| C5 | 11 new operations in `principal.operations` | Decoding passes (`arr(code, 256)`). | DASH-03 `visibleWith += provenance.read`; DASH-04 `visibleWith = [custody.read]`; examinations `visibleWith = [forensic.read]`. Update the 6-role navigation matrix test from the MEC05 lab grants. |
| C6 | Package self-approval denial is now committed as an audit `DENIED` entry | No response-shape change. | None. Optionally assert the `DENIED` audit entry in the separation-of-duties test. |
| C7 | MEC05 JSON responses carry `api_version: "mec05.v1"` and a `schema` id | — | Every MEC05 decoder must require `api_version === "mec05.v1"` and the exact `schema` literal, and reject anything else as `MALFORMED_RESPONSE`. |
| C8 | Collection operations return `403`; resource operations return `404` (no discovery) | Matches the F03 mapping. | For MEC05 actions, show 403 and 404 identically as "denied or not found". Do not distinguish them (master handoff §5, Errors). |

## 2. Route inventory and frontend binding (30 routes)

The operation is the server-side check. The console uses it only to decide visibility; the server re-authorizes every call.

### 2.1 Forensics (IF-11; CAP-09-01, CAP-09-02) — 15 routes

| Method | Path | Operation | Frontend binding |
|---|---|---|---|
| POST | `/api/v1/forensics/examinations` | `forensic.prepare` | Create examination `{title, purpose}`. `Idempotency-Key` is required: generate one per form instance and keep it on retry. `201` creates; `200` + `replayed: true` is a replay; `409` means the key was reused. |
| GET | `/api/v1/forensics/examinations` | `forensic.read` | Examination list (≤200). |
| GET | `/api/v1/forensics/examinations/{eid}` | `forensic.read` + access boundary | Detail: scope with fixed digests, runs, findings, derived artifacts, timelines and lifecycle history. |
| POST | `…/{eid}/assignments` | `forensic.prepare` + assigned | `{username}` or `{username, revoke: true}`. Show the server's refusal when revoking the last examiner. |
| POST | `…/{eid}/evidence` | `forensic.prepare` + assigned | `{evidence_id}`. Show that the SHA-256 is fixed at association. |
| POST | `…/{eid}/transitions` | `forensic.prepare` (or `forensic.review` for `REVIEWED`) | `{to_status, expected_revision, reason?}`. Always send the displayed `revision`. On `409`, show "changed by someone else", reload, and never retry automatically. Enforce the ≥10-character note client-side for usability only. |
| POST | `…/{eid}/runs` | `forensic.prepare` + assigned + `RUNNING` | `{}` or `{reproduce_run_id}`. Show the `REPRODUCED`/`NOT_REPRODUCED` result. |
| GET | `…/{eid}/runs/{rid}` | `forensic.read` | `observations[]` with `kind`, `outcome`, `value`, `interval_ms`, `clock_source` and `basis: TOOL_OBSERVATION`. |
| POST | `…/{eid}/findings` | `forensic.prepare` + assigned | `{statement, uncertainty, supporting_refs[], interval_ms?, supersedes?}`. The response has `basis: EXAMINER_ASSERTION`, `support_status: DECLARED`, `verification: NOT_VERIFIED…`. |
| POST | `…/{eid}/derived?parents=…&transformation=&tool_name=&tool_version=&purpose=&media_type=` | `forensic.prepare` + assigned | Raw-bytes upload (reuse the F03 XHR upload with progress); ≤16 MiB. |
| GET | `/api/v1/forensics/derived/{did}/content` | `forensic.read` + boundary | Reuse `saveVerified` with `X-Content-SHA256`. Download only, never rendered. Show the checksum-agreement wording, not an authenticity claim. |
| GET | `…/{eid}/timeline` | `forensic.timeline_read` | Preview `veritrace.forensic-timeline/v1`. Label it as a computed preview. |
| POST | `…/{eid}/timeline` | `forensic.adjudicate` + assigned | Publish a revision; show `content_sha256`. |
| GET | `…/{eid}/export` | `forensic.read` | `veritrace.forensic-examination-export/v1` + `export_sha256` (RFC 8785 JCS). Offer it as a JSON download; state that it contains no original bytes. |
| GET | `…/{eid}/history` | `forensic.read` | Audit entries for the examination, rendered with the F03 audit table. |

**Display rules (MEC05 handoff, mandatory):**

- Findings are examiner assertions (`DECLARED`, `NOT_VERIFIED…`) and must never use the verified tone.
- `COMPLETED` or `FAILED` reads as "pending independent review" until the examination is `REVIEWED`.
- The reviewer must not be an examiner; show the server's denial.
- Examinations are not incident cases: never place them under DASH-05 and never set `category: 'CASE'`.

### 2.2 Provenance (IF-12; CAP-10-01, CAP-10-02) — 7 routes → DASH-03

| Method | Path | Operation | Frontend binding |
|---|---|---|---|
| GET | `/api/v1/provenance/lookup?type=EVIDENCE\|DERIVED\|CUSTODY_ACTION\|ACTIVITY\|AGENT&key=` | `provenance.read` | Resolve the evidence id to a node id (replaces the F03 integrity-lineage chooser). |
| GET | `/api/v1/provenance/nodes/{nid}/graph` | `provenance.read` | `veritrace.provenance-projection/v1`. Send explicit `direction`, `edge_types`, `max_depth`, `max_nodes`, `max_fanout`. Client defaults: depth 6, nodes 500, fan-out 50; never above the server caps (64, 5,000, 500). |
| POST | `/api/v1/provenance/edges` | `provenance.append` | `{edge_type, source_node_id, target_node_id, …}`. `201` disposition; `200` `DUPLICATE`; `422` shows the Engine G `reason` and `witness`. Do not offer `custody_successor` (a `400`: appended only by M11). |
| POST | `/api/v1/provenance/edges/{edge}/disputes` | `provenance.append` | `{reason}` → conflict. |
| GET | `/api/v1/provenance/conflicts[?ref=edge:<id>]` | `provenance.read` | Conflict list with review status. |
| POST | `/api/v1/provenance/conflicts/{cid}/reviews` | `provenance.append` | `{decision, reason}`. Show the server's refusal when the raiser tries to resolve their own conflict. |
| GET | `/api/v1/provenance/consistency` | `provenance.read` | Engine G snapshot check: `status`, `violations`, `incomplete_provenance`. |

**Rendering:**

- Reuse the A02 `GraphCanvas` (Cytoscape). It is already CSP-clean (F03-FIND-01).
- Keep the graph to the server-returned nodes and edges. Infer no edge, and never link two artifacts because they share a digest.
- Edge styling follows `support_status`; `CONFLICTED` is visible, not hidden.
- `completeness: PARTIAL` reads "partial — not proof of absence". Show each `truncated[]` reason (`DEPTH`, `FANOUT`, `NODE_BUDGET`, `WITHHELD`, `CROSS_SCOPE_HOP`, `HYDRATION_BOUND`).
- Show `unavailable[]` and `open_decisions` verbatim, and display `projection_sha256`.
- Provide a table alternative of nodes and edges for accessibility.
- There is no list-projections route: show "unavailable — no list route", not "empty".

### 2.3 Custody (IF-13; CAP-11-01) — 8 routes → DASH-04 (and the custody part of DASH-12)

| Method | Path | Operation | Frontend binding |
|---|---|---|---|
| POST | `/api/v1/evidence/{id}/custody` | `custody.request` | `{kind, reason, expected_predecessor_id?, recipient?, storage_location?, corrects_action_id?}` + `Idempotency-Key`. Validate kind-specific fields client-side: `TRANSFER`/`EXAMINATION_HANDOVER`/`RETURN` need a recipient, `STORAGE_ASSIGNMENT` needs a location, `CORRECTION` needs a `DISPUTED` target. Always send `expected_predecessor_id = head.action_id`. |
| GET | `/api/v1/evidence/{id}/custody` | `custody.read` | `veritrace.custody-timeline/v1`, shape below. |
| GET | `/api/v1/custody/actions` | `custody.read` | Open actions (`PROPOSED`, `AUTHORIZED`). This is not a per-evidence summary: label it "open actions", with partial coverage until a summary route exists. |
| GET | `/api/v1/custody/actions/{aid}` | `custody.read` | Action with approval. |
| POST | `…/{aid}/decision` | `custody.approve` | `{decision: APPROVED\|DENIED, reason, valid_until?}`. A `403` for the requester or recipient is separation of duties; show it as such. |
| POST | `…/{aid}/record` | `custody.request` + named executor | `RECORDED`, or `409` leaving the action `DISPUTED` or held. Show the resulting state and never retry. |
| POST | `…/{aid}/decline` | `custody.request` + named recipient | `{reason}` → `DISPUTED`. |
| POST | `…/{aid}/challenge` | `custody.approve`, non-party | `{reason, supporting_refs?}` → `DISPUTED`. Recorded facts and the head stay. |

**Custody timeline contract**, from the published sample `custody_timeline.json`. Decode exactly these fields, with `schema === "veritrace.custody-timeline/v1"`:

- `evidence_id`, `evidence_sha256`
- `head` `{action_id, revision, holder, storage_location, closed}`
- `status` (`NOT_ESTABLISHED` | `CONSISTENT` | `DISPUTED` | …)
- `recorded_chain[]`
- `holders[]` `{action_id, kind, state, holder_after, recorded_at, recorded_by{principal_id, username}}`
- `actions[]` `{action_id, evidence_id, evidence_version, evidence_sha256, kind, state, predecessor_id, corrects_action_id, requested_by, recipient, storage_location, reason, request_sha256, proposed_at, approval{decision, approver, reason, valid_until, decided_at, intent_sha256}|null, recorded_by, recorded_at, disputed_at, dispute_conflict_id, correlation_id}`
- `disputed_actions[]`, `conflicts[]`
- `assurance` `{custody, integrity, receipt_attestation, record_signature}`
- `api_version: "mec05.v1"`

**Custody display rules (mandatory):**

1. Pass `actions[].kind` through unchanged: `ESTABLISH`, `TRANSFER`, `EXAMINATION_HANDOVER`, `RETURN`, `STORAGE_ASSIGNMENT`, `CLOSE` or `CORRECTION`. Never map them to the prototype's `ACQUIRED`, `TRANSFER_RECEIPT` or similar.
2. Every record is labelled **UNSIGNED (PD-04)**: signature `{outcome: 'UNSIGNED', keyRef: null}`.
3. Receipt attestation is **BLOCKED (PD-02)**: `receipt = 'UNKNOWN'`, `receiptRef = null`. Never display it as complete.
4. Show the `assurance` strings verbatim.
5. `DISPUTED` actions and conflicts are shown, not hidden or styled as errors.
6. Custody verification is **INCONCLUSIVE at best**. The `custody-check` (`veritrace-lab.custody-check-report/v1`; published sample: `disposition: INCONCLUSIVE`, `exit_code: 2`, `verified: false`) never reports VERIFIED. The console must never show a custody check with the verified tone. Show the report's `scope` statement verbatim.
7. The custody timeline is the only source for custody. Do not derive holders from the audit log.

## 3. Placement decision required (AD-F03-01)

No canonical DASH section lists CAP-09-01 or CAP-09-02 (M09 forensics); checked against `src/app/sections.ts` and the canonical generated catalog. MEC05's minimal console projects examinations under DASH-02, and the MEC05 handoff forbids presenting them as incident cases (DASH-05). F03 will not add a 17th section, because that would change the canonical scope.

**Proposal for developer or architecture decision:** present examinations as a sub-view of DASH-02, reached from an evidence item ("Examinations using this evidence") and from a tenant list. Record CAP-09 as a supporting capability of DASH-02 in the inventory, with the decision reference.

## 4. Expected classification after integration (not claimed now)

| Section | Today | After a qualified MEC05 integration (expected, not claimed) | Why not higher |
|---|---|---|---|
| DASH-03 Evidence Provenance | PARTIALLY_INTEGRATED | LIVE_LABORATORY, if CAP-10-01 append and CAP-10-02 projection both pass browser tests | Laboratory and TEST DOUBLE only |
| DASH-04 Chain of Custody | BACKEND_UNAVAILABLE | PARTIALLY_INTEGRATED | CAP-11-02 attestation is BLOCKED by PD-02; records are unsigned (PD-04) |
| DASH-12 Audit | PARTIALLY_INTEGRATED | LIVE_LABORATORY, if the CAP-11-01 custody audit and the server cursor are connected | — |
| DASH-02 Evidence Vault | PARTIALLY_INTEGRATED | PARTIALLY_INTEGRATED | CAP-08-03 retention and holds are blocked by PD-02; encryption at rest is absent |

## 5. Contract tests to add (per the MEC05 master handoff §5)

1. **Decoder tests** against `MEC05_PUBLICATION/MEC05_WORKFLOW/*.json`, copied into `src/live/api/__contract__/` with their source digests recorded. Include negative cases: wrong `api_version`, unknown `kind`, `verified: true` on a custody check (must be rejected or flagged as contradictory), and a missing `assurance`.
2. **Route-parity test** covering `api.py` + `api_forensics.py` (C1).
3. **Browser tests** against a MEC05 laboratory (TEST DOUBLE only, guarded as today):
   - examination create with replay and idempotency conflict;
   - stale-revision `409`;
   - reviewer ≠ examiner denial;
   - finding never shown as verified;
   - derived download with the checksum wording;
   - projection `PARTIAL` with truncation reasons and `CONFLICTED` edges visible;
   - Engine G `422` with the reason;
   - custody establish, approve by a distinct approver, record, transfer, decline, challenge and correction;
   - UNSIGNED and PD-02 labels;
   - custody-check never verified;
   - collection `403` versus resource `404` shown identically;
   - cross-tenant evidence id → not found, for custody and provenance.
4. **Accessibility:** a table alternative for the graph; the timeline as an ordered list with text states.

## 6. Obligations that travel with this integration

- **F04 component contracts:** MEC05 `ForensicService._read_original` must use F04 `_open_regular` (master handoff §37). Integrate against the combined candidate.
- **Open items:** OD-MEC05-05 (open); CC-1 to CC-4 (CC-3 is blocked by PD-02); PD-02; PD-04; F04-DEP-01 (PostgreSQL ≥ 16.16). The UI must not present any of these as resolved.
