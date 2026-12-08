# F03.01 backend requirements and coordination with Master Engineering

Date: 2026-12-08. Backend under test: MEC05 `ce489385145c542d5632a876d0c9be9d9988379d` (product tree `8e0b1d30…`), isolated laboratory with the labelled TEST DOUBLE.

No shared backend file or migration was modified. Each item below is a request to its owner. None is presented as resolved in the UI.

## 1. Coordination item: server file path in verification responses (BR-F03-04, still open)

| Field | Value |
|---|---|
| Observed | `POST /api/v1/packages/{id}/verify` returns `report.package.path`, an absolute server filesystem path. |
| Evidence | `evidence/br-f03-04-observation.json`: MEC05 lab, custodian, HTTP 200, keys `path` and `sha256`, path absolute (only the first segment is recorded). |
| Source | `product/src/veritrace_verify/core.py:604` on MEC05: `"package": {"path": str(path), "sha256": …}`. |
| Frontend status | Mitigated, **not fixed**. The F03 decoder does not declare `package.path`, so the value never reaches the DOM. The server still sends the path to every caller of the route. |
| Requested change (owner: Master Engineering, with the verifier owner) | The product API should replace `package.path` with a non-revealing reference before returning a producer-hosted run, such as `{"sha256": …, "package_id": …}`. If the standalone CLI needs to keep `path` for local use, keep it there and strip it only in the API projection (`packages.py`, where the run is persisted and returned). Add an HTTP test that asserts no response under `/api/v1/packages` contains an absolute path. |
| Acceptance | The F03.01 decoder keeps dropping the field after the fix. A frontend test would then assert the field's absence on the wire, which needs the backend change first. |

## 2. New requirements found by the MEC05 integration

| ID | Owner | Requirement | Why it matters | Blocks |
|---|---|---|---|---|
| BR-F0301-01 | MEC05 / F01 (Engine G) | Provide a time-scope filter and a snapshot or checkpoint token on `GET /provenance/nodes/{nid}/graph`, so that an authorized caller can continue a PARTIAL projection against the same snapshot. | CAP-10-02 requires "time and edge/policy scope… page/checkpoint budget" and "authorized continuation against the same snapshot". | DASH-03 LIVE |
| BR-F0301-02 | MEC05 | Provide a list-projections route, or record a decision that projections are computed per start node only. | The console shows "unavailable — no list route". | DASH-03 completeness |
| BR-F0301-03 | MEC05 | Add an evidence-id filter on `GET /forensics/examinations`. | "Examinations using this evidence" checks at most 25 examination details in the browser and says when the result is partial. | DASH-02 efficiency |
| BR-F0301-04 | MEC05 | Add a per-evidence custody summary route. `GET /custody/actions` lists open actions only. | The open-actions view is labelled partial. | DASH-04 overview |
| BR-F0301-05 | Master Engineering | Add purpose and policy-version fields to audit entries. | CAP-23-01 requires "who, what, purpose, result, policy, version and correlation". | DASH-12 LIVE |
| BR-F0301-06 | MEC05 | Return an explicit reason for a refused last-examiner revoke. It returns `409 CONFLICT` today, which looks like a concurrency conflict. | The console shows the server message under a neutral "conflicting request" title, not "changed by someone else". | Usability |
| BR-F0301-T1 | Developer / Master Engineering | On a workstation with authorized npm access, add ESLint (`eslint`, `typescript-eslint`, `eslint-plugin-react-hooks`) to `devDependencies` and commit the regenerated `package-lock.json`. | `package.json` declares no linter, so the standard ESLint step cannot run anywhere until this is done. | Standard LINT |

## 3. Observations, not defects

- **NOT_FOUND audit outcome.** The schema, the server filter and the console accept `NOT_FOUND`, but the MEC05 laboratory records no `NOT_FOUND` entries. Refused resource lookups are not audited. The console rendering is covered by a unit test only.
- **Reviewer separation.** No laboratory role holds both `forensic.prepare` and `forensic.review`, so "the reviewer must not be an examiner" is enforced by the role grants before the service rule applies. In the browser test, the examiner gets no REVIEWED option and the API returns 404. A custodian who is not an examiner can review.
- **Raiser cannot resolve.** The refusal returns `409 CONFLICT` with the message "…cannot resolve it (separation of duties)". The console shows the message.

## 4. Requirements carried from F03, status after F03.01

| ID | Status |
|---|---|
| BR-F03-01 | Closed for audit (server filters and cursor, C2). Evidence list pagination is still open. |
| BR-F03-03 | Closed: MEC05 contracts are published and integrated. |
| BR-F03-04 | Open (§1). |
| BR-F03-05, 06, 08, 11, 12, 13 | Unchanged: Engine I trust projection, SOC/CTI, served F02 routes, incident management (P25), assets and organizations. F02 publishes only a library projection contract. Its decoder is prepared (`src/live/api/f02.ts`) and is not bound to any route. |
| PD-02, PD-04, OD-MEC05-05, CC-1…CC-4, F04-DEP-01 | Open. The UI labels every one of them and presents none as resolved. |
