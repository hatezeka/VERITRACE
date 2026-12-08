# F03 backend requirements

Package F03 (P33 Frontend) · 2026-12-08 · Baseline MEC04.02 `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21`)

F03 changed no backend route, migration or authorization catalog. Each item below is a requirement for the owning agent. **Blocking** means a DASH section cannot leave its current classification without it.

| ID | Owner | Blocking | Requirement |
|---|---|---|---|
| BR-F03-01 | Master Engineering | No (DASH-02/09/12 stay partial for scale) | Server-side paging and filtering for `GET /evidence` (fixed `LIMIT 100`), `/registry/intents` (200), `/audit` (200), `/batches` (100), `/packages` (unbounded) and `/users`. Proposed: `?limit=` (1–200), opaque `?cursor=`, `next_cursor` in the response, plus `state`, `subject_type`, `outcome`, `action` filters. Keep RLS and uniform 404. |
| BR-F03-02 | Master Engineering | **Yes** (product deployment of the console) | Serve the F03 build. Patch below: `VERITRACE_WEB_DIR` override, default unchanged. The F03 build runs under the existing CSP unchanged; this was verified in the browser. |
| BR-F03-03 | MEC05 | **Yes** (DASH-03 full, DASH-04, CAP-09) | Publish the MEC05 contracts and integration handoff. The minimum the console needs is listed in the next section. |
| BR-F03-04 | Master Engineering | No | `POST /packages/{id}/verify` returns `report.package.path`, a server filesystem path. Remove it from the response, or replace it with the package id. The console already drops it (F03-FIND-02). |
| BR-F03-05 | F01 / Master Engineering | **Yes** (DASH-01 CAP-21-01, Trust Intelligence) | Engine I projection: per-dimension value, uncertainty, observation availability, limitations and the evidence each dimension rests on. No aggregate score. Failed mandatory integrity or signature dimensions must be explicit, so the UI can refuse to show any favourable result next to them. |
| BR-F03-06 | SOC-CTI.01 | **Yes** (DASH-05/06/07) | Event query (filter, cursor, time range), detections, alerts, incident lifecycle and correlation, and source attribution, severity and uncertainty as separate fields. CTI: indicators and observables, STIX ids, confidence, source, validity window, provenance, revocation, and BCBCTI submission status with the genuine/simulated kind declared (no genuine submissions are authorized). Indicator values must be returned as data, never as links. |
| BR-F03-07 | Master Engineering | No | Resource-scoped denials on **actions** return the uniform 404, so a user who can read a package but not approve it sees "not found". Consider `403 OPERATION_NOT_GRANTED` when the caller already holds read on that resource (existence is not a secret then). If the uniform 404 is kept deliberately, record the decision; the console then shows the server's message as it does now. |
| BR-F03-08 | F02 | **Yes** (DASH-08) | Inference responses with the model id and version, runtime availability, citations (evidence ids and spans), confidence, abstention, a human-review flag and the input digest. An unavailable runtime returns an explicit status, never an empty success. |
| BR-F03-09 | Codex Local | No (demo only) | Publish the genuine MEC04.02 workflow evidence (intent detail, bindings, `REQUALIFIED_BOUND` record, transaction and block, original observation time) as a hashed bundle, so the console can show it as **recorded genuine evidence** with its original identity. F03 did not have it and fabricated nothing. |
| BR-F03-10 | Codex Local / Master Engineering | No (DASH-16 CAP-24-04) | Backup and restore status: last backup, last verified restore, result. |
| BR-F03-11 | Master Engineering | **Yes** (DASH-14, DASH-15 full) | Organization/tenant metadata, membership, and identity lifecycle (enrol, suspend, revoke) endpoints with separation of duties. |
| BR-F03-12 | Master Engineering | **Yes** (DASH-11 full) | ENT-REPORT API (draft, reviewed, released, withdrawn, superseded) for incident, trust and audit reports. |
| BR-F03-13 | MEC06 / Master Engineering | **Yes** (DASH-13) | Asset registry and time-resolved aliases. Collector enrolment (CAP-05-01). |
| BR-F03-14 | F01 / Master Engineering | No (BROWSER_VERIFIER_COMPATIBILITY) | The A04 browser verifier reads the JSON `veritrace-a04-prototype-package/0` model. Live packages are laboratory v0 ZIPs (`veritrace-package.json`, `manifest/…`, `chain/…`, `merkle/…`, `registry/…`). Decide the P24 package format, then either port the browser verifier to it or record that browser verification stays out of scope. Until then a live package fed to the browser verifier is refused (`MALFORMED`/`UNSUPPORTED_FORMAT`), never verified. Browser-vs-CLI differential agreement is NOT_VERIFIED. |

## BR-F03-02 patch (separately reviewable; not applied by F03)

```diff
--- a/product/src/veritrace/api.py
+++ b/product/src/veritrace/api.py
@@
-WEB_DIR = Path(__file__).resolve().parents[2] / "web"
+import os
+# F03: serve the React console build when provided; default keeps the MEC03 console.
+WEB_DIR = Path(os.environ.get("VERITRACE_WEB_DIR") or Path(__file__).resolve().parents[2] / "web")
```

Deploy with `VERITRACE_WEB_DIR=<repo>/product/frontend/dist`. Starlette `StaticFiles(html=True)` serves `index.html` (live console) at `/` and `fixture.html` at `/fixture.html`. To keep the fixture console out of production, deploy a build without `fixture.html`, or delete that file from the served directory. No other change is needed: the console uses relative `/api/v1` URLs, and the existing CSP, `X-Frame-Options` and `no-store` headers apply.

## Minimum MEC05 contracts the console needs (BR-F03-03)

Values are frontend needs, not a proposed schema. F03 invents no endpoint.

- **Examinations:** id, evidence ids (exact versions), assigned investigator, state (with SM id), runs (tool, version, input digests, output digests, started/completed), derived artifacts (digest and lineage reference), structured findings, each marked **analyst assertion** or **independently verified**, an independent review record (reviewer, decision, time), history and an export reference. Incident linkage, if blocked by P25, must say so explicitly.
- **Provenance graph (Engine G):** bounded traversal request (root, depth, edge types, node budget); response with nodes (`kind`: evidence/source/derived/…, ref, digest), typed directed edges (canonical relationship type, basis, recorded time), conflict markers, missing-information markers and `truncated: true|false` with the budget used. No inferred edges.
- **Custody:** history entries (action, actor, holder before and after, time, record digest, **signed: false** while unsigned), current holder, transfer proposal, handover, independent approval, rejection, dispute, closure and linked corrections, each with the authorization operation that governs it. `custody-check` outcome with `INCONCLUSIVE` preserved verbatim. Receipt attestation status that states the PD-02 block.
- **Authorization:** the 11 new operations named in the server-issued `operations` list, so navigation stays server-derived.

## Status at publication (2026-12-08, against MEC05 `ce489385`)

| ID | Status | Evidence |
|---|---|---|
| BR-F03-01 | **Partly addressed for audit only.** MEC05 adds `action_prefix`, `outcome`, `resource_id`, `before_seq`, `limit` and `next_before_seq` to `GET /audit`. Evidence, intents, batches, packages and users still have fixed windows. | `api.py` diff `b70c1af..ce489385`; `F03_MEC05_INTEGRATION_REQUIREMENTS.md` C2 |
| BR-F03-03 | **Contracts published**; F03 has not integrated them. | `F03_MEC05_INTEGRATION_REQUIREMENTS.md` |
| BR-F03-04 | **Open: backend correction obligation, unchanged in MEC05.** `product/src/veritrace_verify/core.py:604` builds `report["package"] = {"path": str(path), …}` (identical at `b70c1af` and `ce489385`), and `POST /api/v1/packages/{id}/verify` returns that report, exposing the server storage path. Required fix, owned by Master Engineering and not F03: the product API layer (`packages.py` verify path) must replace `report.package.path` with the package id, or remove it, before returning **and** before persisting the run report. The offline CLI may keep a local path. The F03 console drops the field (decoder) and the browser test asserts no `/var/tmp` in the DOM; that is a mitigation, not a fix. | `git grep` at both commits; `schemas.test.ts`; live test "package lifecycle" |
| All others | Unchanged. | — |
