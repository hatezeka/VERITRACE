# MEC04.02 engineering report: genuine Registry representation correction and read-only calibration requalification

| Item | Value |
|---|---|
| Baseline | `6b68684db0eadfe8898c0913a33db2889782dc4d` (product tree `92dfcb99…`) |
| Candidate | `08d656715e6772f99fa12e0f68c663b1799d2b64` (product tree **`dfb7b9c4973a6e4ac2344c5374614d3c76848a21`**) |
| Branch | `claude/hopeful-ramanujan-wxxgeb` |

**Status.** The correction is implemented and regression-tested against the labelled TEST DOUBLE and real
PostgreSQL 16. **Genuine requalification has not occurred:** it needs Codex Local
([handoff](../handoff/MEC04.02_CODEX_LOCAL_HANDOFF.md)). No canonical phase changed, and P22, P23 and P24 are
not accepted.

## 1. Root cause

CODEX.LOCAL.GENUINE.03 produced one genuine calibration TAR. The receipt, event and bytecode were
independently verified. MEC04 nonetheless classified the intent INVALID / REGISTRY_MISMATCH, because both raw
Registry routes returned a quoted JSON string.

The cause is HTTP content negotiation, not the Registry's stored data:

- **Upstream source.** The pinned upstream raw actions (DCAP.Web@341ddd7a, `TARController` and
  `TARReceiptController`) return `Ok(string)`. That is an `ActionResult<string>`, which ASP.NET Core serializes
  through its output formatters:
  - a JSON-first `Accept` header selects the JSON formatter, which yields a quoted, escaped string literal;
  - `text/plain` selects the string formatter, which yields the root raw text.
- **Gateway.** The MEC04 gateway sent `Accept: application/json, text/plain` on every request, including both
  raw routes.
- **Independent verifier.** It sent no `Accept` header and then trimmed outer whitespace.
- **Genuine P04 evidence.** 63 reads made with `Accept: text/plain` returned `text/plain; charset=utf-8` with
  the exact committed bytes.
- **Codex's replay.** The read-only replay with `Accept: text/plain` returned the exact committed bytes.
- **Reproduction.** The defect was reproduced on the 6b68684 product against a double that emulates this
  negotiation. The gateway sent the JSON-first header, received quoted JSON and classified the intent INVALID
  / REGISTRY_MISMATCH (`docs/evidence/MEC04.02/UPGRADE_REHEARSAL/03`).

The Codex Local artifacts are **not available in Cloud**:

- `CODEX.LOCAL.GENUINE.03_ENGINEERING_REPORT.md`
- `CALIBRATION_RESULT.json`
- `MEC04_01_SOURCE_REVIEW.json`
- `SHA256SUMS`

This report therefore states no observation of them beyond the directive's summary. The minimum redacted
information needed to confirm the diagnosis is listed in handoff §4.

## 2. Correction

The full contract change is in the [MEC04.02 contract addendum](MEC04.02_CONTRACT_ADDENDUM.md).

**Gateway** (`registry/transport.py`, `registry/gateway.py`):

- `fetch_raw` sends exactly `Accept: text/plain`.
- It accepts only this response:
  - status 200;
  - media type `text/plain`;
  - `charset` absent or UTF-8;
  - body at most 1 MiB;
  - body valid strict UTF-8, checked for validation only.
- The comparison is `body == payload` on raw bytes. The `root_slice` whitespace strip was removed from the
  raw-route path.
- An unsupported representation becomes the new retryable class `REGISTRY_REPRESENTATION_UNSUPPORTED`, which
  is never INVALID and never VERIFIED.
- Each raw-route observation records the route, `Accept`, status, Content-Type, SHA-256 and byte count.
- Structured endpoints keep JSON negotiation.

**Independent verifier** (`veritrace_verify/mec04.py`, `core.py`):

- The verifier applies the same rules, implemented separately: `Accept: text/plain`, strict representation
  validation and exact bytes.
- Its trimming was removed.
- An unsupported representation is reported as UNAVAILABLE, so the result is INCONCLUSIVE.
- The legacy v0 path also sends `text/plain` and compares exact bytes.

No JSON-unquoting, Unicode normalization, re-serialization or trimming exists on any path. The five
representations stay distinct:

- raw evidence bytes;
- the RFC 8785 canonical payload;
- the Registry lexical root text;
- the HTTP representation;
- the on-chain SHA-256.

## 3. Read-only requalification

The canonical state machine has no transition out of INVALID. Requalification is therefore a separate,
traceable record (migration **0005**, `vt.reg_requalification`), and the original INVALID is never
rewritten.

- **Authority.**
  - Creating a requalification needs `registry.requalify`, which is CAP-12-01 `request` (the custodian):
    `POST /api/v1/registry/intents/{id}/requalifications`.
  - Auditors read it through `registry.read`.
  - Denial is a resource-scoped 404, and other tenants also get 404.
  - A reason of 10 to 2000 characters is mandatory.
- **Integrity.**
  - The intent row is locked while the record is created.
  - A unique partial index allows one RUNNING requalification per intent; stale RUNNING rows are aborted
    after 10 minutes.
  - A trigger makes completed rows immutable, refusing UPDATE and DELETE.
  - The runtime role has column-limited UPDATE only.
  - FORCE RLS is enabled.
  - The audit chain records PENDING, then SUCCESS or FAILED.
- **No redispatch.**
  - The observation runs inside `transport.read_only()`, which refuses every non-GET Registry request before
    it is sent and keeps RPC to the read allow-list.
  - The dispatch path is never called.
  - DISPATCH counts are recorded before and after; a change forces UNRESOLVED.
  - Tests assert that the double's POST, PUT and transaction counts are unchanged and that nothing is queued.
- **Outcome.**
  - `REQUALIFIED_BOUND` requires all of the following:
    - classification `VERIFIED_INTEGRITY`;
    - observed upstream `GENUINE_LAB`;
    - the original intent's upstream kind;
    - agreement with the retained TAR, version, transaction, genesis and receipt.
  - On a double the outcome is `REQUALIFIED_SIMULATED`.
  - Otherwise the outcome is `REFERENCE_CONFLICT`, `STILL_INVALID` or `UNRESOLVED`.
  - The intent view adds `requalifications` and a `disposition` such as
    `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED`.
- **Independent confirmation.**
  - `veritrace registry export-commitment` (read-only, RLS-scoped) writes the exact payload, the retained
    write response and the intent identity.
  - `veritrace_verify verify-commitment` re-derives every external check without trusting the gateway.
  - Exact-byte agreement alone is not reported as VERIFIED. Every mandatory check must hold.

## 4. Regression

All runs were made from one clean clone at `08d6567` against the TEST DOUBLE
([results](MEC04.02_REGRESSION_RESULTS.json)):

| Gate | Result | Exit |
|---|---|---|
| pytest | **315/315**: all 244 baseline tests pass; 71 new | 0 |
| `lab-up fresh` | migrations `[1, 2, 3, 4, 5]` | 0 |
| E2E | **42/42**: the 40 original steps plus 13g and 13h | 0 |
| UI | **20/20** | 0 |
| Recovery | **14/14** | 0 |
| Single-TAR E2E | **35/35**; 1 intent, 1 POST | 0 |
| `--require-genuine` guard | refuses the double | 3 |
| `audit verify --tenant lab-alpha` | valid | 0 |
| Keccak qualification | 92/92 | 0 |
| 23 MEC04 negative cases | all mapped tests pass | — |

**Changed existing test (no assertion removed).** The MEC04 → 0004 upgrade test now limits discovery to
migrations up to 4, so its exact `== [4]` assertions still hold. 0005 has its own test.

**Changed script.** Two steps were added to the `--registry-control` section of `e2e_workflow.py`. The
35-step run without control is unchanged.

**In-place rehearsal** (TEST DOUBLE, `VERITRACE_BATCH_ANCHORING=false`, one upstream process throughout):

1. A calibration on the 6b68684 product ended INVALID / REGISTRY_MISMATCH.
2. Only the API was stopped.
3. `db migrate` applied `[5]`.
4. Trust was re-exported and the API restarted on the candidate.
5. The requalification calls returned:
   - auditor: 404;
   - other-tenant custodian: 404;
   - custodian: 201, `REQUALIFIED_SIMULATED`, dispatches 1 → 1, 0 double writes, raw routes read as
     `text/plain`.
6. The intent was still INVALID.
7. `verify-commitment` returned VERIFIED_SIMULATED (exit 4) under the simulated-anchor profile and INCONCLUSIVE
   (exit 2) under the anchored profile.
8. One workflow TAR was then VERIFIED. Total writes: 2 POST and 2 transactions. The upstream PID was
   unchanged.

A first rehearsal attempt was discarded and kept as evidence: it ran with batch anchoring enabled, and the
6b68684 worker added a MERKLE_BATCH TAR.

**Failures corrected during the session:**

1. One existing upgrade test failed after 0005 was added. Its discovery was scoped, as above.
2. Three new-test expectations were corrected against the double and the lab `pg_hba`.
3. The rehearsal was repeated with batch anchoring disabled.
4. A `lab-up` invocation was killed by its own `pkill` pattern; it was re-run.

## 5. Security and scope review

- **Migrations.** 0001–0004 are byte-identical to 6b68684 (git blob and SHA-256 checks; a test pins the
  hashes). 0005 is forward-only. It grants:
  - SELECT and INSERT;
  - UPDATE on six outcome columns only;
  - no DELETE or TRUNCATE;
  - no EXECUTE to PUBLIC on the guard function.

  The runtime role is neither superuser nor BYPASSRLS.
- **Preserved controls:**
  - DEF-PUB-01 (the admin lookup works);
  - SEC-MEC03-01 (no PUBLIC execute on definer functions);
  - PUB-01;
  - tenant-scoped key trust and key-state validation;
  - the five external-verification controls (network identity, event, receipt, confirmation, Registry
    cross-check);
  - simulated-versus-genuine separation.

  `VERITRACE_BATCH_ANCHORING=false` stays required for the genuine run.
- **Secrets.** The scan found no lab secrets, credentials, tokens, key seeds or private keys in the evidence
  or changed files. The only matches were role names. No upstream bytecode is vendored. Generated packages are
  excluded and hashed.
- **Changed files.** All are product gateway, verifier, CLI, API, permissions, migration 0005, the TEST
  DOUBLE, the E2E script and tests, plus these documents. Nothing outside VERITRACE `product/` and `docs/` was
  touched. Unchanged:
  - `main` and `feature/veritrace-v0-foundation`;
  - F01, the mathematics, AI and frontend references;
  - the canonical architecture, Windows infrastructure and the block-29 lab.

## 6. Acceptance

[MEC04.02_ACCEPTANCE_MATRIX.json](MEC04.02_ACCEPTANCE_MATRIX.json): **18 PASS, 0 PARTIAL, 0 FAIL,
2 BLOCKED, 1 NOT_VERIFIED.**

- **NOT_VERIFIED:** genuine requalification and the independent genuine VERIFIED result.
- **BLOCKED:**
  - changing the canonical terminal disposition, which needs approval;
  - key validity periods (PD-04).

## 7. Remaining

- Codex Local runs the in-place procedure: migrate `[4, 5]`, requalify, `verify-commitment`, then the single
  workflow TAR.
- The developer approves or rejects the `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED` disposition.
- The console does not yet render requalification records; they are available through the API.
- Unchanged open items:
  - PD-04;
  - producer key-state check at signing;
  - duplicated Keccak (qualified);
  - laboratory-only confirmation policy;
  - creation-only scope;
  - D-REG-01, 02 and 03 contained, not fixed.
