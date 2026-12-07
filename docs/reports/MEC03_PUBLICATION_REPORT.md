# MEC03.PUBLICATION report

**Date:** 7 December 2026 (CET) · **Scope:** publication verification of the MEC03 product checkpoint and the genuine-runtime handoff. The product was not regenerated and no global audit was repeated. All tests were run by the implementation owner; none is independent acceptance.

> **Boundary.** Every Registry and chain outcome so far comes from the labelled TEST DOUBLE `product/lab/registry_double.py`. MEC03 §18 steps 1, 6 and 7 have **not** passed against genuine Compellio or blockchain services.

## MEC03_PUBLICATION_STATUS
Reviewed and published as planned once all checks passed. Review found one material false-success presentation (**PUB-01**), corrected in `0eb8b65` with 9 regression tests before publication. The push result is recorded in the session's final message and verified against `git ls-remote`.

## PUBLISHED_BRANCH
`claude/hopeful-ramanujan-wxxgeb` only. No other ref was pushed.

## PUBLISHED_COMMIT_SHA
The commit that contains this report, on top of `0eb8b65`. Its full SHA is stated in the session's final message and verified against the remote after a non-force push.

## PUBLISHED_COMMIT_INVENTORY
Linear on top of the previously verified remote head `c5cab7541f6cc69d30c99e5fc181e682c8c94d53`:

| Commit | Content |
|---|---|
| `fbdb02c52bfb8355c61256fccda2ba47a03771fb` | Product foundation and first end-to-end workflow |
| `1a1d7f3468f62cb33215bc6e6366ab43608f7100` | Integration tests; SEC-MEC03-01 fix |
| `925d13ff570c342718cbf8c8acec7f16404878ad` | Console, lab bring-up, browser walkthrough |
| `94571eedb075fb0d049d1f9a3f3ef10c3849f98b` | Governance exception, provenance, coverage, runbook, recovery demo |
| `9afa8a1fae026f636e12a6fdba482db5bb2a103c` | MEC03 evidence campaign and report |
| `0eb8b656724b10df7af573ae8a16b76353ec4261` | PUB-01 test-double boundary correction (migration 0002) |
| *(this commit)* | Publication evidence, substitution register, handoff, this report |

Nothing was squashed or rewritten.

## PRODUCT_SOURCE_TREE_STATUS
`product/` is preserved; there are no product changes after `0eb8b65`.

| Point | Lines (excluding vendored vectors and oracles) |
|---|---|
| At `9afa8a1` (as reported) | 8,505 |
| At `0eb8b65` | 8,798; the +293 lines are PUB-01: migration 0002, gateway, verifier, console, scripts and 9 tests |

## DATABASE_IMPLEMENTATION_STATUS
- **Sequence:** one linear chain, `0001_foundation` then `0002_upstream_kind` (forward-only). Drift detection was shown refusing an edited migration.
- **Entities:** 19 of 52 canonical entities. 16 are fully table-backed; 3 are partial: ENT-KEYREF (lab keys), ENT-VAULT (a storage reference, no table) and ENT-HEALTH (live views, not persisted). The other 33 are deferred.
- **Access control:** FORCE RLS on all tenant tables. The runtime role cannot change immutable columns, delete, run DDL, or call admin functions (42501). Audit is append-only even for the owner role.
- **Intake atomicity:** intake, evidence and outbox are written in one transaction.
- **SEC-MEC03-01:** preserved. The historical failure and its correction are in `1a1d7f3`, and `test_definer_functions_are_not_public` is still present and passing.

## AUTHENTICATION_AND_AUTHORIZATION_STATUS
Laboratory profile only, **not approved for production**:
- scrypt password hashing; hashed bearer sessions with expiry and revocation; suspension invalidates live sessions; uniform 401 responses; login throttling;
- server-side authorization derived from the canonical matrix snapshot (sha256 `42fa308a…`, drift test);
- separation of duties enforced in code, by a database CHECK constraint, and by the matrix.

## TENANT_ISOLATION_STATUS
Cross-tenant reads return 404 over the API and are invisible through RLS. Cross-tenant writes are rejected by WITH CHECK (42501). An unset tenant context shows nothing. Verified at clean checkout `0eb8b65` in `tests/test_security_db.py` and E2E steps T1 and T2.

## AUTOMATED_REGRESSION_RESULTS
Focused clean-checkout regression of `0eb8b65` (fresh `git clone`, fresh lab); evidence in [`docs/evidence/MEC03_PUBLICATION`](../evidence/MEC03_PUBLICATION):

| Inventory | Result | Exit | Overlap |
|---|---|---|---|
| pytest (`01_pytest_junit.xml`) | **153 passed**, 0 failed, 0 skipped | 0 | Includes the 111 engine tests (subset, not additive) and 42 product tests (6 HTTP, 6 DB security, 21 workflow, 9 PUB-01) |
| Engine tests | 111 passed | 0 | Subset of 153 |
| E2E (`03_e2e_console.txt`) | **31/31** | 0 | Was 29 at MEC03: step 10 became 10a, 10b and 10c. Includes 7 login records. Functionally overlaps pytest HTTP tests; separate inventory. |
| Verifier checks | 21 per package | — | Sub-checks within E2E steps 10a/10b, not separate tests |
| `--require-genuine` guard | Refused the test double | **3** (expected) | — |
| Browser walkthrough (`05_ui_console.txt`) | **15/15** | 0 | Separate inventory |
| Recovery (`06_recovery_console.txt`) | **14/14** | 0 | Includes 4 login records |

Totals must not be summed across rows. Historical MEC03 results (144, 29, 15, 14, 21) are preserved unchanged in `docs/evidence/MEC03`.

**Initial run note:** the first post-fix run showed 39 *skipped* tests because the lab PostgreSQL had stopped while the session was idle. They were recorded as skipped, not passed, and the suite was re-run after restarting the cluster.

**Unavailable in this workspace:** genuine Registry and Anvil, Windows, `hypothesis` (the upstream engine suite of 589 tests was not re-run), and pip-audit or npm audit.

## TEST_DOUBLE_BOUNDARY_STATUS
**Finding PUB-01 (material, corrected in `0eb8b65`).** At `9afa8a1`, against the double:
- the verifier returned `VERIFIED`/exit 0;
- the evidence record showed `CONFIRMED_COMMITMENT`;
- packages stated `INDEPENDENTLY_VERIFIED_ON_CHAIN`;
- trust files could not declare a network simulated.

**Now:**
- `VERITRACE_UPSTREAM_KIND` is mandatory with a Registry.
- The test double yields `SIMULATED_COMMITMENT_TEST_DOUBLE`, reason `VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED`, and `genuine_anchor=false` in the application, the API, packages and the console.
- A self-identified double behind a `GENUINE_LAB` declaration is classified `UPSTREAM_IDENTITY_CONFLICT` (never VERIFIED), and readiness reports the same conflict.
- Rows created before 0002 show as `UNDECLARED_UPSTREAM_NOT_CONFIRMED`.
- The verifier requires `kind: GENUINE` to anchor. A `TEST_DOUBLE` or undeclared network gives INCONCLUSIVE/2. The opt-in `simulated-anchor` profile gives `VERIFIED_SIMULATED`/4 with `genuine_anchoring: false`. A double declared `GENUINE` gives FAILED/1 (UNTRUSTED).

Historical evidence is kept byte-for-byte, with `HISTORICAL_NOTICE.md`.

**Residual (cosmetic):** the console's ENT-EXT_BIND row shows a green `VERIFIED` status badge without repeating the upstream kind. The intent header directly above it states TEST_DOUBLE / "Genuine anchor: no".

## GENUINE_COMPELLIO_STATUS
**Not exercised.** No genuine Registry `341ddd7a` call has been made by the product. Closure path: [handoff](../handoff/MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md).

## GENUINE_CHAIN_VERIFICATION_STATUS
**Not exercised against a genuine chain.** The gateway and verifier logic is implemented and tested only against the double.

## REGISTRY_EVENT_BINDING_GAPS
A unique matching checksum does **not** prove every required version and transaction property. Requirements for the next genuine run:

| Requirement | Current state (gateway / verifier) | Required next |
|---|---|---|
| Successful transaction receipt | **Missing.** The Registry exposes no tx hash, and neither component fetches receipts. | Scan blocks from the pre-dispatch head to the observation block for the contract creation (create) or `push(bytes32)` (update) to the TAR address. Require receipt `status=0x1`; record tx hash, block hash and gas. |
| Update-event binding | **Missing.** No `eth_getLogs`. | Read and decode the contract's version-added event (topic from the pinned ABI) and bind checksum, index and tx. P04.01/P04.02 evidence shows the lab harness already did this with `eventIndex`. |
| Chain and genesis identity | **Partial:** chain ID only. An Anvil reset under the same chain ID is undetected. | Pin the genesis block hash in config and trust; compare on every read. |
| Contract identity | **Partial:** pinned runtime-code SHA-256 only. | Also bind the creation tx (deployer equals the Registry signer, creation input equals the pinned creation bytecode plus constructor checksum, as in P04.01). |
| Registry record identity | **Partial:** TAR ID from the POST envelope; receipt ID not checked. | Cross-check REG09/REG05 receipt routes against TAR ID, version and raw bytes. |
| Version identity | **Partial:** raw-route bytes compared; index bound by uniqueness plus the `version-1` candidate; history read up to 64 versions. | Bind the version to the event index and tx. Fail closed above the bound. |
| Repeated-checksum ambiguity | **Implemented within one contract:** repeats give INDETERMINATE. | Also check across a writer's contracts (the intent marker makes payloads unique, but verify it). |
| Canonical block confirmation | **Partial:** `min_confirmations` defaults to 0; reads pinned to one block; no reorg recheck. The verifier reads `latest` and ignores the producer's block. | A network confirmation policy; recheck the block hash at the reference height; compare with the producer's observed block. |
| Independent readback | Gateway: raw-route readback implemented. Verifier: optional (NOT_APPLICABLE when unconfigured). | Make Registry readback required under the genuine anchoring profile. |

Genuine integration is **not** validated.

## CRYPTOGRAPHIC_INTEGRATION_STATUS
- **Integrated:** engines A, B, D, E and F (vendored byte-identical, except a documented import fallback in `jcs.py`).
- **Engine C:** vendored but unused. The product uses the P04.03L Registry commitment rules (`registry/commitment.py`). **No differential evidence of equivalence**; the two encode different contracts (Engine C returns CONTRACT_UNRESOLVED without an approved representation).
- **Engine K:** not integrated. `veritrace_verify` is an alternative implementation. **No differential evidence of equivalence.**
- **Engine J:** **not integrated.** Batching is a fixed 5-second delay with a 256-leaf bound. That is not adaptive Merkle batching, so IN-05 is only partial.
- **Engines G, H and I:** not integrated. The mathematics branch was not modified.

**Package F01 integration requirements** (interpreted as the next mathematical-engine integration package):
1. Vendor C02 (G, H) and C03 (I, J, K) byte-identically from `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb`, with a provenance and hash table.
2. Install `hypothesis` and re-run the upstream suites (589 tests plus the C02 and C03 suites) in the product environment.
3. Build a differential harness: Engine K against `veritrace_verify` on shared packages (an outcome-mapping table with justified differences), and Engine C against the P04.03L rules on the P04.01 and P04.03L recorded vectors.
4. Put Engine J behind the `SEAL_BATCH` worker, with policy parameters labelled EXPERIMENTAL (PD-08). Deadline and admission attributes go in a new forward migration.
5. Use G and H for SM-06 missing-evidence assessment (needs ENT-STREAM, ENT-EPOCH, ENT-OBSERVATION and ENT-GAP).
6. Feed Engine I into ENT-TRUST and ENT-RISK and DASH-01, with UNKNOWN, MISSING and CONFLICTING kept distinct.
7. Acceptance: all product regressions green; no edits on the mathematics branch.

## STATE_MACHINE_COUNT_RECONCILIATION
Reconciled from code: **7 of 15 partially implemented, 0 complete, 8 not started** (SM-06 to SM-12 and SM-15). The MEC03 report's "8/15" was an arithmetic error; the seven identifiers it listed were correct.

| State machine | States actually assigned in code | Not assigned |
|---|---|---|
| SM-01 | Intake DURABLE→PUBLISHED or QUARANTINED; evidence DURABLE→PUBLISHED (sealing and publishing in one transaction) | RECEIVED and STAGED (file-level only), separate SEALED, persisted REJECTED |
| SM-02 | CREATED→COMPLETED, FAILED or ABORTED | LOCAL_CHECKED, EXTERNAL_PENDING |
| SM-03 | SEALED→QUEUED→ANCHORED | OPEN, HELD, BLOCKED, REJECTED |
| SM-04 | All 9 states | Guarded resume transitions; BCBCTI shared-writer coordination |
| SM-05 | OBSERVING, INDETERMINATE, MANUAL_REVIEW, RESOLVED_MATCHED_EFFECT, RESOLVED_INVALID_EFFECT | RESOLVED_NO_EFFECT (by design, since non-execution is unprovable), OPEN |
| SM-13 | APPROVAL_PENDING→APPROVED→RELEASED | DRAFT persisted, RECEIPT_RECORDED, EXPIRED, REVOKED, SUPERSEDED, WITHHELD |
| SM-14 | All except CANCELLED | CANCELLED |

**Other counts confirmed:**
- Entities: 19/52.
- Console: 6/16 live (DASH-02, 09, 10, 12, 15, 16), 3/16 partial (01, 03, 11), 7/16 not connected (04, 05, 06, 07, 08, 13, 14).
- Behaviour split: internal behaviour (DB, auth, intake, sealing, packages, audit) is live and genuine; external Registry and chain behaviour is simulated.

## FRONTEND_INTEGRATION_STATUS
The build-free laboratory console (DEV-MEC03-6) is live against the real API, with PUB-01 presentation and a 15/15 browser walkthrough. **The React production integration (Package A) is missing.**

## ARCHITECTURE_SUBSTITUTION_REGISTER_STATUS
DEV-MEC03-1 to DEV-MEC03-6 are preserved and documented with exact differences and migration paths in [MEC03_ARCHITECTURE_SUBSTITUTION_REGISTER.md](../governance/MEC03_ARCHITECTURE_SUBSTITUTION_REGISTER.md). All are **temporary, not approved as permanent**. Alembic must adopt the existing ledger (versions 1 and 2) as a stamped baseline, so no competing sequence is created.

## SECURITY_FINDINGS
- **SEC-MEC03-01 (High):** fixed, regression test present.
- **PUB-01 (material false-success presentation):** fixed, 9 regression tests.
- **Open (no claim of zero critical defects):**
  - encryption at rest absent;
  - TLS absent (loopback only);
  - laboratory key policy (PD-04);
  - the database owner role can lift RLS or triggers on tables it owns;
  - the in-tree PostgreSQL client has not had an independent review;
  - dependency audit incomplete (no network);
  - no hash-pinned lock;
  - native Windows incompatibilities (handoff §1);
  - `main` and `feature/veritrace-v0-foundation` have **no GitHub branch protection** (`protected: false`), so preservation relies on process; enabling protection is recommended;
  - upstream D-REG-01 to D-REG-09 and D-CTI-01 to D-CTI-04 remain unresolved upstream.

## SECRET_SCAN_STATUS
**Pass.** Scanned 672 blobs reachable from `c5cab75..0eb8b65` plus the new evidence: 780 objects including every ZIP member. Checked against the actual laboratory secret values (2 database passwords, 12 principal passwords, 27 Ed25519 seeds in hex, base64 and base64url) and against patterns for tokens, private keys, `PASSWORD=` and bearer strings.
- **Lab secret values found:** 0.
- **Pattern hits:** 8, all false positives: the deliberately wrong `"x" * 12` passwords in `tests/test_http.py` and the shell variable `$owner_pw` in `lab-postgres.sh`.
- **Test fixtures:** `tests/conftest.py` contains deterministic synthetic passwords for the disposable test database only.
- **Not present:** database dumps, AI holdout material, customer evidence, credential files, key files, `__pycache__`.
- **Screenshots:** 14 PNGs reviewed. They show usernames and role names but no passwords or tokens; the login form is never captured filled in.

## LICENCE_REVIEW_STATUS
- **Vendored third-party vectors:** Cyberphone JCS (Apache-2.0, © 2018 Anders Rundgren), transparency-dev Merkle (Apache-2.0) and Wycheproof Ed25519 (Apache-2.0). Each LICENSE file is kept. 213 vector files verify against `PROVENANCE.json` (upstream commits `32a48195b9`, `29b90f24a0`, `c0cfeee065`).
- **Project code:** Package C engines and oracles are LicenseRef-VERITRACE-Private (project-internal). The Keccak and commitment rules are project-authored.
- **Not bundled:** no fonts, frontend libraries or third-party images.
- **Open item:** upstream NOTICE files were not confirmed, so for redistribution beyond this private repository, check Apache-2.0 §4(d) NOTICE obligations.

## EVIDENCE_MANIFEST_STATUS
`SHA256SUMS` covers every **tracked** evidence file and verifies with `sha256sum -c`:
- `docs/evidence/MEC03`: 33 files. The historical files are unchanged since `9afa8a1`; only `HISTORICAL_NOTICE.md` and the manifests were added.
- `docs/evidence/MEC03_PUBLICATION`: 35 files.

**Finding:** the repository `.gitignore` excludes `*.zip`. The verification packages and tampered copies (4 per directory) were therefore never committed, at MEC03 or now. An earlier draft of these manifests, made during this review, wrongly listed them. To respect the repository policy, they are not force-added. Their digests are recorded in `EXCLUDED_ARTIFACTS.sha256` (for example the MEC03 package `518a410d…`), and the verifier reports and `steps.jsonl` keep the package digests. Re-verifying a package independently means regenerating it with the E2E script, or an explicit developer decision to commit the synthetic packages.

## MISSING_CHECKPOINT_1D140AC_STATUS
**Availability unverified.** `1d140ac` was reported as unpublished work from an earlier session. It is not on the remote (`git ls-remote`) and not in this workspace (`git cat-file`). That does **not** establish that it never existed. Nothing was reset, fabricated or overwritten. If it is recovered independently, it must be reconciled as a separate branch and must not overwrite this publication.

## CODEX_LOCAL_EXECUTION_HANDOFF
[`docs/handoff/MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md`](../handoff/MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md) covers:
- product commit `0eb8b65`, Python 3.12+, PostgreSQL 16, version lock;
- WSL2 mirrored-networking path and Windows limitations;
- database setup, migration, startup, genuine `upstream.env` and identities (chain 31337, Registry `341ddd7a`, expected TAR code `20f41f90…5d29`, 5,727 bytes);
- pinning procedure, `--require-genuine` commands, negative tests, expected artifacts and safe shutdown;
- the disposable-lab rule (no writes to the block-29 lab or original stores).

## REMAINING_COMPETITION_BLOCKERS
1. A genuine Registry and Anvil run (handoff), which needs developer authorization for a new disposable native run and WSL2 intake.
2. Receipt, event and genesis binding (gaps above).
3. Approved maintained libraries and a hash-pinned lock (network access).
4. React frontend integration.
5. Official report, 2-minute video and adoption plan, not yet produced; the limits must be verified against official materials.
6. P04.03L decisions D-1 to D-5 and PD-04.

## CANONICAL_PHASE_STATUS
Unchanged. P02, P03, P04 and P06 NOT_PASSED (P04 NOT_READY); P09 NOT_READY; P10 PENDING; no V1.0 phase entered. No canonical specification file was modified.

## PROTECTED_BRANCH_PRESERVATION
`main` and `feature/veritrace-v0-foundation` both stayed at `28968c9e35f5a7b7231825e94e3bf8bea0950558` before and after (verified with `ls-remote`). No merge, pull request or force push was made.

## NEXT_REQUIRED_ACTION
1. **Developer:** authorize a new disposable native Registry/Anvil run and the WSL2 product intake.
2. **Codex Local:** execute the handoff and commit `docs/evidence/MEC03_GENUINE`.
3. **Next checkpoint** (shortest path, nothing reimplemented):
   1. genuine run;
   2. receipt, event, genesis and confirmation binding in the gateway and verifier, plus required Registry readback;
   3. FastAPI, psycopg and the Alembic baseline stamp, plus a hash-pinned lock;
   4. React production adapter for the 6 live sections;
   5. F01 engine integration with differential harnesses;
   6. D01, D02 and D03 run against the product's API, database and verifier.
