# MEC03 engineering report: first integrated product workflow

**Date:** 7 December 2026 (CET) · **Directive:** MASTER ENGINEERING CONTINUATION 03 · **Track:** A (competition candidate), shared code with Track B
**Tests:** all executed by the implementation owner (this session). They are engineering evidence, **not** independent acceptance.

> **Upstream honesty statement.** The genuine Compellio Registry and Anvil could not run in this workspace (no Docker daemon, no .NET, no package network). Every Registry and chain outcome below comes from the **labelled test double** `product/lab/registry_double.py`. It demonstrates VERITRACE logic, not genuine Compellio behaviour, and it cannot satisfy any genuine-integration criterion. MEC03 §18 steps 1, 6 and 7 against the genuine runtime remain **open**.

## CURRENT_BRANCH
`claude/hopeful-ramanujan-wxxgeb`, checked out from the published checkpoint `c5cab7541f6cc69d30c99e5fc181e682c8c94d53` (verified against `git ls-remote`). The reported unpublished checkpoint `1d140ac` **does not exist** on the remote or in this workspace (`git cat-file` reports "Not a valid object name"). It lived in another session's container and could not be preserved or verified from here. No reset, force-push, merge, PR or change to `main` was made.

## CURRENT_COMMIT
Local checkpoints on top of `c5cab75`: `fbdb02c` (foundation and workflow), `1a1d7f3` (tests and security fix), `925d13f` (console), `94571ee` (governance and runbook; the evidence run used this code), plus the evidence-and-report commit that contains this file. **Not pushed:** publication needs the developer's authorization (AGENTS.md).

## SCOPED_DEVELOPMENT_EXCEPTION_STATUS
Recorded in [MEC03_SCOPED_DEVELOPMENT_EXCEPTION.md](../governance/MEC03_SCOPED_DEVELOPMENT_EXCEPTION.md). No canonical phase status was changed. P02, P03, P04 and P06 stay NOT_PASSED (P04 NOT_READY). P09 and P10 are unchanged. Decisions D-1 to D-5 and PD-04 stay open. Substitutions for unavailable dependencies are recorded as DEV-MEC03-1 to DEV-MEC03-6.

## CANONICAL_ARCHITECTURE_PRESERVATION
`git diff --stat c5cab75 HEAD -- docs AGENTS.md README.md infrastructure` shows one added governance file and no modified canonical specification. All counts (4 versions … 7 release gates) are preserved. ML, NLP and LLM stay distinct roadmap capabilities. All 16 DASH sections are present in the console.

## ACTUAL_PRODUCT_SOURCE_TREE
`product/` holds 8,505 lines (excluding vendored vectors and oracles):

| Path | Lines | Content |
|---|---|---|
| `src/veritrace/` | 4,172 | `config`, `logs`, `errors`, `db/{pgwire,pool,migrate}`, `migrations/0001_foundation.sql`, `identity`, `permissions`, `audit`, `storage`, `keys`, `evidence`, `registry/{commitment,transport,gateway,keccak}`, `packages`, `worker`, `api`, `cli` |
| `src/veritrace_verify/` | 647 | Independent verifier (`core`, `cli`, `keccak`); does not import `veritrace` |
| `src/veritrace_math/` | 1,471 | Package C engines A–F (vendored; only `jcs.py` adapted) plus `_jcs_serializer.py` |
| `web/` | 438 | Laboratory console (16 DASH sections) |
| `scripts/` | 529 | `lab-postgres.sh`, `lab-up.sh`, `e2e_workflow.py`, `recovery_demo.py` |
| `lab/` | 237 | `registry_double.py` (TEST DOUBLE) |
| `tests/` | 1,011 | Engine KATs and differential, DB security, workflow, gateway faults, recovery, HTTP, browser |

## BACKEND_STARTUP_STATUS
`scripts/lab-up.sh fresh --double` returned exit 0 ([log](../evidence/MEC03/00_lab_up.txt)). The readiness payload ([readiness.json](../evidence/MEC03/E2E/readiness.json)) reports: database UP, migrations CURRENT, signing keys PROVISIONED (`LAB_ONLY_NOT_PD04`), JCS backend reported, registry `UP_TEST_DOUBLE` with `genuine_compellio: false`, chain_rpc UP on chain 31337, and contract identity PINNED. The app binds only to 127.0.0.1; configuration validation refuses non-loopback binds and non-loopback dependencies.

## DATABASE_MIGRATION_RESULTS
Migration `0001_foundation` was applied as `veritrace_owner`: `{"applied":[1],"current":true}`. A re-run applies nothing. Drift detection was shown on the stale lab DB after migration 0001 was corrected: `MigrationError: migration drift detected: changed=[1]`. There is one linear sequence; 19 of 52 canonical entities are implemented and 33 are deferred, not redefined ([coverage](../../product/docs/ENTITY_COVERAGE.md)).

## AUTHENTICATION_STATUS
Implemented as the laboratory profile: scrypt (2^15, 8, 1) password hashes; 256-bit opaque bearer tokens stored only as SHA-256; expiry, logout revocation, and immediate invalidation when a principal, membership or tenant is suspended; uniform 401 for wrong password, unknown user and unknown tenant; per-identity lockout (429). Tests: `test_login_resolve_logout_and_revocation`, `test_wrong_password_uniform_and_throttled`, `test_suspension_invalidates_existing_sessions`, `test_expired_session_rejected`, `test_login_failures_are_uniform`, `test_every_product_route_requires_authentication` (13 routes → 401). There is no unauthenticated product API.

## AUTHORIZATION_STATUS
Server-side only. Each operation names a canonical capability and matrix verbs, evaluated against a byte-identical snapshot of `ROLE_CAPABILITY_MATRIX.csv` (sha256 `42fa308a…`); a test detects drift. Observed effects: a custodian cannot submit evidence (403, CAP-06-01 is collector-only); a forensic workstation cannot request commitments; a custodian cannot approve their own package, both because the matrix grants approve only to ACT-ORG-ADMIN and because a separate self-approval check is backed by a database CHECK. Frontend button visibility is a convenience only.

## TENANT_ISOLATION_RESULTS
PostgreSQL FORCE RLS applies to every tenant table; tenant context is set per transaction with `set_config(…, true)`, and an unset context fails closed. Tested as the runtime role: rows from another tenant are invisible, every table is empty without context, and WITH CHECK rejects writes into another tenant (SQLSTATE 42501). Over the API, another tenant's evidence and intents return 404 (E2E T1 and T2) and cross-tenant service calls raise NotVisible. Object paths are tenant-scoped, and storage references are checked against the caller's tenant.

## EVIDENCE_INGESTION_STATUS
Implemented: streamed bounded intake (413 above the bound), exact bytes with no normalization, server-side SHA-256, tenant ownership, read-back-verified content-addressed storage, and an atomic intake + evidence + outbox commit before any receipt (SM-01 `DURABLE`). The replay identity (tenant, source, Idempotency-Key) returns the saved receipt for the same bytes; different bytes produce a QUARANTINED attempt and a 409 while the original is preserved. Hash-chained audit covers every decision.

## CRYPTOGRAPHIC_INTEGRATION_STATUS
- **Integrated:** Engine A (raw SHA-256), Engine B (RFC 8785 manifest; H_M), Engine D (per-epoch chain, C_0 = 0^32), Engine E (RFC 9162 Merkle batches and inclusion proofs) and Engine F (Ed25519 over `VERITRACE/MANIFEST/v1`, self-verified before persisting).
- **Kept separate:** content integrity, metadata integrity, signature validity, signer trust, Registry representation integrity and on-chain commitment are distinct checks in both the gateway and the verifier.
- **Laboratory only:** the checkpoint and package signatures use `VERITRACE-LAB/…/v0` domains, and keys are per purpose. Nothing here satisfies PD-04.
- **Not integrated:** Engine C (`registry.py`) is superseded by the P04.03L commitment rules, which are the evidence-based contract. Engine J's adaptive batching policies are not used; batches use a fixed 5-second delay and a 256-leaf bound. Engine K (C03 offline verifier) is not integrated, because the product verifier is separate code built on engines A, B, D, E and F. Engines G, H and I are also not integrated.
- **Evidence:** 111 engine tests pass in this environment. That covers the Cyberphone JCS vectors, Wycheproof Ed25519, SHA-256 KATs, RFC 9162 inclusion vectors, and the JCS substitute matching the independent Node oracle on 20,000 doubles and 400 structures.

## GENUINE_REGISTRY_GATEWAY_STATUS
- **Implemented:** strict admission (object root, canonical bytes, bounded); a single serialized writer (process lock plus PostgreSQL session advisory lock); intent plus DISPATCHING attempt committed before the network call; NOT_SENT vs UNCERTAIN vs RESPONDED distinguished; exact response bytes retained; HTTP 2xx never treated as commitment; checksum-lookup binding (never `version - 1`); checksum alone never treated as unique identity; contract code pinning; read-only `find` reconciliation by intent marker; bounded observation budget leading to MANUAL_REVIEW; no Registry write route exposed to callers.
- **Genuine runtime: NOT EXERCISED (BLOCKED in this workspace).** Test-double results: ack-without-commit (D-REG-01 analogue) leads to AMBIGUOUS, then MANUAL_REVIEW with the binding DISPUTED, never VERIFIED. A wrong reported checksum gives INVALID (`REGISTRY_MISMATCH`). An unreachable Registry gives BLOCKED with the attempt marked NOT_SENT. A timeout after commit gives UNCERTAIN, then reconciliation, then VERIFIED. An RPC outage leaves the intent SUBMITTED until the RPC returns. Unpinned code gives MANUAL_REVIEW. With no gateway configured, the intent is BLOCKED.

## INDEPENDENT_CHAIN_VERIFICATION_STATUS
Implemented twice and independently: in the gateway, and in the verifier with its own RPC and Keccak copies. The checks are: chain id, block number and hash, contract code SHA-256 against a pinned value, `totalVersions` and every `getChecksum(i)` at a pinned block, unique index and the version candidate. A genuine blockchain commitment has **not** been verified in this session; every on-chain observation is from the test double.

## PERSISTENCE_AND_RECOVERY_STATUS
Durable states are distinguished: local persistence (`LOCAL_ONLY`), pending registration and verification, confirmed commitment, failed, ambiguous, and reconciliation required (SM-04 states kept on the intent). Recovery evidence ([RECOVERY](../evidence/MEC03/RECOVERY/steps.jsonl), 14/14 PASS): evidence accepted with the worker off → SIGKILL (-9) → restart → sealed; a queued commitment intent → SIGKILL → restart → VERIFIED with **exactly one** Registry dispatch; audit chain still valid. Tests also cover an interrupted dispatch whose external effect happened, which is reconciled with no blind replay (TAR count unchanged), and expired-lease recovery with fencing that blocks the stale worker. No destructive or concurrent-writer experiment was run.

## INDEPENDENT_VERIFIER_CLI_STATUS
`python -m veritrace_verify verify PACKAGE --trust TRUST [--offline] [--profile anchored|local-integrity] [--format text|json]`. It runs 21 checks with canonical outcomes and gives a disposition of VERIFIED (0), FAILED (1) or INCONCLUSIVE (2); exit 3 is a trust error and 64 is usage. It validates the ZIP safely (path traversal, duplicates, size bounds) before reading anything. Packages are deterministic, and their inventory is signed. The original package (sha256 `518a410d…`) verified VERIFIED/0 ([text report](../evidence/MEC03/05_verifier_human_readable.txt)).

## LIVE_FRONTEND_SECTIONS
The console is served at `/`, with all 16 canonical sections present.
- **Live:** DASH-02 Evidence Vault, DASH-09 Registry, DASH-10 Independent Verification, DASH-12 Audit, DASH-15 Users and Roles (read-only), DASH-16 System Health.
- **Partial:** DASH-01 Command (live counts only), DASH-03 Provenance (cryptographic lineage only), DASH-11 Reports (packages only).
- **Labelled "not connected", with no data shown:** DASH-04, 05, 06, 07, 08, 13, 14.

The Package A React prototype was not rebuilt, because npm cannot reach the registry (DEV-MEC03-6). The browser walkthrough with Playwright and Chrome passed 15/15 across four principals with 7 screenshots ([UI](../evidence/MEC03/UI)).

## ACTUAL_END_TO_END_WORKFLOW_RESULTS
Evidence: [E2E steps](../evidence/MEC03/E2E/steps.jsonl), 29/29 PASS, code `94571ee`.

| §18 step | Result |
|---|---|
| 1 Start app and genuine Compellio lab | App PASS. **Genuine Compellio BLOCKED**; test double used. |
| 2 Authenticate authorized principal | PASS (401 without a token) |
| 3 Submit unknown synthetic evidence | PASS (201, server SHA-256 equals the client SHA-256) |
| 4 Persist evidence and metadata | PASS (DURABLE, then PUBLISHED; exact bytes retrievable) |
| 5 Calculate cryptographic properties | PASS (manifest, signature, chain position and head, Merkle batch) |
| 6 Register through the secure gateway | PASS against the **test double** only |
| 7 Verify the genuine external commitment | PASS against the **test double** only; genuine not done |
| 8 Retrieve durable record | PASS (CONFIRMED_COMMITMENT) |
| 9 Export portable package | PASS (refused before approval; self-approval refused; distinct approver) |
| 10 Verify with independent toolkit | PASS (VERIFIED/0) |
| 11 Display outcome in frontend | PASS (per-check table, labelled producer-hosted) |
| 12 Reject a modified copy | PASS (4 variants FAILED/1) |
| 13 Truthful non-success when a dependency is unavailable | PASS (RPC down → INCONCLUSIVE/2; 201 without commit → AMBIGUOUS) |
| 14 Reproducible evidence | PASS (`docs/evidence/MEC03`, commands below) |

## NEGATIVE_TEST_RESULTS
Expected and observed results match in every case below (`steps.jsonl`, `04_pytest_junit.xml`: 144 tests, 0 failures, 0 skipped):
- **Package tampering:** tampered evidence fails `raw_evidence_integrity` and `component_inventory` with FAILED/1. A length-preserving edit also fails. An unknown manifest signer is UNTRUSTED (FAILED/1). A path-traversal entry fails `package_structure` before extraction, with nothing written.
- **Chain and Registry:** chain unavailable gives INCONCLUSIVE/2. Ack-without-commit, wrong checksum, not-sent, timeout, RPC outage and unpinned code are classified as described under the gateway status above.
- **Intake and identity:** a replay conflict gives 409 plus quarantine. An oversize body gives 413, a malformed Idempotency-Key gives 400, and a bad Host header gives 421. Invalid and missing identifiers both give 404.
- **Database privileges (runtime role):** updating raw_sha256, signature or payload is denied (42501), as are DELETE on evidence or audit, DDL, and calling admin functions. The audit table is append-only even for the owner role.

## SECURITY_FINDINGS
- **SEC-MEC03-01 (High, fixed in `1a1d7f3`):** all SECURITY DEFINER functions, including the pre-authentication lookups and the admin slug resolver, were executable by PUBLIC. `ALTER … OWNER` re-attributes ACLs, so the owner's later REVOKE had no effect. Privileges are now set before ownership transfer, and `test_definer_functions_are_not_public` inspects `pg_proc.proacl`.
- **Open, not production-ready:**
  - no encryption at rest for vault objects;
  - laboratory keys (PD-04);
  - the owner role can lift RLS or triggers on tables it owns (it is used for migrations only);
  - the in-tree PostgreSQL client has not had an independent review;
  - no TLS (loopback only);
  - dependency vulnerability scanning was **not** performed (no network for pip-audit or npm audit);
  - upstream D-REG-01 to D-REG-09 and D-CTI-01 to D-CTI-04 remain upstream. Gateway compensating controls exist, but D-3 and D-5 are still the developer's decisions.

No "zero critical defects" claim is made; production approval is not requested.

## REPRODUCIBLE_STARTUP_COMMANDS
```bash
cd product && scripts/lab-up.sh fresh --double
python3 scripts/e2e_workflow.py --credentials /var/tmp/veritrace-lab/credentials.json --trust /var/tmp/veritrace-lab/trust.json --out /tmp/e2e --registry-control http://127.0.0.1:26061
PYTHONPATH=src python3 -m pytest -q tests
node tests/ui/console_walkthrough.mjs /var/tmp/veritrace-lab/credentials.json /tmp/ui
python3 scripts/recovery_demo.py --credentials /var/tmp/veritrace-lab/credentials.json --out /tmp/recovery
```
To use the genuine laboratory, run it without `--double` and with `upstream.env` (see [product/README.md](../../product/README.md)).

## COMPETITION_CANDIDATE_STATUS
A working, reproducible, integrated candidate now exists: identity → intake → sealing → gateway → independent verification → console. It is **not yet submission-ready.** The genuine Compellio run (§18 steps 1, 6 and 7) is missing, and the report, video and adoption plan (§19) have not been produced, because §19 conditions them on the genuine workflow. Report and video limits (4 pages, 2 minutes) are unverified against official materials.

## FULL_PRODUCT_PHASE_STATUS
Canonical statuses are unchanged: P02, P03, P04 and P06 NOT_PASSED (P04 NOT_READY); P05, P07 and P08 as previously recorded; P09 NOT_READY; P10 PENDING; no V1.0 phase entered.

Track B progress is implementation only, not acceptance:
- Implemented: 19 of 52 entities; 8 of 15 state machines in partial form (SM-01, 02, 03, 04, 05, 13, 14 in code; SM-15 not); 9 of 16 sections live or partial.
- Not yet connected: SOC/SIEM, CTI/BCBCTI, ML, NLP, LLM/RAG, custody, incidents and assets. Innovations IN-04 and IN-05 are partial.

## REMAINING_BLOCKERS
1. **Genuine Registry and Anvil:** need a workspace with a Docker daemon (locked image) or .NET 8 plus Foundry, or a run against the developer's native Windows lab (127.0.0.1:26060 and 28545) through the documented `upstream.env`.
2. **Package network access:** needed to adopt FastAPI, SQLAlchemy/Alembic, psycopg, rfc8785 0.1.4 and cryptography 51.0.1, and to build the React prototype.
3. **Developer decisions:** D-1 to D-5 (P04.03L), PD-04 key management, and push authorization for these checkpoints.
4. All existing P02, P03, P04 and P06 blockers carry forward unchanged.

## NEXT_ELIGIBLE_IMPLEMENTATION
1. Run `e2e_workflow.py` against the genuine pinned Registry and Anvil, then pin the TAR code hash from `veritrace registry pin-code`. This closes §18 steps 1, 6 and 7 with genuine evidence.
2. Replace the substitutions with the approved stack once network access exists. The migration 0001 baseline stays.
3. Build a React production adapter for DASH-02, 09, 10, 12 and 16 against this API.
4. Integrate Engine K reconciliation, Engine J adaptive batching (IN-05), engines G and H (missing-evidence detection), and Engine I trust.
5. Add M11 custody (DASH-04) and BCBCTI sharing (M16, M17).
6. Add B01, B02 and B03 as separately typed analysis jobs (DASH-08) under the approved grounding policy.
7. Run D01, D02 and D03 against product components.
