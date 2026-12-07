# MEC03 scoped development-order exception

**Recorded:** 7 December 2026 (CET) · **Authority:** developer directive MASTER ENGINEERING CONTINUATION 03, §3 · **Branch:** `claude/hopeful-ramanujan-wxxgeb`

## What the developer authorized

A bounded competition-candidate implementation track (Track A) running in parallel with the formal canonical phase sequence. It permits actual implementation of the minimum shared product foundations and a genuine end-to-end workflow before every external V0.0 evidence obligation is closed. Track B, the full enterprise product, keeps the complete canonical roadmap.

## What the exception does not do

| Item | Status after MEC03 |
|---|---|
| P02, P03, P04, P06 | Unchanged: NOT_PASSED (P04 NOT_READY). Not marked complete. |
| P09, P10 | Unchanged. No phase acceptance is claimed. |
| Competition mandatory requirements | Not waived. Genuine Compellio steps of the §18 milestone remain open until run against the genuine runtime. |
| Security requirements | Not waived. Controls were implemented during development (see the MEC03 report). |
| Production deployment, real customers, sensitive data | Not authorized. The product refuses non-loopback binding and non-loopback dependencies in the `isolated-laboratory` profile. |
| Downstream formal phase acceptance | Not promoted. Implementation is recorded as implementation, not as acceptance. |
| Canonical requirements and architecture | None removed. No V4 architecture. The 4 versions, 40 phases, 24 modules, 5 pillars, 6 innovations, 63 requirements, 67 capabilities, 104 stories, 465 scenarios, 52 entities, 25 workflows, 33 interface boundaries, 15 state machines, 16 dashboard sections, 12 experiments, 18 black-box scenarios, 20 security controls and 7 release gates remain in force. |

## Affected prerequisites and retained obligations

- **P04 (genuine integration):** every gateway and verifier behaviour in this track was exercised against real PostgreSQL and a **labelled test double** of the Registry and chain. Genuine Registry/Anvil evidence for §18 steps 1, 6 and 7 remains a P04 obligation. So do decisions D-1 to D-5 from P04.03L.
- **PD-04 (key management):** laboratory Ed25519 keys only (`LAB_ONLY_NOT_PD04`). No production key-management claim.
- **P17 / P24:** the checkpoint signature, package and verifier report formats are laboratory formats (`…/v0`). Final formats, reason codes and exit codes stay with P17 and P24.
- **P11+ physical schema:** migration 0001 implements 19 of 52 canonical entities. The other 33 are deferred, not redefined ([coverage](../../product/docs/ENTITY_COVERAGE.md)).
- **AC-P06-09:** still assigned to P39. The verifier is an input to it, not a closure.
- **All 35 historical remediation obligations and 14 additional findings:** preserved. The A04, D01 and B03 count discrepancies are carried to the remediation ledger unchanged; this session did not reconcile them.

## Higher-priority repository rules checked

| AGENTS.md rule | How it was honoured |
|---|---|
| Obtain explicit authorization for commits and pushes | MEC03 §5 authorizes scoped **local** checkpoint commits. No push, no change to `main`, no PR and no force operation were performed. Publication awaits the developer. |
| Never fabricate evidence or hardcode demo outcomes; label mocks | No success response is hardcoded. The test double is labelled in code, in its HTTP headers, in readiness (`UP_TEST_DOUBLE`, `genuine_compellio: false`), in gateway observations, in the console banner and in every report. |
| Final release evidence requires genuine integrations | No test-double result is offered as release or genuine-integration evidence. |
| Gate advancement on verified prerequisites and explicit phase authorization | No canonical phase status was changed. |
| Keep Docker, databases, files and Git changes project-scoped | Lab state lives in `/var/tmp/veritrace-lab` inside this cloud workspace. No shared host or external system was touched. |

## Environment substitutions (deviations from the approved technology direction)

The workspace has no package-registry access, so the approved libraries could not be installed. Each substitution is narrow, tested and replaceable:

| ID | Approved | Used in this session | Containment and evidence |
|---|---|---|---|
| DEV-MEC03-1 | FastAPI | Starlette 1.7.0, the ASGI toolkit FastAPI is built on | Routes and JSON shapes are framework-neutral. Swapping in FastAPI is mechanical. |
| DEV-MEC03-2 | SQLAlchemy + Alembic | Hand-written SQL plus a linear, checksummed migration runner | One sequence only, drift refused (shown on the lab DB). Alembic adoption must start from migration 0001 as its baseline. |
| DEV-MEC03-3 | psycopg | In-tree PostgreSQL v3 client (`veritrace.db.pgwire`): SCRAM-SHA-256, server-side binding, MD5 refused | Exercised by every DB test. To be replaced by psycopg 3 behind `veritrace.db.pool`. |
| DEV-MEC03-4 | `rfc8785==0.1.4` | `veritrace_math._jcs_serializer`, used only when `rfc8785` is absent; the backend in use is reported by readiness | All 6 Cyberphone vectors pass. 20,000 random doubles and 400 random structures match the independent Node ECMAScript oracle. |
| DEV-MEC03-5 | `cryptography==51.0.1` | 50.0.1 (installed) | Wycheproof Ed25519 vectors re-run in this environment: all valid accepted, all invalid rejected. |
| DEV-MEC03-6 | React prototype (Package A) | Build-free console in `product/web`, reusing the canonical DASH IDs and names | `npm ci` cannot reach the registry. Connecting the React prototype to this API is the next frontend step. |

## Reused components and provenance

See [product/PROVENANCE.md](../../product/PROVENANCE.md). In short: Package C engines A–F from `research/veritrace-mathematics@abc5b7a4`, one documented import adaptation. Keccak-256 and the Registry commitment rules from `infrastructure/compellio/linux-lab@c5cab754`. Canonical section metadata from `feature/veritrace-frontend@25e2f4cb`. The role-capability matrix as a byte-identical snapshot, checked by a test.

**Not yet integrated, kept for Track B:** engines G–K (C02, C03), B01 ML, B02 NLP, B03 LLM/RAG, the D01, D02 and D03 harnesses, and BCBCTI. No branch was merged.
