# F05 evaluation of the integrated candidate (9 December 2026)

The published F05 harness (`validation/veritrace-f05-independent@bf7d8ab`, `validation/f05`) was run unmodified
against the cumulative integration branch, before and after this branch's correction. Each run drew a fresh
sealed holdout; evaluator-private material stayed outside the repository. Upstream was the labelled TEST DOUBLE,
so no genuine Registry TAR, STIX object or chain transaction was created.

**Independence class:** a Claude session that also edited this branch (F04 component restore and competition
tooling). This is weaker than the separate-session F05 runs and is **not** independent human evaluation (P38).

| Run | Candidate | Cases | PASS | FAIL | BLOCKED | NOT_VERIFIED | F04 suite |
|---|---|---|---|---|---|---|---|
| [B-integration-a8b2dae](B-integration-a8b2dae) | `integration/veritrace-total-remediation@a8b2dae` | 1,457 | 1,436 | 6 | 14 | 1 | 33/34, collection error (SC-20 FAIL) |
| [C-competition-4999056](C-competition-4999056) | `feature/veritrace-competition-finalization@4999056` | 1,457 | 1,436 | 6 | 14 | 1 | **44/44 (SC-20 PASS)** |
| [D-phase-8907e45](D-phase-8907e45) | `feature/veritrace-phase-completion@8907e45` | 1,457 | **1,442** | **0** | 14 | 1 | 44/44 |
| [E-cloud-5cb6b0d](E-cloud-5cb6b0d) | `feature/veritrace-cloud-phases@5cb6b0d` (merged with integration@807cd4a) | 1,457 | **1,442** | **0** | 14 | 1 | **40/44 (SC-20 FAIL)** |
| [F-tag-c4bc920](F-tag-c4bc920) | tag `veritrace-challenge3-submission` → `c4bc920` (product tree `0fab8fa`) | 1,457 | **1,442** | **0** | 14 | 1 | v1.0 42/44 (SC-20 FAIL); v1.1 44/44 in [targeted SC-20 run](F-tag-c4bc920-sc20-f04v11) (SC-20 PASS) |

Compared with the last published F05 run on the MEC05 tree (`A3-mec05-8b6b5c1`: 16 FAIL), the integrated
branch closed BB-04 (malformed signature encodings), BB-05 (strict JSON, 18/18 judged cases), SC-07, SC-19
(refused self-approval audited) and, with this branch, SC-20.

## Run D (phase completion): no failing case

CR-07 (verifier H_M over JCS(M)) closed BB-03: all 24 BB-03 cases pass, including the six equivalent
renderings, and SC-09 moves from FAIL to PARTIAL. With laboratory encryption at rest the harness no longer
finds its plaintext canary anywhere in the vault: SC-06 moves from FAIL to NOT_VERIFIED, because the harness
can only report "canary not located" and has no approved key-custody criterion (PD-04) to pass it. SC-10 stays
PARTIAL: the new general quota exists, but the harness load (60 requests, concurrency 8) stays inside the
laboratory default, and no approved quota (CR-11) exists to judge it against.

## Run E (Cloud phase branch merged with C0 and Codex's later work)

All 1,457 cases behave as in run D (1,442 PASS, 0 FAIL). The Cloud corrections since run D add no failing
case. These are the P25 alerts, incidents and handoff, P27 CTI matching and TLP audience, P28 BCBCTI
reconciliation and artifact checks, and P18 sealed staging. **SC-20 moves from PASS to FAIL.** The F04 suite
fails 4/44 on this tree, and the same 4 tests fail on C0 as published (`e72b501`) and on `807cd4a` with no Cloud
change. They come from the shared login accounting (PRB-CL-25 in `docs/problems/CLOUD_PROBLEM_REGISTER.json`):

- a table with forced RLS but no policy;
- a PL/pgSQL variable flagged by the checker;
- two throttle tests that still import the removed in-memory throttle.

This must be resolved by the integration owner before a submission candidate is frozen. SC-06 stays
NOT_VERIFIED: no plaintext canary is found, and the staging files are now sealed as well.

A first attempt on the same commit is not part of this record. Its laboratory could not start because the
Cloud test cluster held port 55432: the F05 bring-up returned rc 1 and 27 cases failed on connection refused.
It is kept outside the repository and labelled `INVALID-port-collision-5cb6b0d`.

## What failed in runs B and C, and why

| Item | Cases | Cause | Needs |
|---|---|---|---|
| BB-03, and SC-09 through it | 6 | The verifier refuses a re-formatted but JCS-equivalent manifest (reordered, ASCII-escaped, CRLF). It fails closed; no altered manifest was accepted. | Developer decision CR-07 ([decisions](../../competition/SUBMISSION_STATUS.md#decisions-only-the-developer-can-make)) |
| SC-06 | control | Original evidence is stored in plaintext in the vault. | PD-04 key custody, or an approved recorded exception (CR-09) |

The 14 BLOCKED cases need genuine services or capabilities that no candidate implements (gap detection,
integrated ML/NLP/LLM, CTI evaluation with human adjudicators). The freeze manifest still classifies the tree as
`PRE_FREEZE_COMPONENT_CANDIDATE_NOT_FINAL` because the harness's component markers for SOC-CTI.01, MEC06 and
MEC04.03 predate their integration; that classification was left as the harness reports it. The laboratory
PostgreSQL was 16.15 (DEF-F05-11 remains an environment item).

## Run F (submission tag, 10 December 2026)

Run by a Cloud web session that did not build or tag the candidate. It is a separate-session AI evaluator, not independent human evaluation. All 1,457 cases behave as in runs D and E: 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED.

SC-20 depends on which published F04 revision is used:
- v1.0 (`8dd8114`): FAIL, from the two throttle tests that import the removed in-memory `_Throttle`.
- v1.1 (`3f9c1ce`, owner-approved): PASS. Its two throttle tests target the shared database accounting.

The SC-20 PASS comes from a separate `--only SC-20` run (`F-tag-c4bc920-sc20-f04v11`). Both results are kept. See also [CLOUD_TAG_VERIFICATION](../CLOUD_TAG_VERIFICATION/README.md).
