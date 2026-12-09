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
