# F05 release-candidate assessment

**Verdict: no release candidate can be accepted. The final F05 execution gate is PENDING.**

No integrated candidate exists, so there was nothing to freeze and evaluate as the release candidate (P34,
P36, P37, P38). F05 completed the independently eligible preparation and ran the full harness on the most
complete published pre-freeze candidate, the MEC05 qualified tree. It also cross-checked the F04-patched
MEC04.02 tree. Those results are **not** independent acceptance of anything, for three reasons:

- they come from a separate-session AI evaluator, not an independent human evaluation;
- they come from component trees, not the integrated release candidate;
- every genuine Registry, BCBCTI, chain and AI-model dependency is BLOCKED.

## 1. Status by area

All figures below are from the final MEC05 run, `runs/A3-mec05-8b6b5c1`: 1,457 sealed cases, of which 1,426
PASS, 16 FAIL, 14 BLOCKED and 1 NOT_VERIFIED.

| Area | PASS | PARTIAL | FAIL | BLOCKED | NOT_VERIFIED |
|---|---|---|---|---|---|
| Black-box BB-01–BB-18 | BB-09, BB-11 | BB-01, 02, 08, 10, 12, 16, 17 | **BB-03, BB-04, BB-05** | BB-06, 07, 13, 14, 15 | BB-18 |
| Science EXP-01–EXP-12 | EXP-01, 02, 03, 04 | EXP-07 | none | EXP-05, 06, 08, 09, 10, 11 | EXP-12 |
| Security SC-01–SC-20 | SC-03, 05, 08, 11, 16 | SC-02, 04, 10, 12 | **SC-06, SC-07, SC-09, SC-19, SC-20** | SC-15, 17, 18 | SC-01, 13, 14 |

The candidate's own published regression on the same tree gives 502 passed, 0 skipped. That is the
implementation team's suite, reproduced; it is not an F05 verdict.

## 2. Why the gate is PENDING

1. **There is no integration commit (DEF-F05-00).**
   - MEC05, F04, F02 and F03 are siblings of `b70c1af`.
   - MEC04.03, SOC-CTI.01 and MEC06 are unpublished.
   - F04-INT-01 does not apply to MEC05 (`api.py`).
   - F02 has no routes, migration or operations.
2. **Genuine evidence is unavailable by authority.** Both genuine TAR allowances are exhausted, and no further
   Registry, STIX or chain writes are authorized. Every genuine part of BB-01, 02, 08, 10, 16 and 17, and the
   whole of EXP-06, stays BLOCKED until an authorized, read-only, genuine observation path or a new allowance
   exists.
3. **Human evaluation is absent.** P38 requires an independent evaluator, and EXP-09 and EXP-11 require human
   adjudicators. EXP-11 requires two independent human adjudicators with disagreement resolution (a third
   adjudicator where the canonical procedure says so). No AI result can stand in for them.
4. **Capabilities are not implemented in any candidate:**
   - gap detection (EXP-05, BB-06, BB-07);
   - SOC/SIEM (EXP-08);
   - CTI (EXP-09, BB-14);
   - integrated ML/NLP/LLM (EXP-10, EXP-11, BB-13, BB-15, SC-15);
   - retention (SC-18);
   - key rotation and revocation (SC-17, PD-04);
   - TLS deployment (SC-01);
   - containers (SC-14).

## 3. Exact corrective requirements (to Master Engineering)

Each requirement names its acceptance evidence. Minimal reproductions are in
`F05_UNRESOLVED_DEFECT_REGISTER.json`.

| # | Requirement | Closes | Acceptance evidence |
|---|---|---|---|
| CR-01 | Publish **one integration branch and commit** containing, in the MEC05 handoff order: MEC04.03, then MEC05, then F04-INT-01 (hand-merged in `api.py`; `ForensicService._read_original` through `_open_regular`; strict JSON on all 13 MEC05 JSON routes; F04's optional role-timeout migration renumbered to 0007 or later). Add Engine G re-vendoring if F01 has changed. Then add F02 wiring (operations, a migration of 0007 or later with FORCE RLS, routes, `validate_result`, audit sink), F03 against the integrated API, and SOC-CTI.01 and MEC06 when they are published. | DEF-F05-00 | `f05/freeze.py` reports `FINAL_INTEGRATED_CANDIDATE`; the MEC05 handoff §3 integrated regression passes with 0 skips |
| CR-02 | Route every JSON body through strict parsing: reject duplicate keys, NaN and Infinity, lone surrogates, invalid UTF-8, depth over 32, and non-`application/json` media types. Return 400 or 415 with `detail.reason`, before any state change. This includes `/auth/login`. | DEF-F05-01, -02, -03 | BB-05 all PASS on the integrated tree; F04 `test_f04_api_auth` passes; no 5xx |
| CR-03 | Bring in F04's race-free login throttle and bounded scrypt verification, with one API process per limiter scope or a shared limiter. | DEF-F05-09 | F04 throttle and verification tests pass |
| CR-04 | Make vault reads refuse symlinks, FIFOs and special files without blocking, including the MEC05 forensic original read. | DEF-F05-08 | F04 vault tests pass, with no HANG under F05's 120 s bound |
| CR-05 | Make the verifier map a malformed signature encoding (non-hex, odd length, wrong length) to a package verdict, FAILED or INCONCLUSIVE, with a written report. Never use exit 3, which is reserved for the operator's trust configuration. | DEF-F05-04 | BB-04 malformed-encoding cases PASS |
| CR-06 | Audit every refused package approval, including self-approval, with a non-SUCCESS outcome. | DEF-F05-07 | SC-19 probe: `denial_audited: true` |
| CR-07 | Decision: either the verifier computes H_M = SHA-256(JCS(M)) over a re-canonicalized manifest, or a strict canonical-bytes package profile is approved and recorded against BB-03. | DEF-F05-06 | BB-03 equivalent cases PASS, or a recorded approved deviation |
| CR-08 | Decision (P24): the outcome vocabulary for a malformed-length signature (INVALID or INDETERMINATE). | DEF-F05-05 | EXP-03 exact-verdict agreement as decided |
| CR-09 | Decide on encryption at rest (PD-04) or approve a recorded exception. | DEF-F05-10 | SC-06 canary probe finds no plaintext, or an approved exception exists |
| CR-10 | Run PostgreSQL 16.16 or later in every environment; produce a hash-pinned product lock; drop unused PyJWT and python-multipart. | DEF-F05-11, SC-13 | Freeze manifest `server_version` is 16.16 or later; an offline-verifiable advisory scan |
| CR-11 | Define and approve the quotas, latency envelopes and RPO/RTO that BB-18, EXP-12 and SC-10 can be judged against, and preregister the EXP-05, 07, 08, 09, 10, 11 and 12 effects, sample sizes and comparators. | DEF-F05-12; BB-18, EXP-12 | Approved source cited in the F05 configuration |
| CR-12 | Provide an authorized genuine-evidence path (read-only observation of existing TARs or a new allowance) and the P38 human evaluators and adjudicators. | BLOCKED parts | Authorization record and adjudicator roster |

## 4. Final execution procedure (when CR-01 is met)

1. Freeze the integration commit:
   `python3 -m f05.freeze --repo . --commit <C> --tree-root <export> --label final`.
2. Confirm PostgreSQL 16.16 or later and the redacted configuration.
3. Run, with no `--only` filter (this draws a fresh private seed):
   `python3 -m f05 run --candidate-commit <C> --expected-product-tree <T> --out runs/FINAL-<C> --private <outside repo> --f04-suite <security/f04 at the integrated commit>`
4. Hand the sealed results and the sampling seed record to the P38 independent human evaluator.
5. Have the EXP-09 and EXP-11 human adjudication done outside the AI harness.

## 5. Statement of independence

These results come from a separate Claude session that did not write the product, and they were run against
evaluator-generated fresh holdouts. They are **not** independent human evaluation. No product file was
modified or tuned: candidates were exported read-only with `git archive`, and the only patch applied was F04's
published one, to reproduce F04's own candidate tree. No genuine Registry TAR, STIX object or chain
transaction was created.

## 6. Proposed PROGRESS and BLOCKERS text

F05 did not edit `docs/progress`. Master Engineering can apply this text when it integrates:

> **F05** prepared the independent P34/P36/P37/P38 evaluation harness, which reuses D01–D03 at pinned commits,
> and ran it with fresh sealed holdouts on the MEC05 qualified tree `8b6b5c1`. The run had 1,457 cases:
> EXP-01–04 PASS; BB-03, BB-04 and BB-05 FAIL; SC-06, 07, 09, 19 and 20 FAIL; every genuine-service part
> BLOCKED. A targeted cross-check of MEC04.02 + F04-INT-01 reproduced F04 44/44 and closed BB-05. No integrated
> release candidate exists, so the final F05 execution gate is **PENDING** (DEF-F05-00).
>
> **Blocker (F05-GATE):** the integration commit required by CR-01, the P38 human evaluator and the EXP-09/EXP-11
> human adjudicators are missing. Closure: an F05 final run on a `FINAL_INTEGRATED_CANDIDATE`.
