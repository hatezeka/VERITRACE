# Independent verification of the submission tag (Cloud web)

**Subject.** Tag `veritrace-challenge3-submission`:
- annotated object `eb7d752aa8ecca201f722a6aa60722b1e6333d60`;
- commit `c4bc92067680ee6b76e9d38235f2f07bfe251faf`;
- product tree `0fab8fa5451bb1a062c8b6acc9ca55a6385af609`;
- migration head `0017_nlp_job_admission.sql`.

The genuine-run record is checked as published at integration `67fefad`.

**Evaluator.** A Claude Cloud web session, separate from the VS Code session that built and tagged the candidate.
It wrote none of WP0–WP9. This is a separate-session AI check, **not** an independent human evaluation.

**Environment.** A Linux cloud workspace with Python 3.13 and PostgreSQL 16 on loopback only. No genuine Registry,
chain, BCBCTI or external write was involved, and AUTH-01 and AUTH-02 were not used.

## 1. Reruns on the tag

Every suite below was run by this session on a fresh worktree of `c4bc920`.

| Suite | Result | Evidence |
|---|---|---|
| Backend, keyless vault (`pytest -q tests`) | **681 / 681 passed** | `full-plain.txt` |
| Backend, `VT_TEST_VAULT_ENCRYPTION=1` | **681 / 681 passed** | `full-enc.txt` |
| F04 v1.0 (`8dd8114`, unmodified) | **42 / 44**. The 2 failures are `ImportError` on the removed `veritrace.identity._Throttle` | `f04-v10.txt` |
| F04 v1.1 (`feature/veritrace-f04-v1.1@3f9c1ce`) | **44 / 44 passed** | `f04-v11.txt` |
| README reviewer path (`lab-up.sh fresh --double`, `e2e_workflow.py --registry-control`) | **42 / 42 steps, 0 failures**. Readiness `UP_TEST_DOUBLE`, `genuine_compellio: false`, vault `LAB_AES256GCM_NOT_PD04` | `e2e.txt`, `e2e-summary.json` |
| F05 harness (`bf7d8ab`, unmodified), run F | **1,457 cases: 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED** | [`../F05_INTEGRATED_RUN/F-tag-c4bc920`](../F05_INTEGRATED_RUN/F-tag-c4bc920) |
| F05 SC-20 with F04 v1.0 | **FAIL** (the same 2 `ImportError`) | run F `summary.json` |
| F05 SC-20, targeted (`--only SC-20`) with F04 v1.1 | **PASS** (44/44) | [`../F05_INTEGRATED_RUN/F-tag-c4bc920-sc20-f04v11`](../F05_INTEGRATED_RUN/F-tag-c4bc920-sc20-f04v11) |

All of these agree with the totals stated in the tag message and in `docs/evidence/VSCODE/WP7`.

The non-PASS F05 controls on the tag are unchanged from run E, apart from SC-20 as shown above:
- SC-01, SC-06, SC-13, SC-14: NOT_VERIFIED.
- SC-02, SC-04, SC-07, SC-09, SC-10, SC-12: PARTIAL.
- SC-15, SC-17, SC-18: BLOCKED.

## 2. Genuine-run record (`docs/evidence/COMPETITION_GENUINE`)

| Check | Result |
|---|---|
| `sha256sum -c SHA256SUMS` in the record directory, `run-context/` and `VSCODE/WP8/` | All OK |
| Record names the tagged commit and product tree | Yes: `c4bc920` / `0fab8fa`, `provenanceCheck.matches: true` |
| TAR contract address `0x5fbdb2315678afecb367f032d93f642f64180aa3` | Recomputed here with the product's Keccak-256: it is `CREATE(0xf39F…2266, nonce 0)`, the first deployment by Anvil's first development account. This is consistent with a fresh chain holding exactly 1 transaction and 1 contract creation, as recorded (AUTH-02 balance 1 of 2) |
| Observed TAR code `20f41f90…5d29` | Equals the pin and the code hash observed for every genuine TAR in `docs/evidence/P04.01/RESULTS.json` (DCAP.Web `341ddd7a`) |
| Product path between the historical genuine run and the tag | `product/src/veritrace/registry/` is byte-identical between `b70c1af` and `c4bc920`. The new `registry/upstream_observation.py` only feeds `lab-up.sh` |
| `intent.attempts` | One DISPATCH (HTTP 201), then OBSERVE `RESOLVED_MATCHED_EFFECT`. No retry |

**Limits of this check.**
- The disposable chain and Registry no longer exist, and the raw outputs are in a private archive that this session
  cannot read. The transaction, receipt and Registry bytes could not be re-queried here.
- The checks above establish **internal consistency and provenance**, not an independent on-chain replay.
- `intent.disposition.genuine` is `false` in the record. That field reports `latest == "REQUALIFIED_BOUND"`
  (requalification), not anchoring, and `genuine_anchor: true` is the anchoring field. Report text should not quote
  the requalification field.

## 3. Review of the product diff `89182dd..c4bc920`

The diff touches 26 files (+1,624 / −48 lines). No existing test was deleted or weakened; the only changed existing
test file is `frontend/src/live/api/soc.test.ts`, with 24 lines added.

Spot review of `audit.py` (central READ COMMITTED guard), `vault_crypt.py` (`O_NOFOLLOW`, `fstat` regular file,
owner and mode, require-encrypted mode), `vault.py` (per-object status) and `storage.py` (new authentication
reason): each matches its specification and has before/after evidence in WP1/WP2.

Residual items, which VS Code also records:
- `read_original` metadata and `X-Encryption-Status` still report the process encryption state.
- The new SOC query and CTI browse routes are API-only in the console.

## 4. Report observations (`docs/competition/report/content.py` at `67fefad`)

1. **F05 figures.** The report can now cite F05 **on the tag**: 1,457 / 1,442 / 0 FAIL. It no longer needs "an
   earlier candidate". SC-20 should be stated as v1.0 FAIL (two removed-API imports) and v1.1 PASS.
2. **BCBCTI bullet.** The genuine BCBCTI artifact verification used the **compatibility-patched** BCBCTI build
   (P04.02.02). The unpatched wrapper's artifact URL returned 404 (P04.02). The bullet should say so.
3. **"Not yet done" list.** It still lists "SOC event and alert views in the console". These views are now
   partially connected (DASH-06), so the wording should be "SOC and CTI views partially connected; AI, Assets and
   Organizations not connected".

## Files

- `full-plain.txt`, `full-enc.txt`, `f04-v10.txt`, `f04-v11.txt`, `e2e.txt`, `e2e-summary.json`: raw outputs of
  section 1.
- `SHA256SUMS` covers this directory.
