# Codex Local to Cloud VS Code handoff

Owner: Hata Zeka. Publication freeze takes effect when this Markdown file and its JSON twin reach the cumulative branch. This handoff includes no engineering changes to the product.

## Pre-push inventory

The read-only inventory was recorded at `2026-12-09T22:46:38.724389+00:00` before any handoff push. Its local SHA-256 is `3fe2d0e7646c5da511a2fb0375f8965051d7304465a771c545e6c51bc59699fb`. It covered 13 VERITRACE Git repositories, including the bare reference archive, linked worktrees and retained upstream source snapshots. No stashes or tags were found.

There were no unpublished commits at the existing local branch tips. The historical local `integration/veritrace-core-mec05-f04` alias has no matching live origin branch. Its exact commit is available through `origin/feature/veritrace-mec05-forensics-provenance-custody`. The older Cloud and cumulative local refs are published ancestors. Original branch names, tags and working files were preserved.

| Worktree or bare archive | Head or state | Recorded changes | Disposition |
| --- | --- | ---: | --- |
| `.` | `28968c9e35f5` | 390 | 3 published wip copy, 1 local git index metadata, 386 owner retained local evidence or operational artifact |
| `.cache/veritrace-total-remediation` | `a8b2daee82ae` | 270 | 8 matches published content, 223 owner retained local evidence or operational artifact, 39 published wip copy |
| `.cache/veritrace-c0` | `807cd4a1d1b1` | 0 | Clean or bare |
| `.cache/veritrace-c0-readonly` | `1ff8e3cced8b` | 0 | Clean or bare |
| `.cache/veritrace-cloud-closeout` | `80a13137bbae` | 0 | Clean or bare |
| `.cache/veritrace-p33` | `e72b5014fff0` | 12 | 12 published wip copy |
| `.cache/veritrace-genuine02/product-export` | Bare or unborn source metadata | 0 | Clean or bare |
| `.cache/veritrace-genuine02/registry-export` | Bare or unborn source metadata | 0 | Clean or bare |
| `.cache/veritrace-genuine03/mec04-export` | Bare or unborn source metadata | 0 | Clean or bare |
| `.cache/veritrace-genuine03/mec0401-export` | Bare or unborn source metadata | 0 | Clean or bare |
| `.cache/veritrace-genuine04-prepare/mec0402-source` | `b70c1af0ba56` | 0 | Clean or bare |
| `.cache/veritrace-mec06-integration01` | `ce489385145c` | 53 | 11 published wip copy, 42 owner retained local evidence or operational artifact |
| `.cache/veritrace-p0307/source/registry` | `341ddd7a9b17` | 32 | 32 checkout line endings only |
| `.cache/veritrace-p0309/source/bcbcti` | `0670c345a2eb` | 0 | Clean or bare |
| `.cache/veritrace-p0309/source/explorer` | `02bebaa65129` | 0 | Clean or bare |
| `.cache/veritrace-part1-checkpoint-a/repo.git` | Bare or unborn source metadata | 0 | Clean or bare |
| `.remediation02` | Bare or unborn source metadata | 3 | 3 local git index metadata |

The original foundation, remediation, P33 and MEC06 checkouts retain their recorded dirt for preservation. The native Registry source snapshot differs only in checkout line endings. The alternate index files remain local. All five unpublished blobs they reference were recovered from the temporary object store and published as source copies. The JSON twin records each local ref, local tracking comparison, origin proof and withheld path.

## Published WIP branches

| Branch | Verified head | Preserved work and limits |
| --- | --- | --- |
| [handoff/codex-wip-p33-snapshot](https://github.com/hatezeka/VERITRACE/tree/0f11887a22b391b0e90cbf921ba4c47a112fbbba) | `0f11887a22b391b0e90cbf921ba4c47a112fbbba` | Preserve the staged incident-console and role-advertisement snapshot from the original P33 worktree. The exact staged snapshot has no current integrated qualification. The cumulative console supersedes it. Compare the saved unit test and typed fixtures before reusing any historical changes. |
| [handoff/codex-wip-mec06-snapshot](https://github.com/hatezeka/VERITRACE/tree/73a927dbac465b2ec3446c5d0f0c246392d9b243) | `73a927dbac465b2ec3446c5d0f0c246392d9b243` | Preserve the older MEC06 integration worktree, including API, package handling, strict JSON, storage and its regression source. Several files match published versions. The exact workspace as a whole is unqualified against the current tree. Compare the historical API and package variants independently. Keep later cumulative work intact. |
| [handoff/codex-wip-login-migration-snapshot](https://github.com/hatezeka/VERITRACE/tree/9a765552600e384de528b622fe558a3ab47c56de) | `9a765552600e384de528b622fe558a3ab47c56de` | Preserve the original local shared-login SQL at its historical 0013 filename. This numbering and file snapshot are archival. Cumulative migrations 0014 and 0016 supersede this candidate. The archived migration must stay out of existing migration ledgers. |
| [handoff/codex-wip-foundation-documentation](https://github.com/hatezeka/VERITRACE/tree/0654f4356f9d4365bea0c93a0db53654f8c8be86) | `0654f4356f9d4365bea0c93a0db53654f8c8be86` | Preserve the foundation checkout's historical progress and blocker notes and the repository initialization summary. Historical progress notes link to owner-retained private evidence. Treat the cumulative progress register as the current state. No product code is included. |
| [handoff/codex-wip-qualification-runner](https://github.com/hatezeka/VERITRACE/tree/c847b82945d1b4de0eb9de7a92c43912ce6e9aa0) | `c847b82945d1b4de0eb9de7a92c43912ce6e9aa0` | Preserve the scripts used to archive the final backend, defensive F04 and reference checks on the local Windows-to-WSL fixture. The scripts ran in the original isolated WSL environment. This branch has no clean-host portability qualification. In Cloud, obtain the pinned support manifests and wheels, provide a new disposable Linux fixture, and reproduce the archived test scopes without using native retained services. |
| [handoff/codex-wip-remediation03-indexes](https://github.com/hatezeka/VERITRACE/tree/ab6e371e2354cf09c7d901d3407f5f1e7658ec36) | `ab6e371e2354cf09c7d901d3407f5f1e7658ec36` | Preserve the exact five unpublished source blobs recovered from two historical alternate indexes. The source files are archived under docs/handoff/remediation03-indexes and are outside the active product tree. Compare a specific historical variant only if its provenance is needed. Keep the cumulative implementation and migration order intact. |
| [handoff/codex-wip-historical-tooling](https://github.com/hatezeka/VERITRACE/tree/5200f81da46203023b56c38a2b73ff0fe9bcc1e4) | `5200f81da46203023b56c38a2b73ff0fe9bcc1e4` | Preserve the earlier integration and validation source scripts plus the public-evidence assembly scripts. These scripts are historical, depend on their original fixture and checkouts, and have no Cloud portability qualification. Review each command before adapting it to a new disposable fixture. Use the dedicated qualification runner for the final supported regression scope. |

Each archive's local branch and `origin/` tracking ref were verified at the same commit. The seven archival worktrees were clean after their commits. The WIP snapshots are separate from the cumulative integration branch.

## Frozen product

| Item | Verified identity |
| --- | --- |
| Cumulative branch | `integration/veritrace-total-remediation` |
| Last integration commit containing the qualified product | `80a13137bbae9758529c52d7dc63aed63afb77c2` |
| Product tree | `cb3e857e5b84812fd27676d4dffe741d04f407ed` |
| Migration head | `0017_nlp_job_admission.sql` |
| Documentation tip | The commit containing this Markdown file and its JSON twin. Resolve it with `git log -1 --format=%H -- docs/handoff/CODEX_TO_VSCODE_HANDOFF.md` on the cumulative branch. The two-file commit preserves the product tree above. |

The published closeout retains all 32 original issue records, all 25 incoming Cloud issue dispositions, and the P01–P40 matrix. P01, P05, P07 and P08 retain formal acceptance. Zero of seven release gates passed. This freeze carries forward the published tests and acceptance state. [Consolidated regression](../evidence/CLOUD_CLOSEOUT/CONSOLIDATED_REGRESSION.json) · [Problem reconciliation](../evidence/CLOUD_CLOSEOUT/PROBLEM_RECONCILIATION.json) · [Phase and gate matrix](../evidence/CLOUD_CLOSEOUT/PHASES_AND_GATES.json)

## Retained services and local-only state

The read-only host observation found `VERITRACE-LAB` and `VERITRACE-MEC06-TEST` stopped. The native loopback ports for Anvil, Registry, BCBCTI and Asset Explorer had no listeners. A separate Windows PostgreSQL process was listening on host port 5432, PID 8008. Its ownership was unverified and it was left untouched. The project PostgreSQL port is 55432. No service was started or stopped during publication.

| Service or fixture | Observed state and last configured ports | Retained state location |
| --- | --- | --- |
| Dedicated fixture PostgreSQL | WSL guest stopped. PostgreSQL 16.16 on `127.0.0.1:55432` during qualification. Each run used disposable `veritrace_test` data below `/srv/mec06/remediation-p33.*/database/pgdata` in the private tmpfs. | `.cache/veritrace-mec06-runtime/ext4.vhdx`; pinned substitute runtimes and fixture tools under `/srv/mec06`. The test data was transient. |
| Genuine lab PostgreSQL | `VERITRACE-LAB` stopped. Last recorded loopback port `55432`, retained migration ledger at `0005`, PostgreSQL runtime updated to 16.16 in the dedicated environment. Migration `0017` identifies the product checkout. | `.cache/veritrace-genuine02/WSL/ext4.vhdx`, `/srv/veritrace-genuine02/vt-postgres/pgdata`, and `/srv/veritrace-genuine04-execute/checkpoint/postgres-0005-final.tar` inside the guest. |
| Genuine WSL Registry | Stopped with the guest. Backend `127.0.0.1:26058`, recorded Registry boundary `127.0.0.1:26060`. | `/srv/veritrace-genuine03/registry/store` and `/srv/veritrace-genuine04-execute/checkpoint/final-registry-and-app.tar` inside `VERITRACE-LAB`. |
| Genuine WSL Anvil | Stopped with the guest. Backend `127.0.0.1:28545`, recorded RPC boundary `127.0.0.1:28544`. | `/srv/veritrace-genuine04-execute/checkpoint/final-genuine-chain.state`, the retained block-2 checkpoint. |
| Historical Windows-native Registry and Anvil | Stopped. Registry `127.0.0.1:26060`, Anvil `127.0.0.1:28545`. The block-29 preservation and failed restricted restart remain historical records. | `.cache/veritrace-p0307/runs/20261203-155746-a57902da/registry` and `anvil`, with read-only snapshot copies under `.cache/veritrace-resume02-8d9c325789a9`. |
| Windows-native BCBCTI | Stopped. Last configured `127.0.0.1:18080`. | `.cache/veritrace-p040201/state` and `.cache/veritrace-p040201/run-37508e03a0`. The integrated laboratory descriptor remains local. |
| Windows-native Asset Explorer | Stopped. Last configured `127.0.0.1:15100`. | `.cache/veritrace-p0309/runs/explorer-10df9164e3`; the patched sources and packaged output are under `.cache/veritrace-p0309`. |

These state locations are on this Windows machine. Cloud can build disposable equivalents from the pinned source, patch and dependency records. Replaying either historical genuine chain or the original package requires owner-controlled access to the original host or an authorized transfer of verified checkpoint copies and an approved read-only environment. Keep the original stores, signing material, browser profiles and VHDX files on the host. [Published historical verification record](../evidence/C0_LOCAL_VALIDATION/P24_HISTORICAL_COMPATIBILITY_RESULTS.json)

## Reproduce the last qualified regression

The results below are the archived qualification of product tree `cb3e857e5b84812fd27676d4dffe741d04f407ed`. This publication turn ran Git and host observations only. No regression or genuine operation was repeated.

| Scope | Archived result | Environment |
| --- | --- | --- |
| Full backend, keyless laboratory vault | 651 collected and passed | Isolated Ubuntu WSL 2, Python 3.12.3, PostgreSQL 16.16, pinned runtime and test wheels, loopback test doubles. |
| Full backend, encrypted laboratory vault | Same 651 cases collected and passed | Independent database fixture, `VT_TEST_VAULT_ENCRYPTION=1`, `LAB_ONLY_NOT_PD04`. |
| React | 661 passed | Pinned frontend lock and Vitest. `npm run build` passed TypeScript and Vite. ESLint checked 207 files with zero findings. |
| Chromium | Four live-console cases passed with zero axe findings. The standard suite collected 740, executed and passed 461, and recorded 279 configured skips. | Local preview and synthetic API responses. Host Chrome through `F03_CHROME`. |
| F04 companion, Codex defensive scope | 43 executed and passed, one of the original 44 unexecuted | Source pin `8dd8114a4f86de2c3372a22775e127b529de1d2e`, two named compatibility cases delegated to live PostgreSQL product tests. |
| Reference fixtures | 80 passed | Pinned Engine H, CTI and BCBCTI reference inputs in a separate Linux fixture. |

Use the qualification-runner branch for the preserved Windows-local orchestration source. It expects an isolated `VERITRACE-MEC06-TEST` fixture, the pinned `.cache/deployment-reference`, `.cache/vendor` and `.cache/soc-reference-qualification` inputs, and the two preregistered EXP-05 pilot inputs under `docs/research/EXP05_SYNTHETIC_PILOT`. Its original run labels were:

```powershell
py -3.14 -B docs/evidence/CODEX.LOCAL.PHASE.UNBLOCK/cloud_closeout_qa.py projection-full
py -3.14 -B docs/evidence/CODEX.LOCAL.PHASE.UNBLOCK/cloud_closeout_qa.py queue-full-encrypted
py -3.14 -B docs/evidence/CODEX.LOCAL.PHASE.UNBLOCK/cloud_closeout_qa.py queue-f04
py -3.14 -B docs/evidence/CODEX.LOCAL.PHASE.UNBLOCK/cloud_closeout_reference.py queue
```

For a new Cloud Linux fixture, reproduce the same scopes with the pinned lockfiles, PostgreSQL 16.16, and fresh disposable test databases inside the authorized isolated environment. From `product`, run `python -m pytest -q tests` with and without `VT_TEST_VAULT_ENCRYPTION=1`. Mount the reference support fixtures separately and run `tests/soc/test_p26_missing_evidence.py`, `tests/soc/test_p27_cti.py`, and `tests/soc/test_p28_bcbcti.py`. From `product/frontend`, run `npm ci`, `npm run build`, `npx vitest run --maxWorkers=2`, and Playwright with the `playwright.incidents.config.ts` and standard configurations. Use the pinned ESLint configuration and lock referenced in the qualification evidence. [Test identities and input checksums](../evidence/CLOUD_CLOSEOUT/CONSOLIDATED_REGRESSION.json)

**F04 reconciliation.** The owner reports that the unmodified companion suite on `80a1313` gives **42/44**. The two failures are `ImportError` on `veritrace.identity._Throttle` in `test_f04_api_auth.py`. The cumulative product replaced that process-local limiter with shared database accounting. Codex's **43 executed / 1 unexecuted** report used these exact delegations:

| Companion test in `security/f04/tests/test_f04_api_auth.py` | Product test in `product/tests/test_login_accounting.py` |
| --- | --- |
| `test_throttle_state_is_bounded_and_expires` | `test_throttle_state_is_bounded_and_expires` |
| `test_throttle_inflight_counts_against_limit` | `test_throttle_inflight_counts_against_limit` |

The defensive runner excluded the one direct CVE reproduction case. Keep that exclusion when recreating the 43-case result. The delegated count describes the compatibility harness and must be reported separately from the owner's unmodified 42/44 run.

## Cloud intake and unresolved work

The inspected Cloud tip was `feature/veritrace-cloud-phases` at `7aa6b56bc5d4e3fdde189315101a410ffd9243dc`. These additions remain outside the frozen cumulative product:

| Item | Published Cloud commit or report | Handoff boundary |
| --- | --- | --- |
| PRB-CL-26 | `043582fb8cc0654a9d3bbfca5f9fefcf9b04c688` | CTI-derived context alerts and withheld restricted results. Reconcile `cti_matching.py` with the cumulative audience and audit controls. |
| PRB-CL-27 | `1370234ebeb9436ef22fc76563300d647197f1e8` | Reproducible event cursor and coverage-labelled query. Preserve the cumulative event-list audit transaction behavior in `api_soc.py`. |
| PRB-CL-28 | `08289eceeef11d94b2dcc98aec14990b547f7c25` | CTI browsing and search. Reconcile route inventories and retain current audience, revocation and projection restrictions. |
| PRB-CL-29 | `08289eceeef11d94b2dcc98aec14990b547f7c25`; handoff at `7aa6b56bc5d4e3fdde189315101a410ffd9243dc` | Cloud's shared audit guard and call-site moves overlap the already-qualified cumulative audit changes in `api_soc.py`, `cti_access.py`, `cti_matching.py`, `soc_alert_actions.py` and `soc_incidents.py`. Review `audit.py` and `soc_audit.py` with those files, preserving the restricted CTI audit projection and `23505` regression test. |
| PRB-CL-30 | Owner-reported vault key-file check campaign, **four failures reproduced on `80a1313`** | Open and unqualified on the cumulative branch. The inspected `feature/veritrace-p18-post-c0` pin `b03e20b61f94e5e74a0bb586200599db9f896fbe` is the isolated PRB-CL-24 staging correction. No PRB-CL-30 fix identity was established during this publication task. |

The internal NLP queue supports durable vault-bound submission, replay, shared quota, and queued cancellation. Running-job lease and heartbeat, termination, recovery, fenced result persistence, review, and the two-process public-route R7/RL-08 qualification remain open. Keep the public NLP route disabled. The broader integration also retains PD-02 retention and attestation, PD-04 production key lifecycle, PD-06 and PD-07 AI and classification policy, PD-08 timing and independent science, OD-JCS-1, OD-I-8, CR-11 and P38. TLP:RED still requires an owner-approved original-source and permitted-use contract that distinguishes internal audience visibility from external sharing.

**AUTH-01:** Two conditional creations, zero consumed, balance unchanged. The authorization stays tied to its original candidate and service conditions. C6 remains unauthorized. This turn made zero genuine writes, STIX submissions or blockchain transactions, and preserved the retained services and stores. [Authorization ledger](../evidence/C0_LOCAL_VALIDATION/GENUINE_AUTHORIZATION_RECONCILIATION.json) · [Owner decisions](../product/BLOCKED_STORIES_REGISTER.json)

## Deliberately local paths

The JSON twin contains the retained path-only inventory. Raw test output and private evidence, original Windows and WSL runtime stores, signing material, credentials, database archives, browser state and alternate binary indexes stayed local. No sensitive staged file was found in the original indexes.

The owner controls access to those retained locations. The archive branches contain reviewed code, public-scope source metadata, and historical notes. No private runtime or evidence payload is included.

## Freeze

After this pair is pushed, Codex Local stops writing to the cumulative branch and all shared branches until explicit reassignment by the project owner. Retained services and data remain in their current state. No AUTH-01 allowance is consumed by the handoff.
