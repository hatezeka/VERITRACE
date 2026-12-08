# F04 engineering report: security hardening, dependency qualification and defensive engineering

| | |
|---|---|
| Package | F04 (primary phase P35; supporting phases P10–P13, P16, P18, P22–P24, P31, P34, P37, P38) |
| Branch | `feature/veritrace-security-hardening` (local, created at the baseline; **nothing committed or pushed**) |
| Baseline | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02 published candidate). Product tree `dfb7b9c4…` was verified. |
| Workspace | Cloud Linux. PostgreSQL 16.15 isolated cluster (loopback, SCRAM). Python 3.13.18. Labelled Registry/RPC **TEST DOUBLE** only. Package network unavailable. |
| Dates | 7–8 December 2026 (CET) |

## 1. Outcome

F04 found and corrected five application weaknesses that are reachable through the product API. It hardened the evidence vault. It confirmed on this cluster that PostgreSQL 16.15 allows a row-security side channel to a runtime role with raw SQL. It produced a reproducible inventory and SBOMs, and it delivered one tested integration patch.

The 315 original tests pass on both the baseline and the candidate. All of the following were re-run on the candidate and pass in full:

| Suite | Result |
|---|---|
| End-to-end workflow | 42/42 |
| Recovery | 14/14 |
| UI walkthrough | 20/20 |

**P35 is not formally complete.** Its canonical prerequisites are still open: genuine runtime, P34 deployment and PD-04.

## 2. Method

1. **Baseline.** The baseline commit and product tree hashes were verified. The original suite was run on real PostgreSQL: 315 passed, exit 0, 158.75 s.
2. **Probes before fixes.** Observation-only probes were run against a real uvicorn server (`security/f04/probes`) to test each hypothesis on the unmodified baseline. One hypothesis was **refuted**: deep JSON nesting within the 16 KiB bound is parsed without error by Python 3.13, so it is not a defect.
3. **Corrections in a candidate.** Corrections were made in an isolated detached worktree. The candidate was regression-tested and then exported as an exact patch. A fresh checkout of the baseline plus the patch reproduces the candidate byte for byte.
4. **F04 test suites.** There are 44 tests in four suites. Their expected outcomes are set from the control requirement, not read back from the implementation. They run against either tree through `VT_PRODUCT_ROOT`.
5. **Mutation testing.** A targeted mutation harness (36 mutants) checks that the tests can detect the removal of each defensive check.
6. **Advisory lookup.** No scanner was available, and the PyPI, OSV and GitHub advisory APIs were refused from the shell. Advisories were therefore looked up through web search of the GitHub/OSV, GitLab and vendor advisory pages. Every result is labelled search-based.

## 3. Findings and corrections

| ID | Severity | Reachability | Before → after |
|---|---|---|---|
| F04-APP-01 Login throttle race | MEDIUM | Confirmed (API) | 20 of 20 concurrent wrong passwords evaluated (limit 5) → 5 evaluated, 15 refused |
| F04-APP-02 Unbounded throttle state | LOW | Confirmed (API) | One key kept per unknown username → fixed-size keys, pruning, cap 65,536 |
| F04-APP-03 Unbounded concurrent scrypt | MEDIUM | Confirmed (API) | +993 MiB at 32 concurrent → +161 MiB with bound 4 **and** `MALLOC_ARENA_MAX=2` (code alone 545 MiB; setting alone no effect; per process) |
| F04-APP-04 Duplicate JSON keys | LOW | Confirmed (API) | Login authenticated to the last-wins tenant → 400 `DUPLICATE_KEY` |
| F04-APP-05 Any media type accepted | LOW | Confirmed (API) | `text/plain` login 200 → 415 |
| F04-VLT-01 Vault follows symlinks; FIFO blocks | LOW | Local vault write only | Baseline blocked until killed → refused at once |
| F04-VLT-02 Staging create mode | INFO | Not exploitable (baseline passes) | Hardened to `O_EXCL`, `O_NOFOLLOW`, 0600 |
| F04-GW-01 Registry envelope last-wins JSON | LOW | Not verified (static) | Recommendation; gateway left to MEC05 |
| F04-DEP-01 PostgreSQL 16.15 (52 CVEs fixed in 16.16) | HIGH | **Confirmed with raw SQL only** | CVE-2026-120154 side channel observed (22012 vs 42501). Upgrade BLOCKED here. |
| F04-DEP-02 OpenSSL 4.0.2 in cryptography wheel | MEDIUM | Not reachable (Ed25519 only) | Upgrade BLOCKED (package network) |
| F04-DEP-03 System OpenSSL 3.5.9 | LOW | Not reachable | Environment update |
| F04-DEP-04 Unused PyJWT and python-multipart | LOW | Not reachable | Remove from lock |
| F04-DEP-05 diskcache CVE-2025-69872 (B03) | MEDIUM | Not reachable as recorded (static) | Carried from D03; reachability narrowed |
| F04-DEP-06 / -07 Lock not hash-pinned; image provenance | LOW | Provenance limitation | Recommendations |

**Counts.** Application and dependency findings: CRITICAL 0, HIGH 1, MEDIUM 4, LOW 7. There is also 1 informational hardening item and 2 supply-chain provenance items.

**Database qualification** (catalog-wide, so future objects are covered):

- No runtime role has superuser, BYPASSRLS, CREATEDB, CREATEROLE or role membership.
- The runtime role has no TEMP or CREATE privilege.
- Every SECURITY DEFINER function is pinned, owned by the definer and schema-qualified, with no PUBLIC EXECUTE.
- Every `vt` table enables and forces RLS.
- Every policy is PERMISSIVE and tenant-bound, so CVE-2026-116311 does not apply.
- A cross-tenant INSERT into every insertable table is refused with 42501.
- The connection pool does not leak tenant context, and rollbacks hold.

## 4. Supply chain

| Item | Result |
|---|---|
| Product runtime closure | 21 packages (9 direct). License and RECORD hash recorded. Shadowed duplicates noted. |
| Lock sources | 20, read with `git show` from published commits |
| Unique identities | 85 PyPI, 562 npm, 69 NuGet, 6 container images |
| Models | 2 GGUF models pinned by B03.01 (Hugging Face revision and SHA-256; tokenizer embedded in the file). Not re-hashed: the weights are not here. |
| SBOMs | CycloneDX 1.5, product runtime and repository aggregate, both **byte-reproducible** |
| Advisory coverage | Product Python runtime: search-based, no advisory affects the installed versions. npm, NuGet and images: **NOT_ASSESSED** (no route). |

## 5. Tests

| Suite | Baseline | Candidate |
|---|---|---|
| Original product tests | 315/315, exit 0 | 315/315, exit 0 |
| F04 suite (44) | 31 pass, **12 fail** (1 deselected: it blocks) | **44/44**, exit 0 |
| Reachability probes | Findings observed | Corrected |
| Mutation (36) | — | 35 killed (34 by failing tests, 1 by timeout); 1 survivor, M19: a **test gap, not equivalent** (see §9) |
| E2E / recovery / UI | MEC04.02: 42 / 14 / 20 | 42/42, 14/14, 20/20 |

**Corrective iterations** (all kept in `docs/evidence/F04/ITERATIONS.txt`):

| Iteration | What happened |
|---|---|
| ITER-00 | The cluster stopped while idle and was restarted. |
| ITER-01 | A test regex was wrong. |
| ITER-02 | A **product defect in my own first candidate**: a FIFO blocked the open. Fixed with `O_NONBLOCK`. |
| ITER-03 | Mutation run 1 had three survivors and one invalid mutant. Two test gaps were closed, and source files were escaped to ASCII. |
| ITER-04 | The recovery script was run without the lab environment variable exported. |

## 6. SC-01 to SC-20

The denominator is 20, and the identities from `SECURITY_CONTROL_CATALOG.json` are preserved.

| | PASS | PARTIAL | FAIL | BLOCKED | NOT_VERIFIED |
|---|---|---|---|---|---|
| Baseline | 4 | 9 | 1 | 4 | 2 |
| With patch | 6 | 9 | 0 | 4 | 1 |

`F04_SECURITY_CONTROL_MATRIX.json` gives, for each non-PASS control, the unresolved requirement and its owner. Static inspection is never counted as runtime acceptance.

## 7. Limits and boundaries

- All upstream behaviour comes from the labelled TEST DOUBLE.
- F04 made 0 genuine Registry writes, 0 STIX submissions and 0 chain transactions. No Codex Local authorization was used.
- No other branch, frozen AI candidate, holdout or dataset was modified.
- No dependency was upgraded: the package network is unavailable, and no blind upgrades were made.
- Prompt injection is reduced and made observable. It is not eliminated.
- Production security is not claimed from test counts.

## 8. Deliverables

Everything is under `docs/security/F04/`, with raw evidence in `docs/evidence/F04/` and code in `security/f04/`. Integrity is covered by `SHA256SUMS`.

## 9. F04.PUBLICATION corrections and additions (8 December 2026)

1. **M19 was mislabelled.** Earlier it was called "equivalent for conforming clients". `m19_declared_length_probe.txt` shows it is **not equivalent**:
   - A client that declares `Content-Length: 2000000` and sends 10 bytes gets 413 in 0.0 s from the patched candidate.
   - The mutant and the published baseline both hold the connection with no response for at least 3 s.

   M19 is therefore a **test gap**. The 44-test inventory is left unchanged, and a follow-up test is handed to Master Engineering.
2. **Memory effects separated.** A 2×2 factorial (`scrypt_memory_factorial.txt`) shows that `MALLOC_ARENA_MAX=2` alone has no effect (993 MiB at 32 concurrent), the code bound alone gives 545 MiB, and both together give 129–161 MiB. The original 993 MiB and 161 MiB observations are preserved with their workload. Repeat runs vary by about ±40 MiB.
3. **Scope of rate limits.** The throttle and the verification bound are **per process**. No distributed rate-limiting guarantee is claimed.
4. **PostgreSQL finding** is restated against the official sources (CVE page, 16.16 release notes, 12 November 2026 announcement), with version, app-role reach, API reach, CVSS (4.3) and project risk kept separate. A Codex Local upgrade handoff is prepared. No upgrade was performed or authorized.
5. **Regression re-verified** on a fresh clone of `b70c1af` plus the patch (product tree `645fd3c4…`): 315/315 (exit 0) and 44/44 (exit 0). E2E, recovery, UI and mutation evidence are reused because the product tree is byte-identical.
6. **Components versioned** by file digest (`security/f04/COMPONENTS.json`), with integration contracts in `F04_COMPONENT_INTEGRATION_CONTRACTS.md`. None is activated in the product.
