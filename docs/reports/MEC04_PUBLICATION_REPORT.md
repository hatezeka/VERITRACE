# MEC04.PUBLICATION report — secure verification core publication and genuine-runtime handoff

**Authorization:** the developer's MEC04.PUBLICATION directive (focused qualification, conditional non-force
push of `claude/hopeful-ramanujan-wxxgeb` only).

**Outcome:** the publication checks passed after one fail-closed key-trust correction. The branch is pushed
without force. **Genuine Compellio or blockchain verification has not occurred.** P22, P23 and P24 are not
complete. The canonical architecture and the acceptance denominator are unchanged.

## 1. Commit ancestry and product identity

Linear history on top of the expected remote head. The remote was verified at
`798bf2bdfc1099ff20f7e0e92a080e30c314ea1c` immediately before pushing.

| Commit | Content |
|---|---|
| `3c6bb558508e494560a313debb0f15e4e969798e` | MEC04 implementation |
| `d9ca70c9f18447cf8d5dcaa98c9f4b324653566a` | explicit confirmation policy |
| `06ad31262e1023c85f16edd1db9d222ec0edee72` | read-only observation commands |
| `78eabe4298b744458793a2689ccfb2edbe7da08c` | batch-anchoring option (MEC04 tested candidate) |
| `455ec33318a20d60b6cdc260c0fb92b54b7ec9f5` | MEC04 evidence and documents (product tree = `78eabe4`, verified) |
| `de769d03980c337a2ed00c818feb43f8df659dc6` | **MEC04.PUBLICATION:** tenant-scoped signer trust (fail-closed correction) |
| `70c3303212a12e1db5775e0ab60c2f7714320dfb` | **MEC04.PUBLICATION:** creation-only scope and migration 0003 restriction tests — **tested product candidate** |
| *(publication commit)* | this report, the handoffs, publication evidence and manifests; product tree unchanged |

**Product tree identity:** `git rev-parse 70c3303:product` = `520dd4d2f24f355c70e5e7b159a4118aca9f3e07`. The
publication commit has the same product tree. `455ec33` had the MEC04 tree `a123cdf8…` (= `78eabe4`).

**Migrations:**

| File | SHA-256 | Status |
|---|---|---|
| `0001_foundation.sql` | `8e049118…c75c` | identical to published MEC03 `798bf2b` |
| `0002_upstream_kind.sql` | `0e4e89b8…5ac9` | identical to published MEC03 `798bf2b` |
| `0003_chain_binding.sql` | `d4a56ee5…60ba` | unchanged since `3c6bb55` |

## 2. Regression qualification (one clean clone at `70c3303`, against the labelled TEST DOUBLE)

| Gate | Result | Exit |
|---|---|---|
| pytest | **217/217** (153 MEC03 historical + 55 MEC04 + 9 publication) | 0 |
| E2E | **40/40**: the 38 MEC04 checks plus 12e and 12f (tenant-scoped trust); 5 login records included | 0 |
| UI walkthrough | **20/20** | 0 |
| Recovery | **14/14** (4 login records included) | 0 |
| Single-TAR E2E (`VERITRACE_BATCH_ANCHORING=false`) | **35/35** (the reported 33 plus 12e and 12f); exactly one intent for the workflow evidence | 0 |
| `--require-genuine` guard | refuses the double | 3 |
| Engine C/K differential | 16 cases and 17 genuine commitments; dispositions identical to `78eabe4` | 0 |
| 23 negative cases | all mapped to 35 passing pytest cases (`10_negative_case_mapping.json`) | — |
| Calibration rehearsal | UNPINNED → pins → API-only restart → read-only reconcile → VERIFIED, 1 DISPATCH | — |

**Reported inventories at `78eabe4` versus the publication candidate:**

| Inventory | At `78eabe4` | At `70c3303` |
|---|---|---|
| pytest | 208 | 217 |
| E2E | 38 | 40 |
| Negative cases | 23 | 23 |
| UI | 20 | 20 |
| Recovery | 14 | 14 |
| Single-TAR E2E | 33 | 35 |

The MEC04 run evidence at `78eabe4` (`docs/evidence/MEC04/`) is preserved as history.

**Uniqueness.** Only the 217 pytest cases are unique tests. The E2E, UI, recovery and single-TAR runs are
overlapping workflow executions.

**Historical test preservation.**

- All 153 MEC03 test IDs and all 208 MEC04 test IDs are present at the candidate (0 missing).
- No assertion line was removed from a MEC03 test file.
- The only edits to historical test files replace the fixture *builders*: v0 trust became the v1
  `trust_doc` with tenant scope, and the settings gained pins. The assertions run unchanged against the new
  formats.
- v0-trust coverage moved to explicit tests (`test_v0_trust_is_unscoped_and_accepted_only_in_legacy_scope`,
  `test_legacy_package_cannot_satisfy_mec04_profile`).

**The four changed expectations, reviewed individually.** None of them weakens a mandatory assertion or
removes regression coverage.

1. **Legacy record test (new in MEC04).**
   - Before: it expected `LEGACY_UNBOUND_NOT_CONFIRMED` for a TEST DOUBLE row.
   - Correct: `SIMULATED_COMMITMENT_TEST_DOUBLE`, because PUB-01 simulation takes precedence.
   - The legacy-genuine case is asserted separately (`test_upgrade_from_published_mec03_schema`). The
     correction is stricter: it pins PUB-01 precedence.
2. **Reconcile count (new in MEC04).**
   - Before: it counted every TAR, including the automatic batch TAR.
   - Now: it counts TARs carrying this intent's marker.
   - The no-duplicate assertion is unchanged and now targets the right object.
3. **`receipt_reverted` fixture (new mode).**
   - Before: it removed the contract effect, so it was caught as WRONG_CONTRACT and never exercised a
     reverted receipt.
   - Now: it flips only the receipt status. The no-effect case stays covered by `ack_without_commit`.
4. **UI green-tone check (new in MEC04).**
   - Before: it required no green row at all.
   - Correct: local integrity and signature are product-side recomputations and legitimately VALID. The check
     still forbids green for every external dimension and the final disposition.

The historical failures and corrective iterations (items 1–14) are preserved in
`MEC04_REGRESSION_RESULTS.json`.

## 3. Genuine-verification boundary

| Control | Evidence (TEST DOUBLE) |
|---|---|
| A simulated commitment cannot produce genuine VERIFIED | E2E 10a (INCONCLUSIVE/2), 10b (VERIFIED_SIMULATED/4), 10c (FAILED/1); `test_test_double_boundary` |
| `--require-genuine` rejects the double | exit 3 before any write |
| Missing genesis prevents VERIFIED | N14 (gateway `MANUAL_REVIEW INDETERMINATE:UNPINNED`; verifier `UNPINNED_TRUST_REFERENCE`) |
| Missing or unsuccessful receipt prevents VERIFIED | N01, N02; E2E 13c, 13d |
| Missing, contradictory or ambiguous event prevents VERIFIED | N06–N10; E2E 13b, 13e |
| Missing confirmation policy does not select the laboratory default | N19 (`CONFIRMATION_POLICY_NOT_APPROVED`) |
| Insufficient confirmation prevents VERIFIED | N18 |
| Untrusted package references cannot establish trust | N23 (`CONTRADICTORY_PRODUCER_REFERENCE`) |
| Registry HTTP success alone cannot establish a commitment | N09; E2E 13b |

This is implementation evidence against a labelled double, not genuine runtime qualification.

## 4. Creation-only scope

The supported scope is **initial TAR creation only**: Registry version 1, with `Updated(0, c)` in the
creation transaction.

- Later versions on an already-created TAR do not disturb the creation binding.
- Existing-record version updates are unsupported and fail closed (verifier `WRONG_VERSION`, gateway
  `REGISTRY_MISMATCH`). The product issues no updates.
- Repeated commitments and ambiguous versions are never VERIFIED.
- There is no N → N−1 mapping.

See the verification contract §8.

## 5. Identity references and confirmation

| Reference | Value | Status |
|---|---|---|
| Deployed runtime code | 5,727 B, `20f41f90…` | observed in genuine P04.02 |
| Creation code | 8,690 B, `e3da2f68…` | **source-derived; NOT_VERIFIED** until the calibration TAR |
| Genesis | — | provisioned from `lab.py start`, never learned |
| Transaction, receipt, event, block | — | observed per commitment, never configured |

`LAB_ANVIL_INCLUSION` applies only to the isolated Anvil chain 31337 and is not production finality.

## 6. Key trust and security findings

**Assessment.** The existing laboratory trust did **not** confine the workflow to one tenant. At `78eabe4`, a
trust file scoped to another tenant still authorized this tenant's signer
(`docs/evidence/MEC04_PUBLICATION/KEY_TRUST/verify_other_tenant_at_78eabe4.json`: VERIFIED_SIMULATED, exit
4). On a genuine network, the same path would give a cross-tenant VERIFIED.

**Correction `de769d0`** (narrowest fail-closed change):

- Every trust v1 key carries an explicit `tenant_scope`.
- Out-of-scope keys are UNTRUSTED; unscoped keys authorize nothing.
- The manifest tenant must match the inventory subject.
- `export-trust --tenant-id` exports one trust file per tenant, and the producer-hosted run scopes keys to the
  caller's tenant.
- Evidence: 6 tests and E2E 12e/12f.

**Open findings (preserved, coordinated with F01):**

- No validity-period binding.
- Identical Keccak implementations in the gateway and verifier.
- PD-04 open; no production key-management approval.

**Pre-existing defect found (not fixed): DEF-PUB-01.** Under the SEC-MEC03-01 ordering, the
`vt.admin_tenant_by_slug` EXECUTE grant to `veritrace_owner` was absorbed into the new owner at
`ALTER OWNER`. Owner-side slug lookups (`audit verify --tenant`) therefore fail with 42501. This does not
widen privileges, and the MEC04 workflow does not use the function. The fix needs a forward-only migration,
deferred to a later authorized change.

**Publication security review** (full candidate history `798bf2b..HEAD` and all evidence, ZIP contents
included):

- Checked and absent:
  - the 14 laboratory password and secret values;
  - 12 Ed25519 private seeds in 3 encodings;
  - well-known Anvil development keys;
  - bearer, GitHub and AWS token patterns;
  - private AI evaluation markers;
  - database dumps.
- Generated files: none (`__pycache__`, `node_modules`, `.env`, credentials).
- Restricted third-party bytecode: none.
  - The only EVM-looking literal is the TEST DOUBLE's synthetic runtime code (a generic `6080604052`
    prologue followed by a label).
  - Upstream DCAP code appears only as digests (GPL-3.0 code is referenced, not vendored;
    `docs/integrations/THIRD_PARTY_NOTICES.md` covers it).
- New dependencies: none. Licences: no third-party material added.

## 7. Evidence manifests and excluded artifacts

| Directory | Manifest | Excluded ZIPs |
|---|---|---|
| `docs/evidence/MEC04/` | `SHA256SUMS`, 61 entries, verified | 8 ZIPs in `EXCLUDED_ARTIFACTS.sha256`, present locally and matching |
| `docs/evidence/MEC04_PUBLICATION/` | own `SHA256SUMS` | own `EXCLUDED_ARTIFACTS.sha256` |

**A recorded digest does not establish availability.** The ZIP packages exist only in the cloud workspace
that produced them, are git-ignored, and are not published. Force-adding them was not authorized. They are
synthetic and reproducible by re-running the E2E. A separate bundle of the synthetic packages was handed to
the developer for safekeeping. It is not published.

## 8. Acceptance counts (`MEC04_ACCEPTANCE_MATRIX.json`)

Criterion IDs were assigned at publication in the original order; no status changed.

| Status | IDs | Count |
|---|---|---|
| PASS | AC-MEC04-09, 10, 11, 12, 13, 14, 15, 16, 17, 21, 22 | **11** |
| PARTIAL | AC-MEC04-01, 02, 03, 04, 05, 06, 07, 08, 20 | **9** |
| FAIL | — | **0** |
| BLOCKED | — | **0** |
| NOT_VERIFIED | AC-MEC04-18 (creation-code pin), 19 (genuine runtime validation) | **2** |

Before publication the counts were 9 PASS, 9 PARTIAL and 2 NOT_VERIFIED, with no IDs. AC-MEC04-21
(tenant-scoped trust) and AC-MEC04-22 (creation-only fail-closed) were added with their evidence.

## 9. Legacy compatibility

- Legacy records stay `LEGACY_UNBOUND_NOT_CONFIRMED`.
- v0 packages are INCONCLUSIVE under `anchored` and `simulated-anchor`.
- `VERIFIED_LEGACY_SCOPE` (exit 5) exists only under `legacy-v0`.

**Published MEC03 package, re-checked:**

| Profile | Result | Why |
|---|---|---|
| `legacy-v0` | FAILED/1 | A different chain now answers at the former endpoint, and v0 trust has no genesis pin to detect it (WRONG_CONTRACT). The historical trust was **not** altered. |
| `local-integrity` with v0 trust | INCONCLUSIVE/2 (was VERIFIED/0) | v0 trust carries no tenant scope |

## 10. Codex Local

[Handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md):

- full tested commit, product-tree check, dependencies, PostgreSQL 16 and migration commands;
- genuine configuration with `VERITRACE_BATCH_ANCHORING=false`, which allows exactly one TAR per item
  (verified in P9 and the rehearsal);
- trusted genesis and digest references, the receipt and event procedure, the confirmation policy,
  tenant-scoped verifier commands, abort conditions and limitations.

**All publication-side and product-side preconditions are met.** Codex Local must still confirm its local
authorization, a new disposable lab, and the WSL2 or Linux runtime. No TAR write was consumed in Cloud.

[F01 handoff](../handoff/MEC04_F01_INTEGRATION_HANDOFF.md): versioned identities and O1–O6. The agreement
it reports covers only the 16 cases and 17 commitments, not full Engine C/K equivalence.

## 11. Not claimed

- Genuine Compellio or blockchain verification.
- Formal completion of P22, P23 or P24.
- Production finality.
- Production key-management approval.
- Upstream defects being fixed.
- Competition outcome.
