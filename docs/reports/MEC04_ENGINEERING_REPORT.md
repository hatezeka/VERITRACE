# MEC04 engineering report — receipt, event, genesis and Registry binding

**Track:** A (competition candidate), shared with Track B.
**Branch:** `claude/hopeful-ramanujan-wxxgeb`.
**Base:** published checkpoint `798bf2b`.

**Local checkpoints (not pushed):**

| Commit | Content |
|---|---|
| `3c6bb55` | Implementation |
| `d9ca70c` | Explicit confirmation policy |
| `06ad312` | Read-only operator observation commands |
| `78eabe4` | Optional batch anchoring and calibration-path test |
| (next) | Evidence and documents |

**Status:** MEC04 is implemented and verified against the **labelled TEST DOUBLE**. **Genuine runtime
validation is pending.** It is handed to Codex Local's single authorized calibration TAR and workflow TAR. P22,
P23 and P24 are not formally accepted. No canonical phase status changed, and the product acceptance
denominator is unchanged. MEC04 does not resolve every security control.

## 1. What changed

| Area | Result | Where |
|---|---|---|
| Receipt verification | Receipt must exist with `status 1`. Transaction hash, `contractAddress`, block and log containment must agree. The transaction must be a creation (`to` null) by `owner()`. | `registry/binding.py`, `veritrace_verify/chainbind.py` |
| Event binding | Exactly one non-removed `Updated(0, c)` among all of the TAR's `Updated` logs, read back with `getChecksum(0)`. Foreign logs are WRONG_EVENT; repeated checksums are NON_UNIQUE. The version index comes from the event, never from N−1. | same |
| Genesis identity | `VERITRACE_GENESIS_HASH` / trust `genesis_hash` is provisioned, never learned. A missing pin gives UNPINNED, never VERIFIED. Readiness compares only. | `config.py`, `api.py`, `cli.py registry observe-network` |
| Contract identity | Runtime code digest (observed genuine value) plus creation-code digest and length (source-derived). The constructor checksum is at `n+32..n+64`. | `binding.py`, `cli.py registry observe-creation` |
| Registry cross-check | Envelope, version history (bounded, exact bytes, unique `c`), REG09 receipt model and REG10 raw bytes. Any contradiction gives REGISTRY_MISMATCH. | `gateway._registry_crosscheck`, `veritrace_verify/mec04.py` |
| Confirmation policy | `LAB_ANVIL_INCLUSION`, chain 31337 only. The containing canonical block counts as one confirmation, with a block-hash recheck. The verifier requires an explicit declaration. Not production finality. | `config.py`, `chainbind.py` |
| Gateway completion and recovery | Retryable classes retry within the observation budget, then go to MANUAL_REVIEW. Nothing becomes VERIFIED by timeout. Reconciliation is read-only (`/TAR/find` by intent marker), the located envelope is recorded, and there is no blind re-post. | `gateway.py` |
| Verifier extension | Package v1 is re-derived end to end. Stages are reported separately (network, event, receipt, confirmation, producer reference, Registry cross-check, upstream kind). Producer references are compared, never trusted. | `veritrace_verify/` |
| Migration | `0003_chain_binding` is forward-only; 0001/0002 are byte-for-byte unchanged (hash test). Upgrade from the published schema is tested. Legacy rows stay `MEC03_V0`. | `migrations/` |
| Versioning and compatibility | Package v1, trust v1, `legacy-v0` profile (`VERIFIED_LEGACY_SCOPE`, exit 5). A v0 package is INCONCLUSIVE under MEC04 profiles. | `veritrace_verify/core.py`, `cli.py` |
| Console/API truthfulness | Eight assurance dimensions per intent (API `assurance`, console table). Only VALID is green. Simulated, pending, legacy and ambiguous states use warning or information tones; a VERIFIED state on the double is labelled `[TEST DOUBLE]`. | `registry/assurance.py`, `web/app.js` |
| Fixed-TAR authorizations | `VERITRACE_BATCH_ANCHORING=false` writes exactly one TAR per item. | `config.py`, `worker`, E2E |
| Engine C/K differential | 16 cases plus 17 genuine P04.01 commitments; 0 mathematical discrepancies; obligations O1–O6 for F01. | [differential](MEC04_ENGINE_CK_DIFFERENTIAL.md) |

The rules and the qualified upstream facts (observed vs source-derived vs inferred) are in the
[verification contract](MEC04_VERIFICATION_CONTRACT.md).

## 2. Verification

All results come from one clean clone at `78eabe4`, against the TEST DOUBLE
([regression results](MEC04_REGRESSION_RESULTS.json)).

| Run | Result |
|---|---|
| pytest | **208/208** (153 carried, 55 new) |
| E2E | **38/38**, including steps 7b (eight dimensions), 7c (receipt/event/confirmation evidence), 9f (package v1) and 13b–13f (no Registry-only, reverted, missing-receipt, wrong-index or route-contradiction success) |
| UI (real Chrome) | **20/20**, including no green external/final dimension and no green simulated anchoring checks |
| Recovery | **14/14** |
| `--require-genuine` guard | exit **3** |
| No-batch E2E | **33/33** |
| Legacy MEC03 package | `anchored`/`simulated-anchor`: INCONCLUSIVE/2 `LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE`; `local-integrity`: VERIFIED/0 with `genuine_anchoring false` |

The `legacy-v0` result on the MEC03 package is FAILED/1, and this is a limitation, not a defect. The MEC03
double instance is gone, and a different chain now answers at the same URL. Without a genesis pin, v0 trust
cannot tell the two chains apart, so it reports WRONG_CONTRACT. This is the motivating case for MEC04's
genesis pin.

**Acceptance matrix** ([JSON](MEC04_ACCEPTANCE_MATRIX.json)):

- 9 PASS: differential, migration, versioning, legacy non-reclassification, console truthfulness, PUB-01
  preservation, the 23 negative tests, regression, reproducibility.
- 9 PARTIAL: receipt, event, genesis, Registry routes, confirmation, gateway, reconciliation, verifier,
  genuine readiness. Each is implemented and passing on the double, with genuine confirmation outstanding.
- 2 NOT_VERIFIED: the creation-code pin, and genuine runtime validation.

## 3. Defects found and corrected this session

Ten items in total (details in the regression results):

- **Product defects (4):**
  - The assurance assessment returned HTTP 500 (dimension-order assertion).
  - Binding checks were recorded only on failure, which hid successful dimensions.
  - A missing confirmation policy defaulted to the laboratory rule in the verifier.
  - Each item wrote an extra batch TAR, which conflicted with single-TAR authorizations.
- **Presentation defect (1):** a VERIFIED state on the double rendered green. It was found by screenshot
  review.
- **Harness defect (1):** the differential decoded `bytes32` as a string, and it carried pre-written findings
  that contradicted the observations. Those findings were removed, and the findings are now written from
  observed output only.
- **Test or fixture expectation corrections (4):** product unchanged.

## 4. Security

- No upstream write API is exposed, and no secrets are in the diff or the evidence. The trust file holds
  public keys and URLs only.
- No GPL upstream bytecode is vendored, only digests. The test double's creation code is a labelled
  synthetic string.
- No new dependency.
- Internal RFC 8785 integrity stays separate from Registry lexical integrity.
- D-REG-01/02/03 are detected and contained, **not fixed**.
- A known residual: the gateway and the verifier carry identical Keccak-256 copies, so a defect in that
  primitive would be shared. The topic and selectors are cross-checked against genuine P04.01 logs, which
  limits the risk.
- Product key trust binds by purpose only, not by tenant or validity window (differential O5 context).
  Recorded here, not changed.

## 5. Not done, and why

- **Genuine runtime:** no Docker daemon, .NET or Compellio lab in this workspace, and no authorization to
  start one. See the [handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md).
- **No production confirmation policy** (P22/P24 decision).
- **No push, merge or pull request** (requires separate developer authorization).
- **Engine K was not modified;** the F01 obligations are listed instead.
- **No React frontend** (forbidden by the directive; DEV-MEC03-6 remains).
- **No new laboratory campaign.**

## 6. Codex Local

**Codex Local can proceed** with its single calibration TAR and single workflow TAR on a newly started
disposable lab, following the [handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md). Its preconditions and abort
conditions apply.

**Blocking precondition:** the candidate `78eabe4` is a local checkpoint. Codex Local needs it published (or
bundled) under separate developer authorization before it can check it out.
