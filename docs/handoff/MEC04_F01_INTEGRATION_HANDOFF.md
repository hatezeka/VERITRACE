# MEC04 → F01 integration handoff: Engine C / Engine K versus the product verification core

**Purpose:** give F01 (the mathematics owner) a versioned, reproducible basis for the six follow-up items O1–O6.
This document **does not** modify the mathematics branch, and it **does not** claim that Engines C and K are
equivalent to the product. The agreement it reports covers only the 16 cases and 17 commitments listed.

## 1. Versioned identities

| Artifact | Identity |
|---|---|
| Reference branch | `origin/research/veritrace-mathematics` @ `abc5b7a4b4e5594502e04742524b4d075ae79ffb` (read-only, extracted with `git archive`) |
| `c03/src/veritrace_c03/verifier.py` (Engine K) | SHA-256 `4169988b58ddf55bee6a52ede41251649c7814bf4ef61654fee4045851580561` |
| `c03/src/veritrace_c03/trustconfig.py` | `34a83b5168e7dd3db939bfd83670ddfd7d210db3f45be12865fd4da0bf8f2347` |
| `c03/src/veritrace_c03/workflow.py` | `abb0133aed6b05dbc196b941d3417dacdfb1ef94880a36282abfa96774b64052` |
| `src/veritrace_math/registry.py` (Engine C) | `e5bdbbfcad56cc05c12eb11bb5dbb20654ee1497e9188220754124be7fac12b9` (identical in the product) |
| `src/veritrace_math/jcs.py` | reference `d99095f3…0304`; the product copy differs only in selecting the DEV-MEC03-4 serializer when `rfc8785` is absent |
| Product candidate | `70c3303212a12e1db5775e0ab60c2f7714320dfb`, product tree `520dd4d2f24f355c70e5e7b159a4118aca9f3e07` |
| Harness | `product/scripts/engine_ck_differential.py` (SHA-256 `5bd1d792…3d71` at the candidate) |
| Result | `docs/evidence/MEC04_PUBLICATION/DIFFERENTIAL/ENGINE_CK_DIFFERENTIAL.json` (`a9953380…a4c6`) |
| Contract | [MEC04 verification contract](../reports/MEC04_VERIFICATION_CONTRACT.md) |

## 2. Reproduction

```bash
git archive origin/research/veritrace-mathematics prototypes/mathematical-engines | tar -x -C /tmp/mathref
cd product && PYTHONPATH=src python3 scripts/engine_ck_differential.py \
  --package <MEC04 v1 package.zip> --trust <trust v1 JSON> \
  --reference /tmp/mathref/prototypes/mathematical-engines --out out.json
```

The genuine P04.01 section reads `docs/evidence/P04.01`. Engine K's module attribute `P0401` is redirected
in the imported copy only; the reference file is untouched.

## 3. Results to carry forward (unchanged between `78eabe4` and `70c3303`)

| Group | Count | Note |
|---|---|---|
| Cases | 16 | 5 equivalent, 7 scope differences, 3 classification discrepancies, 1 unsupported capability, 0 mathematical discrepancies |
| Genuine P04.01 commitments | 17 | Product root-slice rule: 17/17 MATCH. Engine C REGISTRY_STORED_TEXT: 17/17 VALID. Engine C ORIGINAL_BYTES: 16/17 VALID. Engine K with no approved representation: 17/17 INDETERMINATE |

The per-case table is in [MEC04_ENGINE_CK_DIFFERENTIAL.md](../reports/MEC04_ENGINE_CK_DIFFERENTIAL.md).
MEC04.PUBLICATION changed the product verifier's signer-trust rule (tenant scope). The differential's
dispositions did not change, because its trust file is scoped to the package's tenant.

## 4. Obligations for F01

| ID | Obligation | Product position meanwhile |
|---|---|---|
| O1 | Schema-aware (nested) raw-digest binding in Engine K, or a recorded adapter, for `veritrace.evidence-manifest/v1` | The product checks `original.sha256` directly |
| O2 | Decide whether a verifier may accept a non-canonical manifest representation (case L3) | The product requires the stored bytes to be canonical (stricter) |
| O3 | Receipt, transaction, event, genesis-at-read and confirmation evidence in Engine K's external model, or a declaration that Engine K stays an offline comparator | The product implements contract §2 |
| O4 | Align the outcome vocabulary for an untrusted signer and an untrusted network (L5, E4) | No false acceptance on either side |
| O5 | Reconcile the trust models: address pin vs code-identity pin; declared vs observed version index. Also tenant and validity binding of keys: Engine K binds both, while the product now binds tenant only | Product: code-identity pins, observed index 0, tenant-scoped keys; validity open (PD-04) |
| O6 | Ratify the Registry representation rule that the product's P04.03L root-slice rule and Engine C's REGISTRY_STORED_TEXT already agree on for 17/17 genuine commitments | The P04.03L rule stays in force |

Cryptographic policy corrections beyond the narrow MEC04.PUBLICATION tenant-scope fix are coordinated with
F01:

- validity periods;
- replacing the duplicated Keccak implementation with one independently tested primitive;
- the production key policy (PD-04).
