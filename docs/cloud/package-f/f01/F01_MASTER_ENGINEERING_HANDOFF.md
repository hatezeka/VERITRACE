# F01 → Master Engineering handoff

The F01 package is published on its own branch, `feature/veritrace-f01-mathematical-engine`. The code commit is `beb67c0fba42d1381fa6d4e60a8e7ef99a14a423`; the records commit is its direct child. The parent is `research/veritrace-mathematics@abc5b7a`.

## 1. Actions, in priority order

1. **Re-vendor Engine F into the product.** Priority: F01-CRY-01, HIGH.
   - Copy `prototypes/mathematical-engines/src/veritrace_math/signature.py` byte-identical to `product/src/veritrace_math/signature.py`. The product copy is currently identical to the defective reference.
   - Re-run the product suite.
   - The change only adds rejections: non-canonical A or R, and S ≥ L. No canonically encoded valid signature changes outcome (Wycheproof 210/210).
2. **Re-vendor Engine E** (`merkle.py`) byte-identical.
   - The change only adds rejections and totality: bool, non-integer and over-uint64 sizes, oversized proofs, sets and generators. A missing consistency root now reports MISSING.
   - Check that no product caller passes a proof as a generator. Lists and tuples are required.
3. **Re-vendor Engine B** (`jcs.py`). Keep the product's MEC03 fallback block (lines 34–39 in the product copy) and take everything else from F01.
   - The default admission now rejects integer-valued tokens that would be silently rounded in any spelling.
   - It admits integer spellings of values whose shortest form uses an exponent, such as `1e23` written out as digits.
   - Re-run the product JCS and intake tests. `C01-LEGACY/0` is available if preserved evidence must be reproduced bit for bit.
4. **Engine K differential runs.** Use `veritrace_f01.k_obligations.product_comparator_policy()`. The expected outcome is that the MEC04 L3, L5 and E6 classification differences disappear, while E7 stays out of scope (O3).
5. **MEC05 owner (F01-G-01).** Optionally run Engine G's O(1) no-incoming-edge test and the DUPLICATE binding check before the region query. This removes over-refusals and refused idempotent retries. It is not required for integrity.
6. **Engines H and J.** Follow `F01_INTEGRATION_CONTRACTS.md`. Both need persistence. H also needs the PD-08 inputs. J needs PD-08, measured distributions and explicit write authorization.
7. **OD-I-8.** Put `F01_OD_I_8_RECOMMENDATION.md` (Option C) to the developer and P32. If C is chosen, add the ENT-TRUST observation-binding field (a schema change).
8. **Crypto stack (F04-DEP-02).** Install `cryptography==51.0.1` (OpenSSL 4.1.1) and re-run `f01/tests/test_f01_crypto_reference.py`. Also install `rfc8785==0.1.4` and `hypothesis==6.170.28`, then re-run the historical suites without the compatibility tools.

## 2. Reproduce

```bash
git fetch origin feature/veritrace-f01-mathematical-engine research/veritrace-mathematics
git worktree add /tmp/f01 origin/feature/veritrace-f01-mathematical-engine
git worktree add /tmp/ref abc5b7a4b4e5594502e04742524b4d075ae79ffb
cd /tmp/f01/prototypes/mathematical-engines
python3 f01/tools/mutation_f01.py --out /tmp/mut.json
python3 f01/tools/run_qualification.py --baseline-dir /tmp/ref --mutation /tmp/mut.json \
  --product-src <product checkout>/product/src --out /tmp/results.json
```

## 3. Decisions that remain open (none approved by F01)

| Decision | Owner | F01 input |
|---|---|---|
| PD-04 (key distribution, validity, revocation) | Developer | CRY-02 policy options; the O5 position |
| PD-08 (grace, batching policy and parameters) | Developer | H and J contracts, which require explicit inputs |
| OD-I-8 | Developer, P32 | Recommendation C, with invariant evidence |
| OD-G-1 to OD-G-6 | Mathematical governance | G-01 and G-02 findings for OD-G-5 |
| OD-ED-1 | PD-04 owner | Exact small-order and mixed-order consequences |
| OD-JCS-1 | P16 owner | Rule implemented (`F01-INTEGER-VALUE/1`) and awaiting ratification |
| `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED` (MEC04.02) | Developer | Not affected by F01 |

## 4. Evidence index

All records are in `docs/cloud/package-f/f01/`:

- `F01_ENGINEERING_REPORT.md`
- `F01_QUALIFICATION_MATRIX.json`
- `F01_DISCREPANCY_REGISTER.json`
- `F01_INTEGRATION_CONTRACTS.md`
- `F01_OD_I_8_RECOMMENDATION.md`
- `F01_SOURCE_IDENTITY_LEDGER.json`
- `F01_TEST_RESULTS.json`
- `F01_MUTATION_RESULTS.json`
- `F01_MUTATION_RESULTS_RUN1_SURVIVOR.json`
- `F01_PUBLICATION_RECORD.md`
- `SHA256SUMS`
