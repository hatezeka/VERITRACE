# F01 engineering report: mathematical engine closeout

| Item | Value |
|---|---|
| Branch | `feature/veritrace-f01-mathematical-engine` (dedicated F01 branch, new) |
| Parent | `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb`. Not rewritten; it stays the reference identity. |
| Code commit | `beb67c0fba42d1381fa6d4e60a8e7ef99a14a423` |
| Architecture | Master Architecture V3.0 |
| Status | Engines A to K are preserved. B, E and F are corrected; K is extended with opt-in fields; G is qualified against MEC05; H and J are prepared; I is unchanged. OD-I-8 is recommended, not decided. **No canonical phase changed.** |

## 1. Recovery

No F01 workspace, branch or result existed on any published branch: 16 remote heads were checked on 8 December 2026. All later records (MEC04, MEC05, F02, F03 and F04) list F01 work as open. F01 therefore started from the reference commit. The obligations F01 inherited, and where they come from, are:

- O1 to O6 and the cryptographic-policy items: `MEC04_F01_INTEGRATION_HANDOFF.md`;
- the exact-byte rule: the MEC04.02 report and addendum;
- OD-G-1 to OD-G-6: MEC05;
- OD-I-8, P32-INT-1 to P32-INT-4 and BR-F03-05: F02 and F03;
- F04-DEP-02: F04;
- OD-JCS-1, OD-MERKLE-1/2 and OD-ED-1: the C01 report.

## 2. Baseline, measured at the reference commit in a pristine checkout

| Suite | Result |
|---|---|
| C01 | 589/589 |
| C02 | 245/245 |
| C03 | 358/359. The failure is `test_batching::test_conservation_and_scope_isolation`, a **historical test-oracle defect** (F01-HT-01). Engine J is correct. |

Two environment limits apply.

- **Hypothesis.** Hypothesis 6.170.28 could not be installed. The historical suites ran **unchanged** under a labelled compatibility tool, `f01/tools/compat/hypothesis`. Its draws are seeded and it does not shrink. A first version of the tool drew lone surrogates, which real Hypothesis never generates from `text()`. That produced a spurious JCS failure; the tool was corrected and the failure disappeared.
- **rfc8785.** `rfc8785==0.1.4` could not be installed either. The product's MEC03 serializer, byte-identical and labelled, was used in its place.

## 3. Confirmed discrepancies and resolutions

The full set is in `F01_DISCREPANCY_REGISTER.json`: 27 entries, each with its evidence test.

| Family | Confirmed | Resolution |
|---|---|---|
| Numeric admission (B) | **NUM-01:** integer admission depended on syntax in both directions. `9007199254740993.0` was silently rounded while `9007199254740993` was rejected; `1e23` written as digits was rejected while `1E23` was admitted. **NUM-03:** a well-formed integer over 4300 digits was reported as malformed. | Default profile `F01-INTEGER-VALUE/1`: one value-based rule. `C01-LEGACY/0` is kept. |
| | NUM-02 (excess precision) and NUM-04 (non-injective) | **Not defects.** RFC 8785 requires them. The stricter experiment **F01-EXP-01 failed** the RFC 8785 conformance vector and was preserved as an unsuccessful experiment. |
| JSON canonicalization | JCS-01: substitute backend. JCS-02 (O2): non-canonical representation. JCS-03 (O6): Registry representation. | The substitute matches V8 on 50,000 doubles and 3,000 documents. O2 is decided: canonical bytes are required when byte-level commitments are in scope. O6 is ratified by a tested lemma. |
| Merkle-proof bounds (E) | MRK-01 to MRK-06: an uncaught TypeError; bool sizes; unbounded proof decoding (2,000,000 nodes); sizes above uint64; unordered containers; MISSING reported as malformed. | Total verifiers with uint64 ranges. The pre-decode bounds ⌈log₂n⌉ and ⌈log₂n⌉+1 are proven sound and tight against the RFC 9162 oracle for n ≤ 260. |
| Cryptographic reference (F, Keccak) | **CRY-01 (HIGH):** OpenSSL 4.0.2 accepts non-canonical Ed25519 keys (y ≥ p, and −0 x), so an all-zero S verifies arbitrary messages. CRY-02: small-order policy. CRY-03: the duplicated Keccak is not independent. | CRY-01 is corrected in Engine F, and Wycheproof stays 210/210 and agrees with an independent RFC 8032 reference. CRY-02 stays **open** (OD-ED-1 / PD-04); its exact consequence is documented. CRY-03 is resolved by an independent Keccak reference: 3-way agreement on 1,000 messages. |
| Verifier (K) | **K-01:** the expected version index came from the package, so a forged package could vouch for itself. | Trusted policy field. O1, O3, O4 and O5 are resolved, declared or recorded (§5). |
| Engine G with MEC05 | **G-01:** the budget pre-check runs before engine validation (over-refusal; idempotent retries refused). **G-02:** MEC05 appends where the engine's own budget refuses; this is sound. | Qualified: 7,200/7,200 equal decisions at the product budget, and no cycle is ever closed. Recorded for OD-G-5. |
| Engine I | **I-01:** AI inputs change the U factors, the uncertainty components and `input_digest`; states are unaffected. | Input to OD-I-8. Engine I is unchanged. |

## 4. Corrections, source identities and compatibility

The four changed files are `jcs.py`, `merkle.py`, `signature.py` and `verifier.py`. Their original and new SHA-256 values are in `F01_SOURCE_IDENTITY_LEDGER.json`; every original stays recoverable with `git show abc5b7a:<path>`.

- **Unchanged engines.** G, H, I and J are byte-identical to the reference. G has the identity vendored by MEC05, and I has the identity loaded by F02.
- **C01 suite.** All 589 historical tests pass after the corrections. The first attempt at the B correction (F01-EXP-01) broke 3 of them; it was replaced, not the tests.
- **C02 and C03 suites.** At the F01 head, the historical C02 and C03 isolation guards fail **by design** (F01-HT-02). They assert that later sessions left C01 files untouched. They are preserved unchanged.
- **Engine K.** All K additions are opt-in policy fields. The defaults reproduce C03, and every historical verifier test passes.

## 5. MEC04 obligations O1 to O6

| ID | F01 disposition |
|---|---|
| O1 | **Resolved.** `manifest_raw_digest_pointer` (RFC 6901), with `/original/sha256` for `veritrace.evidence-manifest/v1`. |
| O2 | **Decided.** A verifier may not accept a non-canonical representation when any byte-level commitment (Registry, package digest) is in scope. The product's stricter rule is ratified, and the value-only offline behaviour stays the default. |
| O3 | **Declared.** Engine K remains an offline comparator, and the product verifier is the only implementation of MEC04 contract §2. |
| O4 | **Resolved.** L5 was caused by the harness configuration: with a configured store, Engine K already returns UNTRUSTED. E4 is handled by rule O4-2 through a recorded adapter. |
| O5 | **Position recorded,** with K-01 corrected. Validity binding stays with PD-04. |
| O6 | **Ratified:** REGISTRY_STORED_TEXT, on the tested lemma and 17/17 genuine commitments. |

These items are carried forward, not decided by F01:

- validity periods (PD-04);
- the Keccak consolidation (Master Engineering; it is now independently qualified);
- the production key policy (PD-04 / OD-ED-1).

## 6. Results at the code commit

All runs were made from a clean checkout of `beb67c0` (`F01_TEST_RESULTS.json`, generated by `f01/tools/run_qualification.py`).

| Run | Result |
|---|---|
| Historical C01 / C02 / C03 at the reference | 589/589, 245/245, 358/359 |
| Historical C01 / C02 / C03 at the F01 head | 589/589, 244/245, 357/359. The failures are F01-HT-01 and F01-HT-02, each explained above. |
| F01 suites | **163/163** (48 numeric admission, 3 backend differential, 10 Merkle bounds, 48 crypto reference, 16 C/K obligations, 2 G qualification, 13 H SOC, 7 J dry run, 16 OD-I-8) |
| Mutation | **25/25 killed** (`F01_MUTATION_RESULTS.json`). Run 1 had one survivor, M-H2; the test was strengthened, and run 1 is preserved (`F01_MUTATION_RESULTS_RUN1_SURVIVOR.json`). |
| Environment | Python 3.13.18; cryptography 50.0.1 / OpenSSL 4.0.2; Node v22.23.5; Hypothesis and rfc8785 absent (compatibility tools recorded); coverage **not measured** |

## 7. Scope, safety and what is not claimed

- **Writes.** No external write of any kind was made: no Registry, chain, BCBCTI or network write. Engine J cannot be constructed in genuine mode.
- **Branches.** No shared product migration was touched, and no other agent's branch was modified. The changes are confined to `prototypes/mathematical-engines/` and `docs/cloud/package-f/f01/`.
- **Not claimed:**
  - completion of P16, P17, P20, P22, P24, P26 or P32;
  - any genuine Compellio result;
  - production security approval;
  - approval of PD-04, PD-08, OD-I-8, OD-G-1..6, OD-ED-1 or OD-JCS-1. The OD-JCS-1 rule is implemented and awaits P16 ratification.
- **Unsigned or unavailable evidence.** It stays MISSING, UNAVAILABLE or INDETERMINATE in every engine and adapter.
