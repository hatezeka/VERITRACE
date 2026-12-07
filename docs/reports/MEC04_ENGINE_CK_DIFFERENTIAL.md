# MEC04 §16 — Engine C / Engine K focused differential assessment

**Scope.** This compares the product verifier (`veritrace_verify`) and the product commitment rule with two
reference engines on identical inputs and trust:

- Engine C: `veritrace_math.registry`.
- Engine K: the C03 offline verifier `veritrace_c03.verifier`.

The reference engines were extracted read-only with `git archive` from `origin/research/veritrace-mathematics`
@ `abc5b7a4b4e5594502e04742524b4d075ae79ffb`. The Engine K `verifier.py` SHA-256 is `4169988b…0561`. The
reference implementations were **not modified**. F01 owns any mathematical correction; this document lists
obligations only.

**Harness:** `product/scripts/engine_ck_differential.py`.
**Output:** [`ENGINE_CK_DIFFERENTIAL.json`](../evidence/MEC04/DIFFERENTIAL/ENGINE_CK_DIFFERENTIAL.json).

**Inputs.**

- The MEC04 E2E package (SHA-256 `d6f08d05…ce0e9`) and its trust v1 file, both from the TEST DOUBLE run.
- The 17 preserved **genuine** P04.01 commitments in `docs/evidence/P04.01`.

Engines A–F in the product are byte-identical to the reference except `jcs.py`, which selects the
DEV-MEC03-4 serializer substitute. Engine K ran on the product copy.

## Results

| Case | Product | Engine K | Class |
|---|---|---|---|
| L1 valid package | VERIFIED (local-integrity) | UNRESOLVED (`raw_sha256` INDETERMINATE) | Scope difference |
| L2 evidence byte flipped | FAILED (raw + inventory INVALID) | UNRESOLVED (`raw_sha256` INDETERMINATE) | Scope difference |
| L2b same, digest projected to a top-level member for K only | FAILED | FAILED_INVALID (`raw_sha256` INVALID) | Equivalent (Engine A) |
| L3 manifest re-serialized with whitespace, same JSON value | FAILED (`manifest_integrity`, signature, chain link, Merkle INVALID) | UNRESOLVED (`manifest_digest` VALID, signature VALID, Merkle VALID) | **Classification discrepancy** |
| L4 signature byte changed | FAILED | FAILED_INVALID | Equivalent (Engine F) |
| L5 manifest key absent from trust | FAILED (`manifest_signer_trust` UNTRUSTED) | UNRESOLVED (`signer_trust` INDETERMINATE `TRUST_NOT_CONFIGURED`) | Classification discrepancy |
| L6 Merkle root altered | FAILED (`merkle_inclusion` INVALID) | FAILED_INVALID (`ROOT_MISMATCH`) | Equivalent (Engine E) |
| L7 no trusted Merkle checkpoint for K | VERIFIED (local-integrity, structural) | FAILED_UNTRUSTED (`UNTRUSTED_ROOT`) | Scope difference |
| L8 evidence withheld | INCONCLUSIVE (MISSING) | UNRESOLVED (`raw_sha256` MISSING) | Scope difference (equivalent refusal) |
| E1 valid commitment, K approves no representation | VERIFIED_SIMULATED | UNRESOLVED (`registry_contract` CONTRACT_UNRESOLVED) | Scope difference |
| E2 K approves ORIGINAL_BYTES | VERIFIED_SIMULATED | VERIFIED_IN_DECLARED_SCOPE | Equivalent |
| E3 wrong trusted genesis | FAILED (`WRONG_GENESIS`) | FAILED_INVALID (`WRONG_CHAIN`) | Equivalent (vocabulary differs) |
| E4 trust lists chain 1 only | FAILED (`network_identity` UNTRUSTED `UNTRUSTED_NETWORK`) | FAILED_INVALID (`external_chain_identity` INVALID) | Classification discrepancy |
| E5 trusted contract address differs | VERIFIED_SIMULATED | FAILED_INVALID | Scope difference (trust model) |
| E6 package-declared expected index 1 | VERIFIED_SIMULATED | FAILED_INVALID (`WRONG_VERSION`) | Scope difference |
| E7 receipt, transaction and event evidence | 4 chain stages implemented | `ExternalClaim` has no receipt, transaction or event fields; `external_live_read` UNAVAILABLE `LIVE_READ_NOT_PERFORMED` | **Unsupported capability** |

**Summary:** 5 equivalent, 7 scope differences, 3 classification discrepancies, 1 unsupported capability.
**No mathematical discrepancy was found:** wherever both sides evaluate the same primitive (A, E, F, C), they
agree.

**Genuine preserved evidence (17 P04.01 commitments).**

| Evaluation | Result |
|---|---|
| Engine C: ORIGINAL_BYTES | 16 VALID, 1 INVALID |
| Engine C: RFC8785_CANONICAL | 2 VALID, 15 INVALID |
| Engine C: REGISTRY_STORED_TEXT | 17 VALID |
| Engine K `registry_contract`, unapproved | 17 INDETERMINATE |
| Engine K `registry_contract`, ORIGINAL_BYTES approved | 16 VALID, 1 INVALID |
| Product stored-root-slice rule | 17 MATCH |
| Product admission rule | 16 MATCH; `configuration-change` **refused before submission** (outer whitespace) |

The product rule agrees with Engine C's REGISTRY_STORED_TEXT on all 17. The one ORIGINAL_BYTES mismatch is
exactly the payload that product admission would never send.

## Interpretation

- **Equivalent.** The raw digest (A, with the field exposed), the Ed25519 signature (F), Merkle inclusion
  against a trusted root (E), genesis mismatch, and the checksum comparison once a representation is
  approved (C).
- **Intentional scope differences.**
  - Engine K binds the raw digest through a top-level manifest member; the product schema nests it at
    `original.sha256`.
  - Engine K leaves the Registry representation unresolved by design; the product applies the P04.03L rule.
  - Engine K pins a contract address and trusts a package-declared version index. The product pins runtime
    and creation code, takes the address from the TAR identifier, and *observes* index 0 in the creation
    event.
  - The product's `local-integrity` profile reports structural Merkle validity and never claims anchoring.
- **Classification discrepancies (no false acceptance on either side).**
  - L3: Engine K re-canonicalizes and accepts a non-canonical manifest representation whose JCS form
    matches the claim. The product requires the stored bytes *to be* the canonical form.
  - L5: untrusted signer gives FAILED in the product and UNRESOLVED in Engine K.
  - E4: an untrusted network is UNTRUSTED in the product and INVALID in Engine K.
- **Unsupported capability (E7).** Engine K cannot reject a reverted transaction, a missing receipt, a wrong
  event or a non-canonical block, because its claim model has no such fields and it performs no live read.
  The product verifier rejects all four (tests `test_verifier_rejects_reverted_receipt…`, E2E 13c–13f).

## Integration obligations for F01 (not performed here)

- **O1.** Add a schema-aware (nested) raw-digest binding to Engine K, or a recorded adapter, before Engine K
  can stand in for the product verifier on `veritrace.evidence-manifest/v1`.
- **O2.** Decide whether a verifier may accept a non-canonical manifest representation (L3). The product's
  stricter rule stays until F01 decides.
- **O3.** Add receipt, transaction, event, genesis-at-read and confirmation evidence to Engine K's external
  model (the MEC04 contract §2), or record that Engine K remains an offline-only comparator.
- **O4.** Align the outcome vocabulary for an untrusted signer and an untrusted network (L5, E4).
- **O5.** Reconcile the trust models (address pin vs code-identity pin; declared vs observed version index).
- **O6.** F01 to ratify the representation decision that both Engine C's REGISTRY_STORED_TEXT and the
  product's P04.03L rule already agree on for 17/17 genuine commitments.

## Limitations

- The local and external package cases use the TEST DOUBLE. The double stores submitted bytes verbatim, so
  it cannot discriminate Registry representations; the genuine P04.01 set does that.
- The external cases' Engine K claims were built from the same live reads, labelled
  `TRUSTED_REFERENCE_RECORD` as the harness's assumption.
- No fault was injected live in the differential. E7 is a capability inspection; the product's fault
  behaviour is covered by the test suite and the E2E.
