# MEC04 verification contract — Compellio Registry commitment binding

Status: **laboratory contract, implemented and exercised against the labelled TEST DOUBLE only.** Genuine
runtime validation is pending (Codex Local workflow TAR, see the [handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md)).
P22, P23 and P24 are not formally accepted by this document.

Code: gateway `product/src/veritrace/registry/binding.py` and `gateway.py`; independent verifier
`product/src/veritrace_verify/chainbind.py` and `mec04.py`. The two are separate implementations that import
nothing from each other; each package carries its own copy of the same Keccak-256 primitive (a shared-defect
risk recorded in the report).

## 1. Qualified upstream facts

Every fact is labelled **OBSERVED** (seen in genuine runtime evidence), **SOURCE** (read from the pinned
upstream source, not yet seen at runtime) or **INFERRED** (our reasoning, to be confirmed).

| # | Fact | Basis | Where |
|---|---|---|---|
| F1 | Event `Updated(uint256 indexed version, string checksum)`; topic0 `0x869eaec8fce459b49878f56773b8620ee220e51e2b9ca34d203a6cb3c73e125f` | SOURCE + OBSERVED | `compellio/DCAP.Web@341ddd7a…`, `Contracts/TARContract.cs` (embedded TAR.sol); log with this topic in genuine `docs/evidence/P04.01/RPC_EVIDENCE.jsonl` |
| F2 | `checksum` string is `"0x"` + 64 lower-case hex (`toHexString(uint256(checksum), 32)`) | SOURCE + OBSERVED | TAR.sol; P04.01 log data |
| F3 | The DCAPv2 constructor calls `push`, so a create emits `Updated(0, checksum)` **inside the creation transaction** | SOURCE + OBSERVED | DCAPv2.sol; P04.01 creation receipt (status `0x1`, topics `[Updated, 0]`) |
| F4 | `owner()` is the deployer | SOURCE | DCAPv2.sol |
| F5 | `_checksumToVersion` is overwritten on a repeated checksum (a checksum does not identify a version uniquely) | SOURCE | TAR.sol |
| F6 | Selectors: `getChecksum` `4c9c2757`, `owner` `8da5cb5b`, `push` `b298e36b`, `getVersion` `9aaf9f08`, `hasChecksum` `70f7862f`, `totalVersions` `0644f83a` | SOURCE (computed with the in-tree Keccak) | ITAR.sol |
| F7 | `POST /api/v1/TAR` returns 201 with `{id, receipt (UUID), data, checksum ("0x" upper-case hex), version, _sdHashes}`; **no transaction hash** | OBSERVED | P04.01 `HTTP_EVIDENCE.jsonl` (15 POST 201) |
| F8 | `GET /api/v1/TAR/receipt/{receipt}` (REG09) returns the same model; `GET /api/v1/TAR/receipt/raw/{receipt}` (REG10) returns the stored data bytes (SHA-256 equal to the submitted body in P04.01) | OBSERVED | P04.01 (55 receipt GETs 200, 4 × 404) |
| F9 | A Registry 201 can be returned with no chain commitment (D-REG-01/02) | OBSERVED | P04.03L E3 |
| F10 | Runtime code of a genuine TAR: 5,727 bytes, SHA-256 `20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29` | OBSERVED (34 observations) + SOURCE (CODECOPY offset `0x0b93`, length `0x165f`) | P04.02, P04.02.01; `DCAPv2Definition.cs` |
| F11 | Creation code (constructor arguments excluded): 8,690 bytes, SHA-256 `e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08` | SOURCE only | `DCAPv2Definition.cs` at the pinned commit. **Not yet compared with a genuine creation transaction** — the first genuine run must confirm it (handoff §4) |
| F12 | Constructor ABI `(string uriPrefix_, bytes32 checksum_, string predecessorId_)`, so the checksum is the second head word after the creation code | SOURCE; INFERRED offset `n+32..n+64` | DCAPv2.sol |

Not used, because there is no evidence for them: any mapping from Registry version N to chain index N−1, any
Registry-exposed transaction hash, and any event other than `Updated` for commitment.

## 2. CREATE binding rule (gateway and verifier)

A CREATE commitment for payload bytes `P` (commitment `c = SHA-256(P)`, P04.03L lexical-root rule) at TAR
address `A` is **bound** only if every step holds, in this order:

1. **Network identity.** `eth_chainId` equals the trusted chain. `eth_getBlockByNumber(0)` hash equals the
   *provisioned* genesis. The code at `A` is non-empty and its SHA-256 equals the pinned runtime digest.
2. **Event.** Among all `Updated` logs of `A` (from block 0 to head), none is foreign or malformed, and
   **exactly one** carries `c` and is not `removed`. Its `version` topic is **0**, and `getChecksum(0) == c`.
3. **Receipt.** The receipt of that log's transaction exists, has `status == 1`, the same transaction hash,
   `contractAddress == A`, and the same block hash and number as the log, and it contains the same log.
4. **Transaction.** The transaction exists, `to` is null (a creation), and its block hash matches.
   `from == owner()`. SHA-256 of the first `n` input bytes equals the pinned creation digest (`n` = pinned
   length), and input bytes `n+32..n+64` equal `c`.
5. **Confirmation.** The block is canonical (`eth_getBlockByNumber(number).hash` equals the log's block hash,
   rechecked) and `head − block + 1 ≥ min_confirmations` under an approved policy.
6. **Registry references** (gateway, and verifier when `registry_base_url` is trusted). The envelope id,
   version 1 and checksum match. The version history up to the bound contains exactly one entry with `c`,
   and its raw bytes equal `P`. REG09 resolves the receipt UUID to the same id, version, checksum and
   receipt. REG10 bytes equal `P`.

## 3. Classification and outcome mapping

| Classification | Gateway intent | Verifier check outcome | Retry |
|---|---|---|---|
| BOUND | VERIFIED (`evidence_profile MEC04_V1`) | VALID | — |
| TRANSACTION_REVERTED | INVALID | INVALID | no |
| WRONG_TRANSACTION, WRONG_EVENT, WRONG_VERSION, WRONG_CONTRACT, WRONG_GENESIS, WRONG_CHAIN | INVALID | INVALID (`WRONG_CREATION_CODE` in the verifier for step 4) | no |
| REGISTRY_MISMATCH (route contradiction, missing route, wrong version) | INVALID | INVALID (`REGISTRY_MISMATCH` / `REGISTRY_REFERENCE_*`) | no |
| MISSING_COMMITMENT_EVENT (Registry ack, no event) | AMBIGUOUS, then MANUAL_REVIEW | INVALID `MISSING_COMMITMENT_EVENT` | bounded |
| RECEIPT_UNAVAILABLE, REORGANIZED_OR_CONTRADICTORY, CONFIRMATION_PENDING, BLOCKCHAIN_UNAVAILABLE | retry, then **MANUAL_REVIEW** (never VERIFIED by timeout) | INDETERMINATE / UNAVAILABLE | bounded |
| REPEATED_CHECKSUM | MANUAL_REVIEW `INDETERMINATE:NON_UNIQUE` | INDETERMINATE | no |
| UNPINNED (genesis, runtime or creation pin missing) | MANUAL_REVIEW `INDETERMINATE:UNPINNED` | INDETERMINATE `UNPINNED_TRUST_REFERENCE` | no |
| Registry reference missing or unavailable | REGISTRY_UNAVAILABLE (retry) | MISSING `MISSING_REGISTRY_REFERENCE` / `REGISTRY_ACCESS_NOT_CONFIGURED` | bounded |

PUB-01 is unchanged. Any observation of the TEST DOUBLE yields `SIMULATED_COMMITMENT_TEST_DOUBLE` (product)
and `VERIFIED_SIMULATED` exit 4 only under `--profile simulated-anchor` (verifier). A double declared GENUINE
gives `UPSTREAM_IDENTITY_CONFLICT` (gateway) or UNTRUSTED `SIMULATED_NETWORK_DECLARED_GENUINE` (verifier).

## 4. Trusted configuration (never learned)

The trusted values below come from provisioning and are kept separately from package contents. Readiness
and `veritrace registry observe-network` *compare* the endpoint with them and never adopt endpoint values.

| Setting (gateway env) | Trust v1 field (verifier) | Rule |
|---|---|---|
| `VERITRACE_CHAIN_ID` | `chain_id` | required |
| `VERITRACE_GENESIS_HASH` | `genesis_hash` | `0x` + 64 hex; absent → UNPINNED |
| `VERITRACE_EXPECTED_TAR_CODE_SHA256` | `expected_code_sha256` | absent → UNPINNED |
| `VERITRACE_EXPECTED_CREATION_CODE_SHA256` + `VERITRACE_CREATION_CODE_LENGTH` | `expected_creation_code_sha256`, `creation_code_length` | set together (1..49152); absent → UNPINNED |
| `VERITRACE_CONFIRMATION_POLICY` (only `LAB_ANVIL_INCLUSION`) | `confirmation_policy` | gateway refuses to start with it on a chain other than 31337; the verifier requires it to be **declared explicitly** and refuses it off chain 31337 (`CONFIRMATION_POLICY_NOT_APPROVED`) |
| `VERITRACE_MIN_CONFIRMATIONS` (≥1, default 1) | `min_confirmations` | |
| `VERITRACE_UPSTREAM_KIND` | `kind` (`GENUINE`/`TEST_DOUBLE`) | declaration alone never authenticates; observed double markers override it |
| — | `registry_base_url` | required for the anchored profile's Registry cross-check |

**Laboratory confirmation rule `LAB_ANVIL_INCLUSION`.** The block containing the event is one canonical,
mined block on the isolated Anvil chain, so the containing block counts as one confirmation. It is **not
production finality** and is never applied to another chain. No production policy is defined; one is a
P22/P24 decision.

## 5. Package and trust versioning; compatibility policy

| Artifact | Version | Change |
|---|---|---|
| Package | `veritrace-lab.verification-package/v1` | adds `registry/<n>/chain-evidence.json` (producer-attested tx hash, block, log index, chain index, genesis, receipt status, confirmations, Registry receipt id) |
| Trust | `veritrace.verifier-trust/v1` | adds the network pins, policy and `registry_base_url` |
| Database | migration `0003_chain_binding` | adds `evidence_profile` and the binding columns; existing rows stay `MEC03_V0` |

- The verifier **re-derives** every chain reference. It compares the producer's chain evidence with its own
  derivation, and any difference is INVALID `CONTRADICTORY_PRODUCER_REFERENCE`. It never uses the producer
  values as evidence.
- A v0 package under `anchored` or `simulated-anchor` is INCONCLUSIVE `LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE`
  (exit 2). It cannot satisfy the MEC04 profile.
- `--profile legacy-v0` verifies a v0 package within its documented MEC03 scope. The result is
  `VERIFIED_LEGACY_SCOPE` (exit 5) and is never genuine anchoring.
- Rows recorded before migration 0003 stay `MEC03_V0`. A VERIFIED legacy row is reported as
  `LEGACY_UNBOUND_NOT_CONFIRMED` and is never `CONFIRMED_COMMITMENT` (no silent reclassification).
- Trust v0 remains readable. A v0 network has no pins, so anchored v1 verification against it is UNPINNED
  (never VERIFIED).

## 6. Separately reported assurance dimensions

`GET /api/v1/registry/intents/{id}` returns `assurance`, and the console renders it as eight rows:
local evidence integrity, signature validity, Registry submission, receipt verification, event binding,
network identity, confirmation status and final disposition. Each row is one of VALID, INVALID, PENDING,
UNAVAILABLE, MISSING, SIMULATED, NOT_EVALUATED or LEGACY_SCOPE.

- Local integrity and the signature are recomputed from stored rows (H_M and Engine F).
- External rows come from the recorded independent observation.
- Only VALID renders green. The final disposition is VALID only for VERIFIED + GENUINE_LAB + MEC04_V1.
- A Registry acknowledgement appears only as "Registry submission" and never raises another row.

## 7. Boundaries kept

- Internal RFC 8785 manifest integrity (Engine B) is separate from Registry lexical-representation integrity
  (P04.03L root slice).
- Upstream defects D-REG-01/02/03 are **detected and contained, not fixed**.
- No upstream write API is exposed.
- No competing Registry is implemented.
- After an ambiguous dispatch, the gateway reconciles read-only (`/TAR/find` by the `veritrace_intent`
  marker) and never repeats the write blindly.

## 8. Supported scope: creation only (added at MEC04.PUBLICATION)

| Operation | Status | Behaviour and evidence |
|---|---|---|
| Initial TAR creation: Registry version 1, `Updated(0, c)` inside the creation transaction | Supported | §2 |
| Later versions pushed to an already-created TAR | Ignored by the creation binding | The version-1/index-0 binding stays intact (`test_later_version_updates_do_not_disturb_the_creation_binding`) |
| Existing-record version updates as commitments | **Unsupported, fail closed** | The product issues no updates. An update commitment gives verifier INVALID `WRONG_VERSION` and gateway `REGISTRY_MISMATCH` for Registry version ≠ 1 (`test_existing_record_update_commitments_are_unsupported_and_fail_closed`) |
| Historical Registry versions | Read-only, bounded | Used only to prove that `c` is unique and that the version-1 bytes are exact |
| Repeated commitments | Never VERIFIED | `MANUAL_REVIEW INDETERMINATE:NON_UNIQUE` |
| Ambiguous version binding | Never VERIFIED | `WRONG_VERSION` / `NON_UNIQUE` |

No Registry version N is mapped to chain index N−1. Update support would need its own contract, covering:

- an `Updated(n, c)` event in a non-creation transaction to the TAR;
- `getChecksum(n)` read back for that version;
- ordering against the Registry version history.

It is not part of MEC04.

## 9. Signer key trust (added at MEC04.PUBLICATION)

**Trust v1 key entries.** Each entry must carry `tenant_scope` (a non-empty list of tenant UUIDs).
`veritrace verifier export-trust --tenant-id <uuid>` scopes every key to that one tenant.

**Verifier checks.** The package, manifest and checkpoint keys are each checked against the tenant they sign
for: the inventory subject, the manifest and the checkpoint respectively. The manifest tenant must equal the
inventory subject tenant.

| Condition | Outcome |
|---|---|
| Key not listed | UNTRUSTED `UNTRUSTED_KEY` |
| Listed, but its scope excludes the tenant | UNTRUSTED `KEY_OUT_OF_SCOPE` (cross-tenant signer authorization refused) |
| Listed without scope | INDETERMINATE `KEY_SCOPE_NOT_DECLARED` |
| v0 trust | accepted unscoped only by `--profile legacy-v0` (legacy scope; never genuine anchoring) |
| Malformed `tenant_scope` | trust configuration error (exit 3) |

The producer-hosted diagnostic run scopes keys to the calling principal's own tenant.

**Still open:**

- Validity periods are not bound, so a key's activation and revocation times are not checked.
- The gateway and verifier carry identical Keccak-256 copies.
- PD-04 (production key policy) is open; no production key-management approval is implied.

## 10. Amendments at MEC04.01

**Key trust.** Trust v1 key entries also need `key_state` (`ACTIVE`, `RETIRED` or `REVOKED`), taken from
`vt.keyref` by `export-trust`.

| Condition | Outcome |
|---|---|
| Not ACTIVE | UNTRUSTED `KEY_NOT_ACTIVE` |
| `key_state` missing | INDETERMINATE `KEY_STATE_NOT_DECLARED` |
| Any of `valid_from`, `valid_until`, `revoked_at` present | INDETERMINATE `TRUSTED_TIME_UNAVAILABLE` (no trusted signing time; package timestamps are never trusted) |
| Key listed for a different purpose | UNTRUSTED `KEY_PURPOSE_MISMATCH` |
| Disagreeing entries for one key and purpose | INDETERMINATE `CONFLICTING_KEY_METADATA` |

Full validity-period support awaits PD-04.

**F11 and F12 (correction).** The creation-code digest and the constructor checksum offset are now
**OBSERVED**. 22 preserved genuine creation transactions (P04.01, P04.02.01, P04.02.02) carry the 8,690-byte
creation code with SHA-256 `e3da2f68…`. Each is followed by a constructor checksum equal to its
`Updated(0, …)` event (`test_genuine_creation_inputs_match_the_pinned_creation_digest`). The earlier
"source-derived only" label was incomplete. Confirmation at calibration in the new laboratory is still
expected.

**Keccak-256.** Qualified against independent references (MEC04.01 report §3). F1 and F6 (topic and
selectors) equal the genuine Anvil `web3_sha3` values.

**Database.** Migration 0004 restores `EXECUTE` on `vt.admin_tenant_by_slug(text)` for `veritrace_owner`
only (DEF-PUB-01). It changes neither the workflow nor any verification rule.
