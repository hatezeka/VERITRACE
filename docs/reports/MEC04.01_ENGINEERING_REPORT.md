# MEC04.01 engineering report — database authority correction and genuine-runtime readiness

**Baseline:** published `3e4b3445cdf9b2e45b50ffb1bd94c70c4a33ef7e` (tested product `70c3303`, tree `520dd4d2…`).
**Corrective checkpoint:** `f27124413e21372132764d27dccc2417a1f4990f`, product tree
`92dfcb99c52a85c0d50bffd798a3c2e55cea3de8`.
**Scope:** DEF-PUB-01, the key-trust validity limitation, and the Keccak qualification. Nothing else.
**Genuine Compellio or blockchain validation has not occurred.** No canonical phase changed.

## 1. DEF-PUB-01 — exact root cause and authority model

| Question | Finding |
|---|---|
| Intended caller | `veritrace_owner`, through the administrative CLI. The 0001 comment reads "administrative slug resolution for the owner-role CLI", followed by `GRANT EXECUTE … TO veritrace_owner`. |
| Actual callers | `cli._tenant_id()` used by `principal create`, `principal set-state` and `audit verify --tenant`, all over `owner_conn` (`veritrace_owner`). Since MEC04.PUBLICATION, `export-trust` no longer uses it. |
| Function owner | `veritrace_definer` (NOLOGIN, BYPASSRLS). |
| Semantics | `SECURITY DEFINER`, `STABLE`, `SET search_path = pg_catalog, vt`; body `SELECT tenant_id FROM vt.tenant WHERE slug = p_slug`. |
| Published ACL | `{veritrace_definer=X/veritrace_definer}`: no `veritrace_owner` entry and no PUBLIC entry. |
| RLS | `vt.tenant` has FORCE RLS with the `tenant_self` policy. Without the definer function, the owner can see only the tenant named in its own `veritrace.tenant_id` setting, so it cannot resolve a slug. The definer reads across tenants but returns only an identifier. |
| Needed for the authorized workflow? | **No.** Bring-up, `export-trust --tenant-id`, calibration, the workflow and verification never call it. Only the operator commands above do. |
| Intentional denial? | **No.** The migration grants it explicitly; the loss is an artifact of the ownership transfer. |

**Root cause.** Migration 0001 ran as `veritrace_owner`, then the function's owner, and did two things in
this order:

1. It issued `REVOKE ALL … FROM PUBLIC`, then `GRANT EXECUTE … TO veritrace_owner`. Granting to yourself as
   owner gives the ACL entry `veritrace_owner=X/veritrace_owner`.
2. It ran `ALTER FUNCTION … OWNER TO veritrace_definer`.

PostgreSQL's ownership change rewrites **every** ACL occurrence of the old owner, as grantee as well as
grantor, to the new owner. The intended entry therefore became `veritrace_definer=X/veritrace_definer`, and
the owner-role caller receives SQLSTATE 42501.

The SEC-MEC03-01 fix had already accounted for the grantor side of this rewrite (it fixed PUBLIC privileges
before the transfer). It did not account for a grant whose grantee was the old owner. The defect was
reproduced on a database migrated to the published schema
(`test_upgrade_from_published_mec04_applies_0004_only`). Codex Local reported the same result on PostgreSQL
16.15.

**Correction: migration 0004.** It is forward-only; 0001, 0002 and 0003 are byte-identical to their
published versions. Only the function owner may grant on the function. `veritrace_owner` holds SET (not
INHERIT) on `veritrace_definer`, so the migration runs:

```
SET ROLE veritrace_definer; GRANT EXECUTE ON FUNCTION vt.admin_tenant_by_slug(text) TO veritrace_owner; RESET ROLE;
```

Resulting ACL: `{veritrace_definer=X/veritrace_definer, veritrace_owner=X/veritrace_definer}`.

Unchanged:

- the function body, `SECURITY DEFINER`, the pinned `search_path` and the owner;
- PUBLIC and `veritrace_app` gain nothing;
- no role gains SUPERUSER, BYPASSRLS or ownership.

**Authority model after 0004:**

| Role | Can execute `admin_tenant_by_slug` | Notes |
|---|---|---|
| `veritrace_owner` (administrative CLI) | yes | Still subject to FORCE RLS for every tenant table. The identifier it obtains is used only to set the tenant context. |
| `veritrace_app` (runtime) | no (42501) | Keeps exactly its four runtime definer functions. |
| PUBLIC, and any other role | no | Shown with a throwaway role that has schema usage but no grant (real PostgreSQL). |

**Tests on real PostgreSQL 16:**

- the authority model;
- PUBLIC denied on all five definer functions;
- the tenant boundary (the owner sees nothing without the tenant setting, and only its own tenant with it);
- the admin CLI works;
- upgrade from published MEC04: applies `[4]` only, reapplication is a no-op, drift is refused, records are
  kept, the ACL is fixed and the role is reset.

The authentication and suspension tests are unchanged and pass.

## 2. Key-trust boundaries

**Preserved:** tenant scope (`de769d0`).

**Assessment of the validity-period limitation.** The authorized laboratory workflow creates its three keys
at bootstrap and never rotates or revokes them, so the limitation produces no false VERIFIED *in that
workflow*.

The published trust format did, however, carry no lifecycle state at all. A key revoked in `vt.keyref` would
still have been exported and accepted. That is a latent false-verification path, so a narrow fail-closed
correction was made:

| Case | Verifier result |
|---|---|
| Unknown key | UNTRUSTED `UNTRUSTED_KEY` |
| Wrong signing purpose | UNTRUSTED `KEY_PURPOSE_MISMATCH` |
| Wrong tenant | UNTRUSTED `KEY_OUT_OF_SCOPE` |
| No tenant scope | INDETERMINATE `KEY_SCOPE_NOT_DECLARED` |
| `key_state` missing | INDETERMINATE `KEY_STATE_NOT_DECLARED` |
| RETIRED or REVOKED | UNTRUSTED `KEY_NOT_ACTIVE`: no trusted time proves the signature preceded the state change |
| `valid_from`, `valid_until` or `revoked_at` present (not-yet-valid, expired, revoked at a time) | INDETERMINATE `TRUSTED_TIME_UNAVAILABLE`. Package timestamps are never treated as trusted time, so even a window that any claimed time would satisfy is not VALID. |
| Contradictory entries for one key and purpose | INDETERMINATE `CONFLICTING_KEY_METADATA` |
| Package-supplied key hint | used only to report the signature mathematically; signer trust is UNTRUSTED |
| Malformed `key_state` | trust configuration error (exit 3) |

`export-trust` takes each key's state from `vt.keyref`. It refuses to export a key whose public key or
purpose differs from the registry.

**Not done, by design:**

- No production lifecycle policy was invented.
- Full validity-period support needs a trusted signing-time source and an approved policy, so it is
  **BLOCKED on PD-04**.
- The producer still signs with its key files regardless of `vt.keyref` state. This is a lifecycle item for
  F01 and PD-04.

## 3. Keccak-256 qualification

The gateway and verifier copies are identical below their provenance line, so agreement between them is not
evidence. `scripts/keccak_qualification.py` and `tests/engines/test_keccak_qualification.py` (10 tests) check
both copies against sources that share no code with them. 92 vectors in total:

| Source | Vectors | What it is |
|---|---|---|
| PUBLISHED | 5 | Empty string, `abc`, the pangram, the ERC-20 `Transfer` topic and the `transfer` selector |
| ANVIL_SHA3 | 9 | Digests computed by the genuine Anvil node's `web3_sha3`, including the `Updated(uint256,string)` topic and every selector the product uses |
| ANVIL_TX | 29 | Hashes of genuine legacy transactions: Keccak over RLP of the signed transaction, which are 8.9 KB, roughly 66-block binary inputs |
| ANVIL_ADDR | 22 | Genuine contract addresses: Keccak over RLP of `[sender, nonce]` |
| GO_STDLIB | 31 | The Go 1.24.7 standard-library Keccak-f[1600] sponge (`crypto/sha3`, rate 136) with the original Keccak padding: rate boundaries 0, 1, 31–33, 55, 56, 64, 134–137, 200, 271–273, 407–409, 1000 and 4096, plus binary patterns |

**Separate permutation differential.** The product permutation, run with SHA-3 padding, equals OpenSSL
SHA3-256 for every length from 0 to 300. Keccak-256 is distinguished from SHA3-256: for the empty input, the
SHA3-256 digest is `a7ffc6f8…` and the Keccak-256 digest is `c5d24601…`.

**Results:**

- Every vector passes for both copies.
- The live Go re-check reproduces the frozen values.
- No new primitive or dependency was added. Go is used only as an optional qualification tool; without it,
  the frozen values are checked and the live test skips.
- The signed transactions embed upstream GPL-3.0 creation bytecode, so the vector file stores only their
  SHA-256 and rebuilds them from the already-published P04 evidence.

**Remaining finding.** The two copies are still duplicated code. That is a maintenance risk, not a
correctness gap, and is recorded for F01.

**Documentation correction.** MEC04 called the creation-code digest (8,690 bytes, `e3da2f68…`)
"source-derived only". The preserved genuine evidence (P04.01, P04.02.01, P04.02.02) already contains 22
genuine creation transactions. All carry exactly this creation code, followed by a constructor checksum equal
to their `Updated(0, …)` event (`test_genuine_creation_inputs_match_the_pinned_creation_digest`). The digest
is therefore corroborated by historical genuine evidence. Its confirmation in the new laboratory at
calibration is still expected. The MEC04 acceptance matrix is kept unchanged as history.

## 4. Regression

From one clean clone at `f271244`, against the TEST DOUBLE
([results](MEC04.01_REGRESSION_RESULTS.json)):

| Gate | Result | Exit |
|---|---|---|
| pytest | **244/244**: all 217 baseline tests pass; 27 new | 0 |
| `lab-up fresh` | migrations `[1, 2, 3, 4]` | 0 |
| E2E | **40/40** | 0 |
| UI | **20/20** | 0 |
| Recovery | **14/14** | 0 |
| Single-TAR E2E | **35/35**, one intent | 0 |
| `--require-genuine` guard | refuses the double | 3 |
| `audit verify --tenant lab-alpha` | valid | 0 (DEF-PUB-01 path) |
| Keccak qualification | 92/92 | 0 |
| 23 negative cases | mapped to 35 passing tests | — |

**Changed existing tests (no assertion removed):**

- The MEC03 → 0003 upgrade test now limits discovery to migrations up to 3, so its exact `== [3]` assertions
  still hold. The 0004 step has its own test.
- The migration-preservation test also pins the 0003 hash.
- The `trust_doc` fixture now emits `key_state ACTIVE`.

**Upgrade rehearsal** (TEST DOUBLE):

1. Calibration on the published MEC04 product ended UNPINNED.
2. `db migrate` applied `[4]`, `export-trust` was re-run, and only the API was restarted with the pins.
3. A read-only reconcile gave VERIFIED with 1 DISPATCH. The upstream process ID did not change.

## 5. Security and licence

- No secrets, keys or tokens in the change; the scan is in the publication section of the handoff.
- No new dependencies.
- No vendored bytecode.
- The Go driver is our own harness code built against the Go standard library and is not shipped with the
  product.
- PUB-01, the single-TAR boundary, creation-only scope with fail-closed updates, and the five
  external-verification controls are unchanged (§4, and the negative-case mapping).

**Remaining findings:**

- Key validity periods: BLOCKED on PD-04.
- The producer does not check `vt.keyref` state when signing.
- Duplicated Keccak code (now qualified).
- Upstream D-REG-01, 02 and 03 are contained, not fixed.
- `LAB_ANVIL_INCLUSION` is not production finality.
- Version string: the product still reports `0.4.0.dev0+mec04`; identify the build by its product tree
  `92dfcb99…`.

## 6. Decision

**The genuine product workflow is ready for execution by Codex Local** under the
[MEC04.01 handoff](../handoff/MEC04.01_CODEX_LOCAL_HANDOFF.md). Readiness is on the product side; the Codex
Local preconditions still apply. This covers both cases:

- a fresh disposable laboratory;
- a laboratory whose calibration TAR was already written by the published MEC04 product. That laboratory is
  upgraded in place, with no upstream restart and no second write.

**Acceptance** ([matrix](MEC04.01_ACCEPTANCE_MATRIX.json)):

| Status | Count | IDs |
|---|---|---|
| PASS | 14 | — |
| PARTIAL | 0 | — |
| FAIL | 0 | — |
| BLOCKED | 1 | AC-MEC0401-10 (validity periods, PD-04) |
| NOT_VERIFIED | 1 | AC-MEC0401-16 (genuine runtime) |
