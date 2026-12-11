# TAR Profiles: records point to the profile that describes their type

**Official basis.** Getting Started Guide v1.1, p.1, "Good to know": "TAR Profiles: any JSON is accepted, but in the
Compellio model a record points to a profile that describes its type." DCAP.Web's README shows the mechanism:
- a profile is a TAR holding a JSON-LD document;
- a record names it by putting the profile's TAR URN in `@context`;
- the record's kind goes in `@type`.

**Problem.** Reproduced on the submission tag `c4bc920`:
- manifest TARs carried no `@context`;
- no profile could be registered;
- the verifier had no profile check.

**Before.** `before.txt`: 12 of the 13 tests in `product/tests/test_tar_profile.py` fail on the unchanged code.
The one that passes asserts that a tenant without a profile gets no `@context`, which was already true.

## Change

| Part | What |
|---|---|
| `veritrace_verify/tar_profiles.py` (new) | The single definition of the two VERITRACE profiles, `veritrace.evidence-manifest` and `veritrace.merkle-evidence-batch`: JSON-LD `@context` term map, `@id`, `@type: veritrace:TarProfile`, record type, required fields and verification rule. It lives in the standalone verifier, so the verifier holds its own reference copy; the product imports it from there. |
| `migrations/0018_tar_profile_subject.sql` (new, forward-only) | Adds `TAR_PROFILE` to the `vt.reg_intent.subject_type` vocabulary. |
| `registry/gateway.py` | `request_profile_registration` puts the canonical document plus the `veritrace_intent` marker on the **same** durable, single-writer intent path as every commitment: admission, dispatch, independent chain binding, reconciliation. It requires `registry.request`, refuses unknown profiles and is idempotent per tenant. A manifest or batch payload gains `@context` (the tenant's own **VERIFIED** profile TAR) and `@type` only when such a profile exists, so older records keep their exact bytes. |
| `registry/assurance.py` | Local integrity of a profile intent means its stored payload is the canonical document. |
| `packages.py` | The profile TAR named by a record's `@context` travels in the verification package as its own commitment. |
| `veritrace_verify/mec04.py` | The profile TAR's payload must equal the verifier's canonical document, and the profile must be externally anchored like any commitment. Each record gets a `profile_reference` check: `VALID` when it names that anchored profile and the `@type` it describes. The other outcomes are `MISSING` (profile absent from the package), `INVALID` (`PROFILE_NOT_BOUND` or `PROFILE_TYPE_MISMATCH`), `INDETERMINATE` (anchoring not established) and `NOT_APPLICABLE` (no `@context`). |
| `api.py` | `POST /api/v1/registry/profiles/{name}` (202). |
| `scripts/e2e_workflow.py` | `--tar-profile` adds steps 5c, 5d, 7a and 10d. Without the flag the workflow is unchanged (42 steps). |
| `scripts/competition_genuine_run.sh`, `scripts/genuine_run_record.py` | `VERITRACE_GENUINE_TAR_PROFILE=1` runs the genuine workflow with the profile, which writes **two** TARs, and the record includes the profile intent. |

## After

- `after.txt`: 13/13.
- `after-targeted.txt`: TAR profile, MEC04 binding, test-double boundary, workflow services and HTTP suites,
  135 passed.
- `e2e-tar-profile-double.txt`: the README workflow with `--tar-profile` against the labelled TEST DOUBLE gives
  46 steps and 0 failures. The profile TAR is anchored, the manifest TAR's `@context` equals the profile TAR, the
  package carries 3 chain-evidence files, and the verifier's `profile_reference` is `VALID/MATCH`.
- `e2e-tar-profile-double-first-attempt.txt` is kept as found. Its 3 failures were the reason for two fixes:
  - an unanchored profile under the default profile was reported `INVALID`; it is now `INDETERMINATE`;
  - step 10d read the wrong report.
- The full suites in both vault profiles are in `../REGRESSION`.

**Not done here.** No genuine Registry run was performed from this workspace. With the profile, a genuine run writes
two TARs, which needs a new authorization from the owner.
