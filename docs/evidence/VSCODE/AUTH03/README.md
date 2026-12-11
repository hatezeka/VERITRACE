# AUTH-03: genuine run A (TAR Profile) on `veritrace-challenge3-submission-v2`

This folder holds the harness records for AUTH-03. The authorization (owner, 11 December 2026, 17:18 CET) allows
exactly one genuine run, run A (TAR Profile), on the v2 tag:
- one disposable laboratory from the pinned Registry image, with Anvil 1.5.1 on chain 31337, inside the
  network-isolated fixture;
- at most 2 TAR creations;
- no retry, no testnet, and no BCBCTI write or STIX submission.

The verbatim text is in each genuine record (`authorization`) and in
[`COMPETITION_GENUINE_PROFILE/run-context/AUTHORIZATION.txt`](../../COMPETITION_GENUINE_PROFILE/run-context/AUTHORIZATION.txt).
Runs B (BCBCTI) and C (Shadownet testnet) are not authorized and were not run.

The published genuine record is [COMPETITION_GENUINE_PROFILE](../../COMPETITION_GENUINE_PROFILE/README.md).

## Records

| Record | Suite | Result |
|---|---|---|
| `AUTH03_REHEARSAL.json` | `genuine-rehearsal`, TEST DOUBLE | **PASS.** See below. |
| `AUTH03_TAR_PROFILE_RUN.json` | `genuine`, once | **PASS.** See below. |

Both records name candidate `3ff008c` and product tree `d05f4a4`, and `provenanceCheck.matches` is true in both.

**Rehearsal results:**
- **Guarded preflight.** `competition_genuine_run.sh` ran with `VERITRACE_GENUINE_TAR_PROFILE=1` against the
  external TEST DOUBLE. It refused at its preflight with exit 2 (registry UP and genuine_compellio were both STOP).
  The double counted 0 TAR posts before and after.
- **Procedure.** The procedure then ran with `--tar-profile` on the double: 39 steps, 0 failures, with 5c, 5d, 7a
  and 10d passing. It made 2 TAR posts on the double (profile and manifest).
- **Verifier.** `verify-commitment` returned `VERIFIED_SIMULATED`, exit 4.
- **Record.** It is labelled `TEST_DOUBLE_REHEARSAL` and was written only to the private tmpfs (`glab/record`).

**Genuine run A results:**
- **Preflight.** All six checks OK.
- **Workflow.** 38 steps, 0 failures:
  - 5c and 5d: the profile TAR is VERIFIED, `GENUINE_LAB`, `genuine_anchor: true`.
  - 7a: the manifest's `@context` equals the profile TAR.
  - 10: the package verifier returned VERIFIED, exit 0.
  - 10d: `profile_reference` is VALID/MATCH.
- **Independent verifier.** `verify-commitment --profile anchored` returned VERIFIED, exit 0.
- **Chain afterwards.** 2 transactions and **2 contract creations**, so the AUTH-03 balance is 2 of 2 used and 0
  remaining.
- **Record.** `genuine_label_supported: true`.

## Harness

`tools/auth03_run.py` (sha256 `333bce53`) is derived from
[`../WP8/tools/wp8_run.py`](../WP8/tools/wp8_run.py) (`6abb19a9`), which stays unchanged as the AUTH-02 history. The
fixture, image extraction, Registry and Anvil launch, provenance clone and chain read are the same code. The
image layers, the Anvil binary, `extract_layers.py` and `glab.py` are byte-identical to the AUTH-02 inputs (see
`wp8InputDigests` and `wp8ToolDigests`).

What `auth03_run.py` changes compared with `wp8_run.py`:
- **Campaign.**
  - The campaign is `VSCODE.AUTH03`.
  - It has its own marker, `GENUINE_RUN_ATTEMPTED_AUTH03`, written at the start of the genuine run. The harness
    refuses any further AUTH-03 run once that marker exists.
- **Candidate.** It must be the tag `veritrace-challenge3-submission-v2`, and its product tree must be the tested
  `d05f4a4`.
- **Authorization.** It is read from a file and recorded verbatim. It must be the AUTH-03 text.
- **Genuine run settings.** `competition_genuine_run.sh` gets `VERITRACE_GENUINE_TAR_PROFILE=1` and
  `RECORD_DIR=../docs/evidence/COMPETITION_GENUINE_PROFILE`.
- **Rehearsal.**
  - The rehearsal uses the same profile setting for the guarded preflight, and `--tar-profile` for the procedure.
  - Its record path is the private tmpfs. The harness refuses any rehearsal record path containing
    `COMPETITION_GENUINE`.
- **Protected files.**
  - The WP8 marker and every file under the WP8 evidence directory are hashed before and after each run
    (`protectedBefore` and `protectedAfter`).
  - `protectedUnchanged` is true in both records. The WP8 marker sha256 is `4be3ca8b…`, present and unchanged.

The fixture harness [`vscode_run.py`](../../INTEGRATION_OPTIONAL/harness/vscode_run.py) (`2f3d0df7`) is the version
published with INTEGRATION_OPTIONAL. It is listed in `harnessDigests`.

## Found during preparation (not changed; the tag is fixed)

`product/scripts/genuine_run_record.py --rehearsal` refuses an output directory named exactly
`COMPETITION_GENUINE`. It would not refuse `COMPETITION_GENUINE_PROFILE`. The harness closes this gap for this
run, because the rehearsal record never leaves the private tmpfs. The product guard should be widened to every
`COMPETITION_GENUINE*` directory in a later change.

`SHA256SUMS` covers every file in this folder.
