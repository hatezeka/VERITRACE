# WP8: Genuine product run on the submission tag (AUTH-02)

**Code:** tag `veritrace-challenge3-submission` (object `eb7d752`) → commit
`c4bc92067680ee6b76e9d38235f2f07bfe251faf`, product tree `0fab8fa5451bb1a062c8b6acc9ca55a6385af609`. This is the
WP7-tested tree, and WP8 changes no product file. **Genuine record:**
[`docs/evidence/COMPETITION_GENUINE/`](../../COMPETITION_GENUINE/README.md), with its
[run context](../../COMPETITION_GENUINE/run-context/README.md).

## Authorization and scope

AUTH-02 permits one disposable laboratory on this machine, started from the pinned image
`ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7` with a local Anvil chain, loopback only. It allows
`competition_genuine_run.sh` once on the frozen tag, and at most two TAR creations in total. It forbids:
- retrying a write;
- any testnet (C6);
- BCBCTI writes and STIX submissions;
- touching AUTH-01 or the retained stores.

The authorization text is recorded verbatim in `WP8_GENUINE_RUN.json` (`authorization`).

The runs execute in the VERITRACE-MEC06-TEST fixture, under the same unshared network, PID and mount namespaces as
every VS Code fixture run. They use loopback only, and nothing survives the run's tmpfs. The harness requires the
fixture distro to be stopped first and records every WSL state before and after. VERITRACE-LAB was `Stopped` on
both sides of every run.

## Runs

| Record | `wp8_run.py` | Suite | What happened | Result |
|---|---|---|---|---|
| `WP8_GENUINE_REHEARSAL.json` | `62177fb3` ([history](tools/history/wp8_run.62177fb3.py)) | rehearsal | Static checks failed (code 14): `dotnet --list-runtimes` in the unpacked image could not execute. The fixture's umask 077 made the image root and its implicit parent directories `0700`, so image user 1654 could not reach `/usr/bin/dotnet`. No service was started | **FAIL (14)**: defect in my tool |
| `WP8_GENUINE_REHEARSAL_2.json` | `7712802a` ([history](tools/history/wp8_run.7712802a.py)) | rehearsal | Layers unpacked under umask 022, with a permission listing recorded. Static checks OK; `lab-up.sh fresh --registry --rpc --expect-genesis --single-tar` against the TEST DOUBLE as an external endpoint. The guarded script refused at preflight (exit 2, `registry UP` and `genuine_compellio true` STOP) with 0 TAR posts. Steps 2–4 then ran on the double: 35 steps, 0 failures; verifier `VERIFIED_SIMULATED` (exit 4); 1 TAR post in total | **PASS**. Gap: the record showed product commit and tree as `None` |
| `WP8_GENUINE_REHEARSAL_3.json` | `6abb19a9` ([current](tools/wp8_run.py)) | rehearsal | As rehearsal 2, plus a shallow clone of the tag staged into the fixture and `GIT_DIR` set only for the record step. The record now carries commit `c4bc920` and tree `0fab8fa`, equal to the harness's (`provenanceCheck.matches: true`) | **PASS** |
| `WP8_GENUINE_RUN.json` | `6abb19a9` | **genuine, once** | Anvil 1.5.1 and the pinned Registry started on loopback; `lab-up.sh fresh --registry --rpc --expect-genesis --single-tar` observed no TEST DOUBLE signal; `competition_genuine_run.sh` ran with the AUTH-02 text. Preflight all OK; workflow 34 steps, 0 failures; TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` v1, block 1, transaction `0x732ac80b…0416f`; independent verifier `VERIFIED` (exit 0, anchored); `provenanceCheck.matches: true` | **PASS**, genuine label supported |

**Rehearsal records.** Every rehearsal record is labelled `TEST_DOUBLE_REHEARSAL` and `UP_TEST_DOUBLE`. None is
genuine evidence. Each rehearsal changed only my tool, `wp8_run.py`; no product file changed. The failed
rehearsal record is kept as produced.

**No-retry guard.** Before the genuine suite starts, `wp8_run.py` writes a marker, and a second genuine
invocation refuses. The marker exists and was not removed.

## AUTH-02 balance

After the run, the harness read the disposable chain from genesis. It shows 1 transaction and 1 contract creation
(head block 1). This run therefore created **1 TAR** (the evidence manifest). **1 of 2 remains, unused.** No retry
was made, and the optional VERITRACE TAR Profile (WP6) was not built. The Registry storage directory held 2 files
after the run.

## Backend suite

WP8 adds no product change. The tag's product tree `0fab8fa` is the tree WP7 tested:
- backend 681/681 in both vault profiles;
- F04 v1.0 42/44 and v1.1 44/44;
- end-to-end 42/42 with the bundled and the external double;
- reference 80/80;
- frontend gates green.

These results are in [WP7](../WP7/README.md).

## Inputs

| Input | Check |
|---|---|
| Registry image | `inputs/image-record.json`: manifest, config and 8 layer digests of DCAP.Web `341ddd7a` (fetched by `tools/fetch_pinned.py` from the digest in `infrastructure/compellio/config/image-lock.json`). `wp8_run.py` refuses any other manifest and re-checks each blob. The fixture re-verifies every layer before unpacking |
| Anvil | Binary sha256 `b47362d2…a9f738`, a named subject of the foundry v1.5.1 SLSA v1 provenance (`inputs/anvil-attestation-verify.json`, `gh attestation verify` output: signer `foundry-rs/foundry/.github/workflows/release.yml@refs/tags/v1.5.1`, source `b0a9dd9c`, Rekor). `wp8_run.py` refuses any other binary |
| Product | Per-file digests in each record (`productFileDigests`), checked inside the fixture (`sha256sum -c product.sha256`) |
| Harness | `harnessDigests` and `wp8ToolDigests` in each record. The VS Code harness `vscode_run.py` `22b5ee09` is published in [HARNESS](../HARNESS/README.md) |

## Limitations

- **Genuine-run limits.** The run used a local laboratory chain with a one-confirmation laboratory policy, which
  is not production finality. The pins are laboratory pins (see the run context). There is no Asset Explorer
  screenshot. There was no BCBCTI write, no STIX submission and no testnet.
- **Private material.** The raw outputs of each run (private archives and logs) are kept privately and are not
  published. Their digests are in the records (`privateArchiveSha256`).
- **Status.** These are laboratory results. They are not formal acceptance, and no gate is set.

## Integrity

`SHA256SUMS` covers every file in this directory and its subdirectories except itself. `SUMMARY.json` is derived
from the four records by `harness/publish_evidence.py`. The records are copied byte for byte; they contain no
host paths, credentials or keys.
