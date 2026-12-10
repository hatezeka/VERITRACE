# Run context of the genuine product run (AUTH-02)

The parent directory holds the record exactly as `product/scripts/genuine_run_record.py` wrote it (`README.md`,
`RECORD.json`, `SHA256SUMS`; check with `sha256sum -c SHA256SUMS` there). This directory adds the context that the
record tool does not capture. Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the WP8 harness
record [`docs/evidence/VSCODE/WP8/WP8_GENUINE_RUN.json`](../../VSCODE/WP8/WP8_GENUINE_RUN.json) or its inputs.

| Item | Value |
|---|---|
| Authorization | AUTH-02, recorded verbatim in `RUN_CONTEXT.json` → `authorization.text` |
| Code | Tag `veritrace-challenge3-submission` (object `eb7d752`) → commit `c4bc92067680ee6b76e9d38235f2f07bfe251faf`, product tree `0fab8fa5451bb1a062c8b6acc9ca55a6385af609`; the record, the harness and origin agree |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7` (DCAP.Web `341ddd7a`, the digest in `infrastructure/compellio/config/image-lock.json`); 8 layers re-verified and unpacked, run as image user 1654 on `127.0.0.1:26060`, ASP.NET Core 8.0.34, Production |
| Chain | Anvil 1.5.1 (source `b0a9dd9c`), binary sha256 `b47362d2…a9f738`, which is a named subject of the foundry-rs/foundry `release.yml@refs/tags/v1.5.1` SLSA v1 provenance (Rekor); chain 31337 on `127.0.0.1:28545`, genesis `0xf2be2a70…a8e8998` |
| Isolation | VERITRACE-MEC06-TEST fixture: unshared network, PID and mount namespaces, loopback only, tmpfs. VERITRACE-LAB was stopped before and after the run. The retained stores and AUTH-01 were not touched |
| Preflight | registry UP, genuine_compellio true, batch_anchoring false, migrations CURRENT, chain_trust PINNED, genesis MATCHES_PIN: all OK |
| Result | TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` v1, block 1, transaction `0x732ac80b…0416f`; workflow 34 steps, 0 failures; product disposition VERIFIED (INDEPENDENTLY_VERIFIED_ON_CHAIN) |
| Independent verifier | `veritrace_verify verify-commitment --profile anchored`: VERIFIED, exit 0. The observed TAR contract code `20f41f90…5d29` equals the DCAP.Web `341ddd7a` reference pin |
| AUTH-02 balance | Allowance 2. The chain after the run has 1 transaction and 1 contract creation, so this run created 1 TAR. 1 remains unused, and nothing else is planned (no retry; WP6 TAR Profile not built) |

## Limitations

- Local Anvil chain with the laboratory confirmation policy (one confirmation). This is not production finality.
  No testnet was used, because C6 is not authorized.
- The pins are laboratory pins. The runtime and creation code values are reference pins from DCAP.Web `341ddd7a`,
  not observed at setup. The verifier then observed the deployed TAR code, and it matches the runtime pin.
- Readiness calls the Registry genuine because it is declared `GENUINE_LAB` and no TEST DOUBLE signal is
  observed. In Production the Registry serves no swagger route (HTTP 404, recorded as `RESPONDED`). That the
  binary is the Compellio Registry rests on two facts: the harness started it from the digest-verified pinned
  image, and the on-chain code matches the reference pin.
- There is no Asset Explorer screenshot. The Explorer is not part of the pinned image, and AUTH-02 does not allow
  touching the retained Explorer.
- This run made no BCBCTI write and no STIX submission.
- The record tool reads the commit and tree with `git`. The fixture tree has no Git metadata, so the harness
  staged a shallow clone of the tag, with its remote configuration removed. It set `GIT_DIR` only for the
  record step. `provenanceCheck` confirms the result equals the harness's commit and tree.
- Raw outputs (end-to-end directory, export, payload and logs) stay in a private archive
  (`privateArchiveSha256` in `RUN_CONTEXT.json`) and are not published.
- This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers `README.md` and `RUN_CONTEXT.json`.
