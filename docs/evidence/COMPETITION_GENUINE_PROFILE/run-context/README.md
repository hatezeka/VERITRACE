# Run context of genuine run A (AUTH-03, TAR Profile)

The parent directory holds the record exactly as `product/scripts/genuine_run_record.py` wrote it: `README.md`,
`RECORD.json` and `SHA256SUMS` (check with `sha256sum -c SHA256SUMS` there). This directory adds the context the
record tool does not capture. Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the harness record
[`docs/evidence/VSCODE/AUTH03/AUTH03_TAR_PROFILE_RUN.json`](../../VSCODE/AUTH03/AUTH03_TAR_PROFILE_RUN.json) or from
its inputs. [AUTHORIZATION.txt](AUTHORIZATION.txt) is the owner's AUTH-03 text, verbatim.

| Item | Value |
|---|---|
| Authorization | AUTH-03, decided by the owner on 11 December 2026 at 17:18 CET. Run A only; B (BCBCTI) and C (Shadownet testnet) are not authorized |
| Code | Tag `veritrace-challenge3-submission-v2` (object `d99f0b4`) → commit `3ff008c8d9f95e55cf1d2de12c5aac67333d34d0`, product tree `d05f4a488fda3ae1382c0b8762885a061d3e4125`. This is the tree regression-tested in [INTEGRATION_OPTIONAL](../../INTEGRATION_OPTIONAL/README.md). The record, the harness and origin agree |
| Settings | `VERITRACE_GENUINE_TAR_PROFILE=1`, `RECORD_DIR=../docs/evidence/COMPETITION_GENUINE_PROFILE`, `lab-up.sh fresh --registry --rpc --expect-genesis --single-tar` |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7` (DCAP.Web `341ddd7a`). The same digest-verified layers and the same launch as the AUTH-02 run: image user 1654, `127.0.0.1:26060`, Production |
| Chain | Anvil 1.5.1, binary sha256 `b47362d2…a9f738` (attested, the same binary as AUTH-02). Chain 31337 on `127.0.0.1:28545`, genesis `0x68a1cf94…aba82187` |
| Isolation | VERITRACE-MEC06-TEST fixture: unshared network, PID and mount namespaces, loopback only, tmpfs. VERITRACE-LAB was Stopped before and after. AUTH-01, AUTH-02 and the retained stores were not touched |
| Preflight | registry UP, genuine_compellio true, batch_anchoring false, migrations CURRENT, chain_trust PINNED, genesis MATCHES_PIN: all OK |
| Profile TAR | `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` v1, block 1, transaction `0xd742e4ac…8c91af`. Subject `TAR_PROFILE` (`veritrace.evidence-manifest`), VERIFIED, `GENUINE_LAB`, `genuine_anchor: true` |
| Manifest TAR | `urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` v1, block 2, transaction `0x0fdeb8d3…846bb1`. VERIFIED (INDEPENDENTLY_VERIFIED_ON_CHAIN), `GENUINE_LAB` |
| `@context` | The manifest TAR's `@context` equals the profile TAR (workflow step 7a), and its `@type` is `veritrace:EvidenceManifestCommitment` |
| Workflow | 38 steps, 0 failures. 5c and 5d (profile registered and anchored), 7a, 9f (the package carries 2 chain-evidence files), 10 (package verifier VERIFIED, exit 0, genuine anchoring) and 10d (`profile_reference` VALID/MATCH) all pass |
| Independent verifier | `veritrace_verify verify-commitment --profile anchored` on the manifest TAR returned VERIFIED, exit 0. The observed TAR contract code `20f41f90…5d29` equals the DCAP.Web `341ddd7a` reference pin |
| Record | `genuine_label_supported: true`, no problems |
| AUTH-03 balance | Allowance 2. The chain after the run has 2 transactions and 2 contract creations, so this run created 2 TARs, profile and manifest. **0 remain.** No retry |

## The profile TAR's URN matches the AUTH-02 manifest TAR's

The profile TAR's URN, `…0x5fbdb2315678afecb367f032d93f642f64180aa3`, is the same string as the manifest TAR of
the AUTH-02 run in [COMPETITION_GENUINE](../../COMPETITION_GENUINE/README.md). Each disposable Anvil chain starts
empty, so the first contract created on it always gets the same address. The two are different records on
different chains:

| Run | Genesis | Transaction |
|---|---|---|
| AUTH-02 | `0xf2be2a70…a8e8998` | `0x732ac80b…0416f` |
| AUTH-03 | `0x68a1cf94…aba82187` | `0xd742e4ac…8c91af` |

## Limitations

- **Chain.** This is a local Anvil chain with the laboratory confirmation policy (one confirmation), not production
  finality. No testnet was used, because C6 is not authorized.
- **Pins.**
  - The pins are laboratory pins. The runtime and creation code are reference pins from DCAP.Web `341ddd7a`, not
    observed at setup.
  - The verifier observed the manifest TAR's code, and it matches the runtime pin.
  - The profile TAR's binding records the same code digest.
- **Verifier scope.** `verify-commitment` checks one Registry CREATE, the manifest TAR. The profile TAR is checked by
  the package verifier in workflow steps 10 and 10d.
- **Genuineness.** Readiness calls the Registry genuine because it is declared `GENUINE_LAB` and no TEST DOUBLE
  signal is observed. That the binary is the Compellio Registry rests on two facts:
  - the harness started it from the digest-verified pinned image;
  - the on-chain code matches the reference pin.
- **No Asset Explorer screenshot.**
- **No BCBCTI write and no STIX submission.**
- **Raw outputs** stay in a private archive (`privateArchiveSha256`) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers `AUTHORIZATION.txt`, `README.md` and `RUN_CONTEXT.json`.
