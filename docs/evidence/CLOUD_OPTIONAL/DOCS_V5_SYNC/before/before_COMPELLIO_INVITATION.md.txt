# Repository access note for Compellio reviewers (draft for the owner)

**Status: draft. Only the owner grants repository access and contacts Compellio.**
- On 12 December 2026 the owner invited the Compellio reviewer account `oic2026-compellio`, named in the organizer
  notice of 2 December ([ORGANIZER_NOTICES.md](ORGANIZER_NOTICES.md)), as a collaborator on the private repository.
- The repository's invitations list shows the invitation (created 08:59:56 UTC). The account is not yet in the
  collaborators list.
- The permission is `write`, the only collaborator permission GitHub offers on a personal repository.

This message has not been sent. Use it in an email alongside the invitation if the owner chooses to, and replace
every remaining `[OWNER: …]` before sending.

---

**Subject:** VERITRACE (github.com/hatezeka/VERITRACE), BlockJump Challenge 3: access to the submission repository

Hello,

I have invited oic2026-compellio as a collaborator on the private repository `github.com/hatezeka/VERITRACE` for
the BlockJump Challenge 3 review. GitHub offers only one collaborator permission on a personal repository (write);
the review needs read access only.

- **Code under review:** the annotated tag `veritrace-challenge3-submission-v4` (commit `ae97db9`) on branch
  `integration/veritrace-total-remediation`.
  - v4 contains the TAR Profile `@context`, BCBCTI submission from the product and the Shadownet testnet path.
    It also includes the bounded `eth_getLogs` scan and BCBCTI tracking through the upstream reconciliation cycle.
  - Unless a tenant registers a TAR profile, the evidence-manifest payload is the same as on the first tag.
  - The first tag, `veritrace-challenge3-submission` (commit `c4bc920`), is where the AUTH-02 genuine run below
    was made. Tags v2 and v3 are intermediate builds. Later commits on the branch add documents and evidence only.
- **Run it yourself:** follow `REVIEWERS.md` in the repository root.
  - The synthetic path takes about five minutes and uses a bundled, clearly labelled Registry test double.
  - The second path runs VERITRACE against a Compellio Registry and Anvil chain that you start from the pinned
    image `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`. VERITRACE records what it observes as labelled
    laboratory pins.
- **Genuine Registry run (AUTH-02, on `c4bc920`):** `docs/evidence/COMPETITION_GENUINE/` holds the sanitized
  record of the product workflow against the pinned Registry on a local Anvil chain. It includes TAR
  `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` and an independent verifier result of
  VERIFIED. `run-context/` describes how and where it ran.
- **Genuine TAR Profile run (AUTH-03, on v2):** `docs/evidence/COMPETITION_GENUINE_PROFILE/` holds the
  record:
  - the profile TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, on its own fresh local chain;
  - the manifest TAR `urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512`, whose `@context` points to
    the profile;
  - an independent verifier result of VERIFIED.
- **Genuine BCBCTI submission (AUTH-06, on v4):** `docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/`. One
  submission to the pinned BCBCTI on a local chain: 10 steps, 0 failures. BCBCTI created one TAR and its manifest
  lists the exact version with that TAR. The TAR is not yet verified against the Registry and chain. The earlier
  run on v3 (AUTH-05) is partial.
- **Etherlink Shadownet testnet (AUTH-04 on v3, AUTH-07 on v4), both partial:**
  - `docs/evidence/COMPETITION_TESTNET/` and `docs/evidence/COMPETITION_TESTNET_V4/`: each run created one genuine
    TAR contract on Shadownet, and neither completed the binding.
  - On v3, the public node refused an unbounded log query. This was a product defect, fixed in v4.
  - On v4, the Registry created the contract, then answered HTTP 500 and kept no record. VERITRACE stopped in
    manual review.
- **Report traceability:** `docs/competition/TRACEABILITY.md` maps each report statement to its evidence.

This is a laboratory build with synthetic data, a local chain and laboratory keys. The limitations are listed in
`REVIEWERS.md` and in the report.

Kind regards,
[OWNER: name]
[OWNER: team or applicant name], [OWNER: contact address]
