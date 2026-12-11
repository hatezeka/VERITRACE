# Repository access note for Compellio reviewers (draft for the owner)

**Status: draft. Only the owner grants repository access and contacts Compellio; nothing has been sent, and no
permission has been changed.** Use this text in the GitHub invitation message, or in an email alongside it, once
the support channel has named the recipient account (see [SUPPORT_CHANNEL_QUESTION.md](SUPPORT_CHANNEL_QUESTION.md),
question 2). Replace every `[OWNER: …]` before sending.

---

**Subject:** VERITRACE (github.com/hatezeka/VERITRACE), BlockJump Challenge 3: read access to the submission repository

Hello,

I have given [OWNER: GitHub account] read access to `github.com/hatezeka/VERITRACE` for the BlockJump
Challenge 3 review.

- **Code under review:** the annotated tag `veritrace-challenge3-submission-v2` on branch
  `integration/veritrace-total-remediation`.
  - v2 adds three optional paths: TAR Profile `@context`, BCBCTI submission from the product, and a Shadownet
    testnet configuration. The TAR Profile has a genuine run (below). The other two are tested only against
    labelled test doubles.
  - Unless a tenant registers a TAR profile, the evidence-manifest payload is the same as on the first tag.
  - The first tag, `veritrace-challenge3-submission` (commit `c4bc920`), is where the AUTH-02 genuine run below
    was made. Later commits on the branch add documents and evidence only.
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
- **Report traceability:** `docs/competition/TRACEABILITY.md` maps each report statement to its evidence.

This is a laboratory build with synthetic data, a local chain and laboratory keys. The limitations are listed in
`REVIEWERS.md` and in the report.

Kind regards,
[OWNER: name]
[OWNER: team or applicant name], [OWNER: contact address]
