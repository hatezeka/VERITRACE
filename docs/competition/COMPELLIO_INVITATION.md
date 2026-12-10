# Repository access note for Compellio reviewers (draft for the owner)

**Status: draft. Only the owner grants repository access and contacts Compellio; nothing has been sent, and no
permission has been changed.** Use this text in the GitHub invitation message, or in an email alongside it, once
the support channel has named the recipient account (see [SUPPORT_CHANNEL_QUESTION.md](SUPPORT_CHANNEL_QUESTION.md),
question 2). Replace every `[OWNER: …]` before sending.

---

**Subject:** VERITRACE (BlockJump Challenge 3): read access to the submission repository

Hello,

I have given [OWNER: GitHub account] read access to `github.com/hatezeka/VERITRACE` for the BlockJump
Challenge 3 review.

- **Code under review:** the annotated tag `veritrace-challenge3-submission` on branch
  `integration/veritrace-total-remediation` (commit `c4bc920`). Later commits on that branch add documents only.
- **Run it yourself:** follow `REVIEWERS.md` in the repository root.
  - The synthetic path takes about five minutes and uses a bundled, clearly labelled Registry test double.
  - The second path runs VERITRACE against a Compellio Registry and Anvil chain that you start from the pinned
    image `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`. VERITRACE records what it observes as labelled
    laboratory pins.
- **Genuine Registry run:** `docs/evidence/COMPETITION_GENUINE/` holds the sanitized record of the product
  workflow against the pinned Registry on a local Anvil chain. It includes TAR
  `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` and an independent verifier result of
  VERIFIED. `run-context/` describes how and where it ran.
- **Report traceability:** `docs/competition/TRACEABILITY.md` maps each report statement to its evidence.

This is a laboratory build with synthetic data, a local chain and laboratory keys. The limitations are listed in
`REVIEWERS.md` and in the report.

Kind regards,
[OWNER: name]
[OWNER: team or applicant name], [OWNER: contact address]
