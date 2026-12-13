# Repository access note for Compellio reviewers (draft for the owner)

**Status: superseded on 13 December 2026.** The owner made the repository public, so reviewers need no
invitation and this access email is not needed. The draft is kept as a record.
- On 12 December 2026 the owner invited the Compellio reviewer account `oic2026-compellio`, named in the organizer
  notice of 2 December ([ORGANIZER_NOTICES.md](ORGANIZER_NOTICES.md)), as a collaborator on the private repository.
- The repository's invitations list showed the invitation (created 08:59:56 UTC). On 12 December the account was
  not yet in the collaborators list; the owner confirms acceptance in Settings → Collaborators.
- The permission is `write`, the only collaborator permission GitHub offers on a personal repository.

This message has not been sent. Use it in an email alongside the invitation if the owner chooses to.

---

**Subject:** VERITRACE (github.com/hatezeka/VERITRACE), BlockJump Challenge 3: access to the submission repository

Hello,

I have invited oic2026-compellio as a collaborator on the private repository `github.com/hatezeka/VERITRACE` for
the BlockJump Challenge 3 review. GitHub offers only one collaborator permission on a personal repository (write);
the review needs read access only.

- **Code under review:** the annotated tag `veritrace-challenge3-submission-v5` (commit `6ed1c4e`) on the default
  branch `integration/veritrace-total-remediation`.
  - v5 contains the TAR Profile `@context`, BCBCTI submission from the product with its TAR bound through the
    Registry and chain, the Shadownet testnet path and a one-command reviewer quickstart.
  - Unless a tenant registers a TAR profile, the evidence-manifest payload is the same as on the first tag.
  - The first tag, `veritrace-challenge3-submission` (commit `c4bc920`), is where the AUTH-02 genuine run below
    was made. Tags v2 to v4 are intermediate builds. Later commits on the branch add documents, evidence and the demo-video presenter only.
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
- **Genuine BCBCTI submission (AUTH-08, on v5):** `docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/`. One
  submission to the pinned BCBCTI on a local chain: 10 steps, 0 failures. BCBCTI created one TAR and its manifest
  lists the exact version with that TAR; VERITRACE read the TAR back from the Registry, found the object's digest
  in it and bound it to the chain: `VERIFIED`. Earlier runs: v3 (AUTH-05) partial, v4 (AUTH-06) 10/0 with the TAR
  not yet verified.
- **Etherlink Shadownet public testnet, chain 127823 (AUTH-09, on v5), complete:**
  `docs/evidence/COMPETITION_TESTNET_V5/`. The genuine Registry registered the profile TAR and the manifest TAR on
  Shadownet (blocks 7,805,125 and 7,805,128); 38 steps, 0 failures; the independent verifier returned `VERIFIED`
  with 3 confirmations (not finality, not mainnet). Earlier runs are partial and kept unchanged: v3 (AUTH-04,
  `docs/evidence/COMPETITION_TESTNET/`) stopped on an unbounded log query, a product defect fixed in v4; v4
  (AUTH-07, `docs/evidence/COMPETITION_TESTNET_V4/`) stopped when the Registry answered HTTP 500 after creating the
  contract.
- **Demo video:** https://youtu.be/1SrrTTBZKvs
- **Report traceability:** `docs/competition/TRACEABILITY.md` maps each report statement to its evidence.

This is a laboratory build with synthetic data, a local chain and laboratory keys. The limitations are listed in
`REVIEWERS.md` and in the report.

Kind regards,
Hata Zeka
VERITRACE, applicant Hata Zeka, hata.zeka@umib.net
