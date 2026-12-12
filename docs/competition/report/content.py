# Report content for the BlockJump PoC Report Template v1.2.
# Markup: **bold**, [[placeholder]] (rendered highlighted, must be filled before export).

PROJECT = "VERITRACE — independently verifiable security evidence"

IDENTITY = {
    "Challenge": "3 Cybersecurity",
    "Team or applicant": "VERITRACE (applicant: Hata Zeka)",
    "Members and roles": "Hata Zeka (sole member)",
    "Contact email": "hata.zeka@umib.net",
    "Code repository": "VERITRACE (github.com/hatezeka/VERITRACE) — tag veritrace-challenge3-submission (the first "
                       "genuine run, commit c4bc920), tag "
                       "veritrace-challenge3-submission-v5 (the genuine BCBCTI and testnet runs below; commit "
                       "6ed1c4e1411846271fe24874f62095b020c2d3a1) and tag veritrace-challenge3-submission-v6 (the current "
                       "build: v5 plus NLP and ML run by the product), all on branch integration/veritrace-total-remediation; "
                       "reviewer guide REVIEWERS.md. Private GitHub repository; the Compellio reviewer account "
                       "oic2026-compellio was invited as a collaborator on 12 December 2026.",
    "Demo video": "[[OWNER: URL of the 2-minute video]]",
}

S1 = [
    ("p", "**The problem.** When a SOC, an MSSP or an incident-response team hands evidence to someone else — a client, "
          "an auditor, an insurer, an investigator — the recipient has to trust the sender’s export. Files can be "
          "altered, swapped for another version or back-dated between collection and review, and a compromised or "
          "careless producer server can do it without anyone noticing. A hash list sent with the files does not "
          "help, because it comes from the same source."),
    ("p", "**What VERITRACE does.** It turns an evidence handoff into something the recipient can check on their "
          "own. Each item is stored as exact bytes, described by a signed canonical manifest and committed to the "
          "Compellio Registry as a TAR. The recipient runs a standalone verifier that trusts nothing from our server "
          "and answers VERIFIED, FAILED or INCONCLUSIVE, never VERIFIED when a check could not be completed."),
    ("h", "Workflow (laboratory build)"),
    ("b", "**Intake and seal.** Exact bytes and SHA-256, per-tenant storage behind PostgreSQL forced row-level "
          "security and encrypted at rest (AES-256-GCM, laboratory key), an RFC 8785 manifest signed with Ed25519, a "
          "hash chain with signed checkpoints."),
    ("b", "**Registry commitment.** A durable intent is written before dispatch; the gateway then calls the Registry "
          "API (POST /api/v1/TAR), reads the record back through the version and receipt raw routes as exact bytes, "
          "and binds it to the chain transaction, receipt, event and pinned contract code read directly over RPC. A "
          "201 response alone is never accepted as proof, and uncertain writes are reconciled read-only, never "
          "blindly replayed."),
    ("b", "**Package and approval.** A deterministic signed package is released only after a second person "
          "approves it; self-approval is refused and audited."),
    ("b", "**Independent verification.** veritrace_verify re-derives every check from the package, the Registry and "
          "the chain. One changed byte gives FAILED; an unreachable chain gives INCONCLUSIVE; a commitment made "
          "through the labelled Registry TEST DOUBLE gives VERIFIED_SIMULATED, never VERIFIED; a public testnet is "
          "not a simulation and has its own policy."),
    ("b", "**Investigation records.** Forensic examinations, a provenance graph and a custody state machine with "
          "independent approval record who did what to which version. STIX threat intelligence can be prepared "
          "for BCBCTI and its status observations retained."),
    ("h", "Why a verifiable record matters, and what we learned"),
    ("p", "The Registry gives the recipient a reference that neither party can quietly rewrite: every version stays "
          "readable and its checksum sits in its own contract. Testing the genuine Registry also taught us to treat it "
          "as untrusted input. It commits SHA-256 of the JSON exactly as transmitted, which matched RFC 8785 "
          "canonicalisation in only 2 of 17 cases, so our verifier hashes the raw-route bytes. Experiments against the "
          "official image also showed acknowledged updates without an on-chain commitment and lost writes under "
          "concurrency; VERITRACE therefore requires independent chain evidence for every commitment."),
    ("h", "Evidence of a working PoC"),
    ("b", "**Genuine Compellio Registry** (pinned build, local Anvil chain 31337): 15 TARs created and one updated "
          "twice; all 17 transactions verified independently; versions 1–3 retrievable; the genuine Asset Explorer "
          "showed current and historical versions."),
    ("b", "**Genuine BCBCTI:** a STIX indicator became a TAR anchored on the chain; versions 1–3 and duplicate "
          "suppression exercised; the TAR, manifest and artifact verified independently."),
    ("b", "**Product workflow on the genuine Registry:** on the submission tag (commit c4bc920), the 34-step product workflow ran "
          "against the pinned Compellio Registry (DCAP.Web 341ddd7a) and a local Anvil chain with no failure. It "
          "created TAR urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3, version 1, in block 1 "
          "(transaction 0x732ac80b…0416f), and the standalone verifier returned VERIFIED "
          "(docs/evidence/COMPETITION_GENUINE)."),
    ("b", "**TAR Profile on the genuine Registry:** on tag v2, a second authorized run on a fresh local chain registered "
          "the VERITRACE evidence-manifest profile as TAR urn:tar:eip155.31337:0x5fbdb231…0aa3 and then the manifest "
          "TAR urn:tar:eip155.31337:0xe7f1725e…0512, whose @context points to that profile. All 38 workflow steps "
          "passed and the standalone verifier returned VERIFIED (docs/evidence/COMPETITION_GENUINE_PROFILE)."),
    ("b", "**Integrated build:** on tag v5, 743/743 automated tests pass with vault encryption off and on, 42/42 "
          "end-to-end steps pass against a labelled Registry test double (46/46 with a TAR profile), and the console "
          "passes 663/663 unit tests and 461 browser tests with none failing. A clean install from the hash-locked "
          "dependencies on a fresh clone passes the one-command reviewer check. On tag v5 itself, a separately "
          "written evaluation harness ran [[F05_CASES]] sealed black-box, scientific and security cases with "
          "[[F05_PASS]] passing and none failing, the F04 security suite included (44/44); the rest need genuine "
          "services, policies or human adjudicators (docs/evidence/INTEGRATION_V5, docs/evidence/CLOUD_OPTIONAL/CHECKLIST_V5)."),
    ("b", "**BCBCTI submission from the product, genuine and verified:** on tag v5, one synthetic STIX indicator "
          "went through preparation, second-person approval and a single dispatch to the pinned BCBCTI on a local "
          "chain. BCBCTI accepted it, refused a second dispatch and listed the exact version with its TAR. VERITRACE "
          "then read that TAR back from the Registry, found our object's digest inside it and bound it to the chain: "
          "VERIFIED, all 10 steps passed (docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5). On v3 and v4 the same "
          "path stopped earlier."),
    ("b", "**Public Shadownet testnet (chain 127823), complete:** on tag v5 the genuine Registry registered the "
          "profile and the manifest TAR on Shadownet (blocks 7,805,125 and 7,805,128); all 38 steps passed and the "
          "standalone verifier returned VERIFIED under the testnet’s 3-confirmation policy "
          "(docs/evidence/COMPETITION_TESTNET_V5). Two earlier runs were partial and stopped in manual review instead "
          "of claiming success: on v3 our unbounded log query (fixed in v4), on v4 a Registry defect that reads the "
          "deployment receipt only once (HTTP 500). The v5 run used a loopback relay that only delays that receipt "
          "answer; in this run it did not need to."),
    ("b", "**NLP and ML inside the product (tag v6, laboratory):** an examiner's request extracts indicators from a "
          "sealed text item in a resource-limited worker, with exact byte spans, as unverified textual assertions "
          "(a denied CVE is marked negated). A Random Forest trained only on synthetic data is run on the exact "
          "vault unit after a second analyst validates it and a SOC manager approves it; the submitter cannot "
          "approve, and a tampered model file is never run. Results are advisory. 748/748 tests, 42/42 and 46/46 "
          "end-to-end steps (docs/evidence/CLOUD_OPTIONAL/V6_AI_PRODUCT)."),
    ("h", "Partial or planned"),
    ("p", "Laboratory deployment with synthetic data on a local chain and the public Shadownet testnet; no mainnet. Not yet done: production key management "
          "(laboratory keys only; custody records are not yet signed), SOC event and alert views in the console, an "
          "LLM inside the product (no authorized model), console views and real-data training for NLP and ML, "
          "the Asset Explorer inside the product workflow, "
          "containers and TLS, and later TAR versions of a BCBCTI submission. No legal-admissibility claim."),
    ("p", "**Run it.** REVIEWERS.md on the default branch: check out tag v6 and run "
          "sudo product/scripts/reviewer-quickstart.sh, which installs the locks, starts the PostgreSQL 16 lab, "
          "verifies a package and a tampered copy and prints PASSED. With your own Registry and Anvil from the "
          "pinned image, use scripts/lab-up.sh fresh --registry --rpc instead."),
]

S2 = [
    ("p", "**Users and buyers.** Users are SOC analysts and evidence custodians who prepare handoffs, and the "
          "recipients who check them. The buyer is the SOC director or MSSP service owner who pays for disputed, slow "
          "or repeated evidence checks. These roles come from desk research; we have **not yet interviewed "
          "customers**, so demand is a hypothesis to test."),
    ("p", "**Where we start.** MSSPs and mature SOCs that hand evidence to other organisations, then regulated "
          "finance: in Kosovo, 10 commercial banks and 12 insurers (Central Bank of Kosovo, 2026). Independent "
          "auditors are a channel: a free verifier for recipients creates pull on producers."),
    ("p", "**Why now.** Incident evidence now has to stand up on a regulator’s clock. Kosovo’s central bank requires "
          "financial institutions to notify it within 4 hours, report within 72 hours and 30 days, keep detailed "
          "incident-handling records and have independent audits (CBK Regulation on Information Systems and Cyber Risk "
          "Management, August 2025); Law No. 08/L-173 (2023) created a national Cyber Security Agency. In the EU, NIS2 "
          "(24 hours, 72 hours, one month) and DORA (since 17 January 2025) impose the same staged reports. Every report "
          "is evidence that a supervisor or auditor may later check."),
    ("p", "**What people use today.** SIEM case exports (Splunk, Microsoft Sentinel, QRadar, Elastic), forensic suites "
          "(AXIOM, FTK, Autopsy), evidence platforms such as Axon Evidence, CTI platforms (MISP, OpenCTI) and trust "
          "primitives (Sigstore, immudb, OpenTimestamps). VERITRACE consumes their exports rather than replacing them."),
    ("p", "**First users and pilot.** A 90-day non-production pilot with one consenting MSSP or SOC: self-hosted, "
          "synthetic or redacted data, about 15 person-days of effort, and pre-registered measures. Expected "
          "barriers are the buyer’s security review, privacy rules for ledgers (evidence stays off-chain; only a "
          "minimal commitment is registered), open upstream defects and the lack of a reference customer."),
    ("p", "**Business model (hypotheses).** Self-hosted annual subscription per organisation, an MSSP licence covering "
          "client tenants, a cost-recovery paid pilot and a free recipient verifier. Our cost model puts break-even "
          "at roughly 8–14 paying organisations, so MSSPs and regional expansion matter from the start. No price has "
          "been offered and there is no revenue yet."),
]

S3 = [
    ("p", "**What is new.** Today the recipient trusts the producer’s platform or a hash list sent alongside the files. "
          "VERITRACE gives the recipient an independent check that binds the bytes, the custody steps and an external "
          "Registry version, and says so honestly when it cannot finish: unavailable inputs become INCONCLUSIVE, "
          "simulated anchoring is labelled simulated, and an upstream “201 Created” is not treated as proof."),
    ("p", "**Who benefits.** Recipients can check evidence themselves; producers spend less time defending exports; "
          "organisations keep a custody record that survives changes to the producing system."),
    ("p", "**How we will measure impact.** In the pilot: median and 95th-percentile verification time against the "
          "current handoff; share of seeded alterations, wrong versions and missing items detected; zero cross-tenant "
          "disclosures; share of recipients who complete verification without vendor help; and analyst time to "
          "prepare a releasable package."),
    ("p", "**Next steps.** Decide production key management so custody records are signed and evidence is "
          "encrypted under managed keys, report the receipt defect to Compellio, "
          "bring the Asset Explorer into the product workflow, then run customer discovery and one pilot."),
]
