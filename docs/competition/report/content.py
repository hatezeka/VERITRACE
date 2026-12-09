# Report content for the BlockJump PoC Report Template v1.2.
# Markup: **bold**, [[placeholder]] (rendered highlighted, must be filled before export).

PROJECT = "VERITRACE — independently verifiable security evidence"

IDENTITY = {
    "Challenge": "3 Cybersecurity",
    "Team or applicant": "[[Team name, or applicant name if applying alone]]",
    "Members and roles": "[[Name (role), name (role) …]]",
    "Contact email": "[[one contact address]]",
    "Code repository": "https://github.com/hatezeka/VERITRACE — branch integration/veritrace-total-remediation "
                       "[[tag after the final run]]. Private: Compellio access [[granted on date]].",
    "Demo video": "[[URL of the 2-minute video]]",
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
          "the chain. One changed byte gives FAILED; an unreachable chain gives INCONCLUSIVE; a test-network "
          "commitment gives VERIFIED_SIMULATED, never VERIFIED."),
    ("b", "**Investigation records.** Forensic examinations, a provenance graph and a custody state machine with "
          "independent approval record who did what to which version. SOC alerts and incidents keep every "
          "decision and its reviewer; an incident handoff reaches custody only after a separate custodian approves "
          "it and the named recipient accepts it. Private threat intelligence stays inside its TLP audience, and "
          "TLP:RED indicators stay inactive unless the source authorises a reviewer."),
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
    ("b", "**Product workflow on the genuine Registry:** [[TAR ID, version, block and transaction from "
          "docs/evidence/COMPETITION_GENUINE; delete this bullet if that run is not done]]"),
    ("b", "**Integrated build:** [[automated tests on the final candidate, with and without vault encryption]] and "
          "[[end-to-end steps on the final candidate]] against a labelled Registry test double; an independent "
          "evaluation harness ran [[F05_CASES]] sealed "
          "black-box, scientific and security cases with [[F05_PASS]] passing and none failing; the rest need "
          "genuine services or human adjudicators (docs/evidence/F05_INTEGRATED_RUN). [[F04 security suite on the "
          "final build: 44/44 required; 40/44 on 9 December (PRB-CL-25), fix pending]]"),
    ("h", "Partial or planned"),
    ("p", "Laboratory deployment with synthetic data on a local chain. Not yet done: production key management "
          "(laboratory keys only; custody records are not yet signed), SOC alert and threat-intelligence views in the "
          "console (the console covers incidents; alerts, matches and BCBCTI checks are API-only), the ML/NLP/LLM "
          "research prototypes inside the product, BCBCTI writes from the product (reads are checked against a test "
          "double only), Asset Explorer inside the product workflow, containers and TLS. The adaptive missing-evidence "
          "detector is not yet shown to beat a well-chosen fixed window. No legal-admissibility claim."),
    ("p", "**Run it.** The README on the submission branch gives the commands: start the isolated PostgreSQL 16 lab "
          "(scripts/lab-up.sh fresh --double), run scripts/e2e_workflow.py, then veritrace_verify on the exported "
          "package. scripts/competition_genuine_run.sh repeats the workflow against a genuine Registry and Anvil."),
]

S2 = [
    ("p", "**Users and buyers.** Users are SOC analysts and evidence custodians who prepare handoffs, and the "
          "recipients who check them. The buyer is the SOC director or MSSP service owner who pays for disputed, slow "
          "or repeated evidence checks. These roles come from desk research; we have **not yet interviewed "
          "customers**, so demand is a hypothesis to test."),
    ("p", "**Where we start.** MSSPs and mature SOCs that hand evidence to other organisations, then regulated "
          "finance: in Kosovo, 10 commercial banks and 12 insurers (Central Bank of Kosovo, 2026). Independent "
          "auditors are a channel: a free verifier for recipients creates pull on producers."),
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
    ("p", "**Next steps.** Run the guarded genuine workflow on the integrated build, decide key management so custody "
          "records are signed and stored encrypted, then run customer discovery and one pilot."),
]
