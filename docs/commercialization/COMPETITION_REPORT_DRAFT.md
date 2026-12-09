<!--
DRAFT FOR THE OFFICIAL TEMPLATE — NOT SUBMITTED.
Paste into "BlockJump PoC Report Template" v1.2 (SHA-256 E822DE6B…1B54), delete the instruction box and every grey prompt, export to PDF, confirm ≤ 4 pages.
Bracketed [D-xx] markers are open dependencies listed in REMAINING_EVIDENCE_AND_DEPENDENCIES.md. Remove each marker only when its dependency is closed.
Every capability sentence maps to a claim ID in VERIFIED_CLAIMS_REGISTER.json (shown as {VC-…}; delete the braces before export).
Word budget: body ≤ 1,750 words so the four-page limit holds with the template's tables and 11 pt text.
-->

# VERITRACE — Independently verifiable evidence handoff

| Field | Value |
|---|---|
| Project name | VERITRACE — Cyber Trust & Intelligence Platform |
| Challenge | Challenge 3 — Cybersecurity |
| Team or applicant | [D-01 applicant or team name and eligible category] |
| Members and roles | [D-01 names and roles] |
| Contact email | [D-01 one contact email] |
| Code repository | https://github.com/hatezeka/VERITRACE — submission branch or tag [D-02]; Compellio access granted [D-03] |
| Demo video (≤ 2 min) | [D-04 URL] |

## 1. Scope and features — what we built and what it does

**Security process.** When a security team hands incident evidence to another organization — a client, an auditor, an investigator — the recipient usually has to trust the sender's export. VERITRACE makes that handoff checkable: the recipient can confirm the exact bytes, the custody steps and the external commitment on their own, and the system reports *inconclusive* rather than *verified* whenever any check cannot be completed.

**Threat addressed.** Silent alteration, substitution or back-dating of evidence between collection and review; a compromised or mistaken producer server; and upstream services that acknowledge writes they did not commit.

**How it works (laboratory build).**

1. Evidence is ingested as exact bytes, sealed and stored per tenant behind forced row-level security {VC-L01}.
2. A signed package is assembled and approved by a second person (separation of duties) {VC-L01}.
3. A minimal commitment is registered as a TAR through the **Compellio Registry API** and bound to the chain transaction, contract code and event that carry it {VC-G06 [D-05]}.
4. A standalone verifier, run by the recipient, re-reads the Registry raw routes as exact bytes, re-derives the chain evidence and compares everything without trusting the VERITRACE server; simulated or incomplete evidence can never produce VERIFIED {VC-L03}.
5. Forensic examinations, a provenance graph and a custody state machine with independent approval record who did what to which version {VC-L04}.

**Genuine Compellio integration.**

- The VERITRACE product's Registry workflow succeeded against the genuine Registry and a local Anvil chain [D-05: insert TAR ID, version, transaction hash and the verifier's result line only after the sanitized run record is in the repository] {VC-G06}.
- Earlier laboratory runs against the genuine pinned Registry created 15 TARs and 2 updates; all 17 transactions were verified independently and versions 1–3 remained retrievable; the genuine Asset Explorer displayed current and historical versions {VC-G01, VC-G02}.
- Genuine BCBCTI registered a STIX object as a TAR and anchored it; versions and duplicate suppression were exercised {VC-G04}.

**What we learned about the Registry.** Independent recomputation showed that the Registry commits SHA-256 of the transmitted JSON root, which matches RFC 8785 canonicalization in only 2 of 17 cases {VC-G03}. Experiments against the official image also found acknowledged updates without on-chain commitment, lost writes under concurrency and unauthenticated writes. VERITRACE therefore treats every Registry response as untrusted and requires independent chain evidence {VC-G05}.

**Tested scope.** The forensics, provenance and custody candidate passes 502/502 automated tests, 42/42 end-to-end steps, 26/26 console checks and 14/14 recovery steps on a clean clone; these runs use a labelled test double for the Registry, so they test VERITRACE's logic, not Compellio {VC-L02}.

**Limitations (stated plainly).** Laboratory deployment on a local chain; synthetic data. Only the MEC04.02 Registry workflow has passed genuine integration [D-05; if D-05 stays open, write instead: "the product's genuine Registry run is documented by the developer and will be added to the repository"]; forensics/custody (MEC05), AI services, the React console and security hardening are lab-tested on separate branches and not yet integrated {VC-P01}. Custody records are not yet signed and receipt attestation is blocked pending key-management decisions {VC-P03}. Not production-ready; no legal-admissibility claim.

**Run it.** [D-02: repository path of the submission branch's README with the exact commands: start the isolated PostgreSQL, `scripts/lab-up.sh fresh`, run `scripts/e2e_workflow.py`, then `veritrace_verify verify-commitment` on the exported package. State which commands need the genuine Registry and Anvil.]

## 2. Market potential — who needs it and how we reach them

**Users and buyers.** Users are SOC analysts and evidence custodians who prepare handoffs, and the recipients who verify them. The paying buyer is the SOC director or MSSP service owner who carries the cost of disputed, slow or repeated evidence checks. These roles come from our market study; we have **not yet interviewed customers**, so demand is a hypothesis we will test.

**Where we start.** MSSPs and mature SOCs with recurring handoffs to other organizations, then regulated financial institutions. In Kosovo the regulated starting frame is concrete: 10 commercial banks and 12 insurers (Central Bank of Kosovo, 2026). Independent auditors are a channel: if they adopt the free verifier, they create pull on producers.

**What people use today.** SIEM case exports (Splunk, Microsoft Sentinel, QRadar, Elastic), forensic suites (AXIOM, FTK, Autopsy), evidence-management platforms such as Axon Evidence, CTI platforms (MISP, OpenCTI) and trust primitives such as Sigstore, immudb and OpenTimestamps. VERITRACE complements these tools by consuming their exports. Our study documented their export and audit features; for the closest custody product, recipient-side authentication of exported custody history could not be confirmed from public documentation either way, so we make no comparative claim.

**First users and pilot.** A 90-day non-production pilot with one consenting MSSP or SOC, self-hosted, synthetic or redacted data, preregistered measures: verification time, seeded-tamper detection, tenant isolation and recipient success without vendor help. Pilot effort is estimated at about 15 person-days. Barriers: buyers' security review, privacy rules for ledgers (we keep evidence off-chain), unfixed upstream defects and the absence of a reference customer.

**Business model (hypotheses).** Self-hosted annual subscription per organization, an MSSP licence covering client tenants, a cost-recovery paid pilot and a free recipient verifier. Our cost model indicates that break-even needs roughly 8–14 paying organizations, so MSSPs and regional expansion matter from the start. No price has been offered and no revenue exists.

## 3. Innovation and impact

**What is new compared with current practice.** Current handoffs ask the recipient to trust the producer's platform or a hash list sent alongside the files. VERITRACE gives the recipient an independent check that binds bytes, custody and an external Registry version — and is honest when it cannot finish: unavailable inputs become *inconclusive*, simulated anchoring is labelled simulated, and an upstream "201 Created" is not accepted as proof.

**Who benefits.** Recipients (clients, auditors, investigators) get evidence they can check themselves; producers spend less time defending their exports; organizations gain a custody record that survives changes to the producing system.

**How we will measure impact.** In the pilot: median and 95th-percentile verification time against the incumbent handoff; share of seeded alterations, wrong versions and missing items detected; zero cross-tenant disclosures; share of recipients completing verification without vendor help; analyst time to prepare a releasable package.

**Next steps.** Integrate the forensics/custody, security-hardening and verifier corrections into one candidate and re-run the genuine workflow; decide key management so custody records are signed; run discovery and one pilot; report results against the measures above.

<!-- END OF REPORT BODY. Checklist before export:
[ ] D-01 applicant identity, eligible category and roles confirmed against the official brief (ELG-01–04, Q01, Q09)
[ ] D-02 submission branch/tag fixed and README run instructions verified on a clean clone
[ ] D-03 Compellio granted access to the private repository before 13 Dec 2026 23:59 CET (developer action)
[ ] D-04 video ≤ 2:00 uploaded, playback checked
[ ] D-05 sanitized genuine MEC04.02 run record committed; numbers in §1 copied from it
[ ] Official template used; instruction box and grey prompts removed; PDF ≤ 4 pages
[ ] Every {VC-…} marker checked against VERIFIED_CLAIMS_REGISTER.json and removed
-->
