# E01 — Evidence-qualified market analysis

**Status: COMPLETED AS DOCUMENTARY ANALYSIS. Demand, quantitative market size and commercial viability remain NOT_VERIFIED.** Prepared 8 December 2026 on branch `feature/veritrace-e01-e02-commercialization` from `main@28968c9`. No customer, vendor or organizer was contacted. No interview, pilot, letter of intent, partnership or revenue exists, and none is implied.

## 0. Recovery record

| Item | Result |
|---|---|
| Published E01 checkpoint | **Not found.** All 18 remote branches were searched for E01/E02 records on 8 December 2026. The only mention is the F02 acceptance matrix (`feature/veritrace-f02-ai-integration@fa9b4ca`), which defers commercial comparison to "E01/E02 scope". |
| Unpublished E01 workspace | **Not reachable from this cloud session.** If one exists on the Windows workstation or in another session, it was not available here. Anything it holds must be reconciled against this record before the final report. |
| Completed market-intelligence base reused | P06.00/P06.01 on `main`: `docs/market/` (24 competitor products CP01–CP24, feature matrix, sources MS01–MS70, segments, ICP, discovery protocol, pilot protocol, risk register) and the CLAUDE.CORE.P06/P06.01 AC-P06-09 reassessment on `claude/gifted-faraday-x2pid0@567c80b`. |
| Competitor research repeated | **No.** Competitor capability statements below cite existing register IDs. New E01 research covers only regulation, procurement, population denominators, pricing units and competition rules ([E01 source register](E01_SOURCE_REGISTER.json)). |

## 1. Evidence classes used throughout E01 and E02

| Label | Meaning |
|---|---|
| **E** (evidence) | Supported by a cited source or a repository evidence file. |
| **A** (assumption) | A working value or premise chosen by engineering. Not validated. Used only where a model needs a number. |
| **H** (hypothesis) | A falsifiable statement about customers or the market, with a test that could refute it. |
| **NV** (not verified) | Explicitly unknown. Never presented as a finding. |

## 2. Customer segments — qualification

P06 defined ten candidate segments ([TARGET_CUSTOMER_SEGMENTS.md](../market/TARGET_CUSTOMER_SEGMENTS.md)). E01 qualifies them against five criteria using only documented facts. "Countable" means an official, dated population exists. "Workflow fit" means the segment's job overlaps the workflow VERITRACE has actually exercised (exact-byte intake, sealing, Registry commitment, independent verification, custody records).

| Segment | Countable population (E) | Workflow fit to exercised capability | Procurement path known (E) | Main barrier | E01 priority |
|---|---|---|---|---|---|
| MSSP / mature SOC with external handoffs | **NV**. No official register of SOCs or MSSPs in Kosovo was found. | High: export → seal → commit → independent recipient check is the exercised path. | Private vendor-risk review (A) | No reference customer; tenant isolation must be proven to the buyer | **Primary (H1)** |
| Regulated financial institutions (Kosovo) | **E**: 10 commercial banks (7 foreign-owned) and 12 insurers ([E01-S09](E01_SOURCE_REGISTER.json)) | Medium-high: audit and incident evidence handoff to auditors/supervisor (H) | Private procurement plus group IT policy for foreign-owned banks (A) | Group-level tooling decisions; security review depth | **Secondary (H2)** |
| Independent auditors / forensic consultancies | NV | High for the verifier side (recipient checks a package without the producer's account) | Engagement contracts (A) | Must accept a new trust root | **Channel (H3)** |
| Public sector incident response (Cyber Security Agency, KOS-CERT, ministries) | Institutions exist (E01-S01, S02); budget lines NV | Medium: custody and disclosure under authority | Public Procurement Law 04/L-042 via e-procurement (E01-S11) | Formal tender, long cycle, accessibility and records rules | **Later (H4)** |
| Forensic labs (law enforcement) | NV | Medium: custody exists, but legal admissibility is not claimed | Public procurement (E) | Toolchain qualification, legal evidence rules | Deferred |
| Critical infrastructure / OT | Draft CI law only (E01-S03) | Low today: no OT collector exercised | Sector approvals (A) | Availability and change windows | Deferred |
| Enterprise IT (generic) | NV (no size-class statistics, E01-S10) | Low-medium | Vendor risk assessment (A) | Weak differentiation vs SIEM case export | Deferred |
| Trusted-exchange / CTI-sharing communities | NV | Medium: BCBCTI genuine STIX→TAR anchoring exercised in the lab, with defects | Membership agreements (A) | BCBCTI conformance defects (§7) | Later, after BCBCTI fixes |
| Consulting delivery teams | NV | Medium | Engagement terms (A) | Client approval | Folded into H3 |
| Academic / training labs | BlockJump lists university partners (E01-S16) | High for non-production validation | Partnership MoU (A) | Not a paying buyer | **Validation site (H5)**, not revenue |

**E01 conclusion on segments.** The documented evidence supports a narrow beachhead: organizations that already hand off selected incident evidence to *another* organization and need that recipient to check it independently. The only segment with an official, dated, countable population in Kosovo is regulated finance (22 banks and insurers). That count is a sampling frame for discovery, not a market size.

## 3. Market sizing frame

- **Quantitative TAM/SAM/SOM: NV.** This is unchanged from P06.01. A new reason is documented: the Kosovo Agency of Statistics does not publish size-disaggregated structural business statistics (E01-S10), so mid-size enterprise counts cannot be derived from official tables.
- **What can be stated (E):** 10 banks and 12 insurers in Kosovo (CBK, February/May 2026). No other buyer population was countable from authoritative sources in this session.
- **What the model does instead:** [E02_MARKET_ASSUMPTIONS.json](E02_MARKET_ASSUMPTIONS.json) uses only the evidenced count as a discovery frame and labels every conversion step a hypothesis. It computes cost-to-serve and break-even, not revenue forecasts.
- **Closure condition:** a dated account list per segment with deduplication (MSSP/client pairs count once), the number of qualified accounts from discovery, and observed pilot-to-paid outcomes ([CUSTOMER_DISCOVERY_PROTOCOL.md](../market/CUSTOMER_DISCOVERY_PROTOCOL.md)).

## 4. Competitor capabilities by buyer job (reuse of CP01–CP24)

No new competitor research was performed. Each row summarizes the existing register and matrix; "documented" means a P06 source supports it for the stated edition.

| Buyer job | Products (register IDs) | Documented capability relevant to VERITRACE | Comparator-bounded gap hypothesis (not a competitor limitation) |
|---|---|---|---|
| Detect and investigate at scale | Splunk ES (CP01), Sentinel (CP02), QRadar (CP03), Elastic (CP04) | Retention, audit and export mechanisms per edition (MS38–45, MS57, MS67, MS70; AC-P06-07 PASS) | VERITRACE is positioned as a complement that consumes exports, not a SIEM replacement. |
| Open-source monitoring | Wazuh (CP05), Security Onion (CP06) | Sizing and licence scopes documented (AC-P06-08 PASS) | Possible telemetry source for pilots; licence obligations are review items. |
| Examination and custody | AXIOM (CP07), Autopsy (CP08), FTK (CP09), **Axon Evidence (CP10)**, CaseGuard (CP11) | Axon: export of evidence files and a custody/audit record are **VERIFIED_CAPABILITY**; upload-side checksum, attribution, platform-scoped verification are **PARTIALLY_SUPPORTED**; signatures over exports and trust-anchor distribution are **NOT_DOCUMENTED**; recipient authentication of origin and of custody history are **NOT_VERIFIED** | Recipient-side, platform-independent verification is the hypothesis to test. **AC-P06-09 stays PARTIAL and CP10-F28 stays NOT_VERIFIED. No Axon deficiency is claimed.** |
| CTI sharing | MISP (CP12), OpenCTI (CP13), ThreatConnect (CP14) | Exchange and access models documented | BCBCTI adds commitment binding; VERITRACE value depends on BCBCTI fixes. |
| Trust primitives | Sigstore/Rekor (CP15), immudb (CP16), OpenTimestamps (CP17), Trillian (CP18) | Strong, mature verification primitives (MS-cited) | These are credible non-blockchain alternatives. VERITRACE must justify Registry anchoring by workflow integration, not by cryptography alone. |
| AI assistance | Security Copilot (CP19), Charlotte AI (CP20), Gemini in SecOps (CP21) | Entitlement paths and controls documented (AC-P06-12 PASS) | VERITRACE AI is advisory and cannot override verification; no outcome superiority is claimed. |
| Anchoring infrastructure | Compellio Registry (CP22), BCBCTI (CP23), Asset Explorer (CP24) | Mandatory dependencies; licences GPL-3.0 / Apache-2.0 per P02 metadata | Commercial terms for production use of Compellio services: **NV**. |

**Competition context (not a market finding).** Other public Challenge 3 entries describe tamper-evident audit logs or document integrity anchored on Compellio TARs (E01-S17). VERITRACE's report should therefore lead with what is specific to it — independent recipient verification, custody and provenance records, genuine BCBCTI work and explicit refusal of simulated results — rather than generic "tamper-evident logging". Nothing is claimed about those entries.

## 5. Procurement requirements

| Requirement | Applies to | Basis | Status for VERITRACE |
|---|---|---|---|
| Public tender through e-procurement under Law 04/L-042 | Kosovo public bodies | E (E01-S11) | Not prepared. A new procurement law is in the legislative programme (enactment NV). |
| Personal-data processing agreement and lawful basis | Any buyer processing personal data | E (Law 06/L-082, E01-S08; GDPR for EU) | No DPA template; no DPIA. |
| Off-chain personal data, commitment-only anchoring, permissioned chain preference, DPIA | Buyers using blockchain anchoring | E (EDPB 02/2025 v2, E01-S07) | Design keeps evidence bytes off-chain (E: architecture; P04 payloads are synthetic). Hash-as-personal-data risk is open. |
| Supplier security due diligence (security questionnaire, incident handling, vulnerability handling) | NIS2 in-scope EU entities and their suppliers | E for the obligation on the buyer (E01-S04); A for what the questionnaire will ask | F04 hardening, SBOM and dependency inventory exist on a separate branch (lab only). Vendor certifications: none. |
| Product cybersecurity obligations for software sold in the EU | VERITRACE as a vendor | E for dates (E01-S06); scoping NV | Not assessed by counsel. Reporting obligations already apply to in-scope products on the EU market. |
| Evidence-handling practice reference | Forensic and custody buyers | E that ISO/IEC 27037 exists and is current (E01-S15) | No conformity claim. |
| Group-level security tooling approval | Foreign-owned banks | A | To test in discovery. |
| On-premises or in-country hosting | Regulated and public buyers | A (common practice; not verified per buyer) | Self-hosted laboratory deployment exists; production deployment does not. |

## 6. Deployment models

| Model | What is evidenced today | What is not |
|---|---|---|
| Self-hosted (customer infrastructure) | The product runs in an isolated laboratory: PostgreSQL 16.15 with FORCE RLS, loopback-only services, scripted `lab-up` (MEC05 branch). Genuine Registry and Anvil ran natively on Windows (P03.08–P04.02.02) and the official Registry image ran in a Linux lab (P04.03L). | Production packaging, container deployment acceptance (Docker storage BLOCKED), HA, backup/restore acceptance (D03 recovery BLOCKED). |
| Managed service (vendor-hosted) | Nothing. | Hosting, isolation, residency, incident support, legal processing role. |
| Hybrid (self-hosted evidence vault + managed verifier distribution) | Independent verifier CLI is separable from the server (MEC04/MEC05). | Trust-root distribution (PD-04 OPEN). |
| Chain choice | Local Anvil (chain 31337) only. | Any public or consortium network; finality and cost; eIDAS qualified-ledger status (not applicable today, E01-S05). |

## 7. Adoption barriers (evidence-ranked)

1. **Upstream Registry integrity defects (E, critical).** P04.03L observed acknowledged updates without commitments, version-index drift, lost acknowledged writes under concurrency, a persistent denial of service from one request, and unauthenticated writes (D-REG-01..05). VERITRACE contains them in its gateway; they are not fixed upstream. A buyer's security review would find them.
2. **BCBCTI conformance defects (E).** Conflicting same-version updates were accepted, negative fixtures created TARs, and TAXII paging/status/filtering failed (P04.02.02).
3. **Unsigned custody and no key lifecycle (E).** PD-04 is open; custody records are UNSIGNED and `custody-check` returns at best INCONCLUSIVE. Receipt attestation is BLOCKED by PD-02.
4. **Laboratory-only runtime exceptions (E).** .NET 8 laboratory exception; PostgreSQL 16.15 affected by a CVE reported by F04 (F04-DEP-01).
5. **No reference customer, interview or pilot (E).** Every buyer statement is a hypothesis.
6. **Personal data and immutability (E).** EDPB guidance treats hashes of personal data as potentially personal data.
7. **Switching cost and incumbent coverage (E, P06).** SIEM and custody products already cover parts of the workflow.
8. **Blockchain scepticism in security procurement (A).** Not measured.
9. **Delivery capacity (A).** Team size and support capacity after the competition are not documented.

## 8. Commercialization opportunities (hypotheses with tests)

| ID | Opportunity | Why it is plausible (E) | Test that could refute it |
|---|---|---|---|
| O1 | Independent recipient verification of incident evidence handed across organizations | Exercised: exact-byte sealing, Registry binding and a standalone verifier that refuses simulated or incomplete proof (lab, MEC04–MEC05). Axon recipient authentication NOT_VERIFIED (comparator boundary, not a claim). | Discovery finds incumbent exports accepted without independent checks, or no recurring cross-organization handoff. |
| O2 | Audit-ready custody and provenance for regulated organizations | Custody (SM-07, separation of duties) and provenance graph exist in the lab (MEC05). Regulated population countable (E01-S09). | Auditors or supervisors state no need for recipient-side verification, or require signed custody (PD-04) before any pilot. |
| O3 | Provenance-bound CTI sharing | Genuine STIX→TAR anchoring exercised (P04.02–P04.02.02). | BCBCTI defects not fixed upstream; partners refuse ledger-anchored sharing. |
| O4 | Regional ecosystem entry via BlockJump/Compellio | The brief records possible Compellio and Kutia promotion for pilot funding (OFF-04). | No pilot-funding route materializes after the competition. |
| O5 | Non-production validation with an academic partner | BlockJump lists university partners (E01-S16). | No consenting partner, or data cannot be representative. |
| O6 | Future EU positioning around trust services | eIDAS 2 qualified electronic ledgers exist as a legal category (E01-S05). | Qualification cost or Registry architecture makes it unreachable; VERITRACE would rely on a qualified provider instead. |

## 9. Preserved evidence limitations

- **AC-P06-09 remains PARTIAL** (P06 31 PASS / 1 PARTIAL, NOT_PASSED). The remaining external prerequisite is unchanged: an attributable, edition-specific Axon statement answering questions 1–4 and 8 of the unsent inquiry draft, or an authorized, independently witnessed assessment. VERITRACE-authored limitation notes do not qualify (SD-AC09-01).
- CP10-F28 remains NOT_VERIFIED. No portable-verification equivalence or superiority is claimed for any product.
- Quantitative market size, demand, willingness to pay and commercial viability: NV.
- Compellio production terms, Registry hosting and fees: NV.
- Exact licence clearance for redistribution (GPL-3.0 DCAP.Web/Asset Explorer, Apache-2.0 BCBCTI, Elastic/Wazuh options): open, as in P06.01.
- The official challenge page was not reachable from this session; competition rules rely on the hash-registered extraction plus public corroboration (see the [report draft](COMPETITION_REPORT_DRAFT.md) rules check).

## 10. E01 acceptance self-assessment

| Check | Result |
|---|---|
| Segments qualified with explicit evidence labels | PASS |
| Competitor capabilities from existing research only, no invented limitation | PASS |
| Procurement requirements with legal sources | PASS (scoping by counsel NV) |
| Deployment models separated into evidenced / not evidenced | PASS |
| Adoption barriers evidence-ranked | PASS |
| Opportunities stated as testable hypotheses | PASS |
| Axon and other external limitations preserved | PASS |
| Quantitative market size | NOT_VERIFIED (documented reason and closure condition) |
| Customer evidence | NOT_VERIFIED (no interviews authorized or performed) |
