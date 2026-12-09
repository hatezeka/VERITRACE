# E02 — Commercialization strategy

**Status: STRATEGY AND HYPOTHESES DEFINED. No commercial commitment, price offer, customer contact or partnership exists.** Every statement carries a label: **E** evidence, **A** assumption, **H** hypothesis, **NV** not verified (definitions in [E01 §1](E01_MARKET_ANALYSIS.md#1-evidence-classes-used-throughout-e01-and-e02)). Capability statements come only from the [verified-claims register](VERIFIED_CLAIMS_REGISTER.json). Numbers come only from the [assumptions file](E02_MARKET_ASSUMPTIONS.json) through the [reproducible model](model/commercial_model.py); its output is [E02_MODEL_RESULTS.md](E02_MODEL_RESULTS.md).

## 1. Target customer segments

| Priority | Segment | Role map | Label |
|---|---|---|---|
| Primary | MSSPs and mature SOCs that hand off incident evidence to a client, auditor or investigator in another organization | User: analyst/evidence custodian. Economic buyer: SOC director or MSSP service owner. Technical decision-maker: SIEM/platform lead. Security decision-maker: privacy/evidence governance owner. Verifier: the recipient. ([ADOPTION_AND_PILOT_STRATEGY.md](../market/ADOPTION_AND_PILOT_STRATEGY.md)) | Roles E (P06 design); fit and demand H |
| Secondary | Regulated financial institutions in Kosovo (10 banks, 12 insurers) | Buyer: CISO / head of IT risk; recipient: internal audit, external auditor, supervisor | Population E (E01-S09); need H |
| Channel | Independent auditors and forensic consultancies | They receive packages and can require the verifier | H |
| Later | Public incident response (Cyber Security Agency, KOS-CERT, ministries) | Tender-based | Institutions E; need and budget NV |
| Validation only | Academic partner of the BlockJump programme | Non-production test site and talent pipeline | H; not revenue |

**Exit rule.** A segment is dropped from the plan if discovery (§12, M2) finds no recurring cross-organization evidence handoff in at least the agreed share of qualified conversations, or finds incumbent exports accepted without independent checks.

## 2. Product positioning

**Positioning statement (H):** *For security teams that must hand incident evidence to another organization, VERITRACE produces an evidence package whose exact bytes, custody steps and Registry commitment the recipient can check on their own, without trusting the sender's server — and it says "inconclusive" instead of "verified" whenever any check cannot be completed.*

- **What it is (E, lab):** an evidence-integrity and custody layer that consumes exports from existing tools ([VC-L01](VERIFIED_CLAIMS_REGISTER.json), [VC-L03](VERIFIED_CLAIMS_REGISTER.json), [VC-L04](VERIFIED_CLAIMS_REGISTER.json)).
- **What it is not:** a SIEM, an EDR, a forensic acquisition suite or a legal-admissibility guarantee. It complements CP01–CP09 (E01 §4).
- **Category language for buyers (A):** "independently verifiable evidence handoff". Blockchain is the anchoring mechanism, not the headline, because buyer attitudes to blockchain are unmeasured.

## 3. Competitive differentiation

Differentiation is stated only against capabilities VERITRACE has shown, and only as hypotheses about buyers.

| Differentiator | VERITRACE basis | Comparator context (no limitation claimed) | Label |
|---|---|---|---|
| Recipient-side verification independent of the producer's platform | Verifier CLI re-derives checks; refuses simulated or incomplete proof (VC-L03) | Axon recipient authentication of origin and custody history: NOT_VERIFIED (AC-P06-09 PARTIAL). Sigstore/Rekor provide strong artifact proofs (CP15). | Capability E (lab); buyer value H |
| Commitment bound to an external Registry version and chain transaction | Genuine Registry and chain evidence (VC-G01, VC-G03); product gateway workflow genuine run attested (VC-G06, evidence import pending) | immudb, Trillian and OpenTimestamps provide alternative commitments (CP16–CP18). | E / H |
| Fail-closed honesty about upstream weaknesses | Contains D-REG-01..05 (VC-G05) | — | E |
| Custody and provenance records with separation of duties | VC-L04 (unsigned today) | Custody exists in forensic products (CP07–CP10). | E (lab) with gap |
| Provenance-bound CTI sharing | VC-G04 (genuine BCBCTI, with defects) | MISP/OpenCTI handle exchange (CP12–CP13). | E / H |

**Competition framing (E01-S17):** other public Challenge 3 entries focus on tamper-evident logs and document integrity. VERITRACE should lead with the cross-organization handoff and the independent verifier.

## 4. Enterprise use cases

| ID | Use case | Exercised today | Missing before a customer pilot |
|---|---|---|---|
| UC1 | MSSP sends an incident evidence package to a client; the client verifies it independently | Intake, sealing, package, Registry commitment, verifier (lab; genuine Registry path attested) | SIEM export connector; signed custody (PD-04); F04 integration |
| UC2 | Bank hands incident evidence to internal audit or an external auditor | Same as UC1 | Same, plus DPIA template and records-retention mapping |
| UC3 | Forensic examination with independent review and custody transfers | MEC05 forensics, provenance, custody (lab) | Signed records; receipt attestation (PD-02); case management (P25) |
| UC4 | CTI shared with partners where each object version is anchored | Genuine BCBCTI→Registry in the laboratory harness | BCBCTI defect disposition; product-side CTI flow |
| UC5 | Auditor verifies a historical package after the producer's system changed | Verifier against retained TAR version (lab) | Long-term trust-root distribution (PD-04) |

## 5. Adoption and deployment

| Phase | Deployment | Entry condition | Label |
|---|---|---|---|
| A. Non-production pilot | Self-hosted in the customer's isolated environment or a vendor-run sandbox with synthetic or consented redacted data; local laboratory chain | Customer technical owner approval; data inventory; the [pilot measurement protocol](../market/ADOPTION_AND_PILOT_STRATEGY.md#measurement-protocol) preregistered | Design E; customer H |
| B. Limited production | Self-hosted; customer keys; read-only export connector; verifier distributed to recipients | M5 security gate passed (§10) | A |
| C. Scale | Self-hosted or managed; MSSP multi-tenant administration | Proven support model; chain profile decision | A |

Self-hosted comes first because regulated and public buyers commonly require data control (A) and because it is the only deployment exercised (E). The chain profile for production — local permissioned, consortium or public — is an open decision; EDPB guidance favours permissioned chains for personal-data contexts (E01-S07).

## 6. Pricing hypotheses

Pricing is cost-anchored because willingness to pay is NV. The comparators do not give a transferable price: Sentinel bills per GB ingested (E01-S13), and no comparable edition price was verified for the other products in P06.

| Package (H) | Unit | Base-case hypothesis list price (EUR/year) | Derivation |
|---|---|---:|---|
| Paid pilot (90 days) | per pilot | ~1,900 (cost recovery) | Pilot cost = A-EFF-01 × day rate |
| Self-hosted team | per organization | ~8,750 | Base cost floor 5,833 at 60% margin × 1.5 |
| Managed | per organization | ~15,500 | Adds A-INF-01 hosting |
| MSSP | per MSSP account incl. 5 client tenants | ~15,800 | Self-hosted price + 5 × tenant price |
| Recipient verifier | per recipient | Free (H) | Lowers adoption friction for the recipient side; revenue sits with the producer |

**Tests (H):** price-sensitivity questions in discovery; acceptance of a cost-recovery paid pilot; whether buyers prefer per-organization or per-handoff pricing. **Kill signal:** qualified buyers reject even the cost floor.

## 7. Implementation and support costs

Pilot work breakdown (A-EFF-01 = 15 person-days, assumption): deployment and configuration 3 · SIEM/export connector setup 4 · identity and roles 2 · customer security review support 3 · training 1 · measurement and report 2.

Base-case outputs from the model (all A/H, not measured):

| Item | EUR |
|---|---:|
| Engineer day rate | 125 |
| One 90-day pilot | 1,875 |
| Annual cost to serve, self-hosted | 2,333 |
| Annual cost to serve, managed | 4,133 |
| Annual fixed cost (2.5 FTE + assurance) | 90,000 |
| Break-even, self-hosted only | 14 customers |
| Break-even, MSSP only | 7.8 accounts |
| Illustrative paid customers in year 1 from the Kosovo regulated frame plus MSSP hypothesis | 1.6 |

**What the model says (planning signal, not a forecast).** Under base assumptions, break-even needs about 8–14 paying organizations, while the evidenced Kosovo regulated frame yields about 1.6 under the placeholder conversion hypotheses. Therefore: keep the team lean until M4, use MSSPs as the main channel because one account carries several client tenants, plan regional (Western Balkans/EU) reach early, and seek non-dilutive pilot funding. The largest sensitivities are the price multiple, engineer cost and team size; the unknown Compellio operating cost (A-INF-02) can raise break-even from 14 to 22 customers.

Costs excluded and still NV: Compellio service terms, chain fees on any non-local network, certification and audit fees beyond the assurance placeholder, sales and marketing spend.

## 8. Go-to-market strategy

| Step | Action (after separate authorization) | Output |
|---|---|---|
| G0 | Competition submission with an honest claims register | Visibility with Compellio, Kutia and Luxembourg Blockchain Lab; possible promotion for pilot funding (OFF-04) — no commitment |
| G1 | Discovery: 10–15 consented conversations across MSSPs, the regulated frame and auditors using the [discovery protocol](../market/CUSTOMER_DISCOVERY_PROTOCOL.md) | Qualification rate replaces H-QUAL-01 |
| G2 | One or two non-production pilots, MSSP first | Measured verification time, error detection and tenant isolation |
| G3 | Partner channel: auditors and consultancies adopt the free verifier | Recipient pull on producers |
| G4 | Public-sector track via e-procurement once references exist (E01-S11) | Tender readiness |
| G5 | Regional and EU expansion aligned to NIS2 supplier due diligence (E01-S04) | Requires CRA preparation (E01-S06) |

Channels: direct founder-led sales for G1–G2 (A); ecosystem introductions through the BlockJump programme (H); auditors as recommenders (H). No outreach has occurred.

## 9. Regulatory applicability

| Instrument | Applies to | Effect on strategy | Label |
|---|---|---|---|
| Kosovo Law 08/L-173 on Cyber Security | Kosovo institutions and designated operators | Context for public and CI buyers; NIS1-level transposition | E (E01-S01) |
| Kosovo Law 06/L-082 on personal data; AIP | Every Kosovo deployment | DPA, lawful basis, DPIA where needed | E (E01-S08) |
| Public Procurement Law 04/L-042 | Kosovo public buyers | Tender route; new law pending | E (E01-S11) |
| NIS2 (EU) | EU essential and important entities | Supplier security due diligence (incident handling, supply chain) | E (E01-S04) |
| GDPR and EDPB Guidelines 02/2025 v2 | EU deployments | Keep personal data off-chain; treat commitments as potentially personal data; prefer permissioned chains; DPIA | E (E01-S07) |
| Cyber Resilience Act | VERITRACE as a product on the EU market | Reporting obligations already apply to in-scope products; main obligations from 11 Dec 2027; scoping by counsel | E dates; scope NV |
| eIDAS 2 qualified electronic ledgers | Trust service providers | Possible future positioning by relying on a qualified provider; VERITRACE is not one | E (E01-S05) |
| AI Act as amended (Reg. 2026/1744) | Advisory AI features | Annex III high-risk obligations from 2 Dec 2027; classification of VERITRACE AI is NV | E dates (E01-S14) |
| ISO/IEC 27037 | Evidence-handling practice | Reference for buyers; no conformity claim | E (E01-S15) |

This is a regulatory map, not legal advice. Each applicability decision needs qualified counsel in the relevant jurisdiction.

## 10. Security and trust requirements (gate M5 before any customer data)

| Requirement | Current state (E) | Needed |
|---|---|---|
| Genuine Registry path in the product | Attested success on MEC04.02 (VC-G06); artifacts not in repo | Import sanitized run record; repeat on the integrated candidate |
| Upstream defect containment | Gateway containment (VC-G05) | Upstream fixes or a documented compensating-control statement for buyers |
| Signed custody and key lifecycle | UNSIGNED; PD-04 open | Decide PD-04; implement signing, rotation, revocation, trust-root distribution |
| Strict input handling and safe file access | F04 lab-tested, not integrated (VC-L05) | Integrate F04-INT-01 |
| Supported runtimes | PostgreSQL 16.15 affected (F04-DEP-01); .NET 8 laboratory exception | Upgrade and re-test |
| Tenant isolation proof for buyers | FORCE RLS lab tests (VC-L01); BB-12 harness BLOCKED on integrated product | Independent tenant-isolation test |
| Supply chain | SBOM and dependency inventory on F04 branch | SBOM per release; vulnerability disclosure and handling process (CRA) |
| Independent assessment | None | Third-party penetration test before limited production |
| Privacy | Off-chain design | DPIA template; DPA template; retention mapping |

## 11. Commercial risks

| Risk | Likelihood / impact (A) | Mitigation |
|---|---|---|
| Upstream Registry/BCBCTI defects remain unfixed | High / High | Keep containment; publish compensating controls; engage Compellio through an authorized channel |
| No buyer pain for independent recipient verification | Medium / High | Discovery with explicit kill criteria (§12 M2) |
| Willingness to pay below cost floor | Medium / High | Cost-recovery pilot; MSSP bundling; free verifier to create pull |
| Incumbent adds equivalent export verification | Medium / Medium | Stay complementary; integrate with incumbents' exports |
| Dependency on Compellio commercial terms | Unknown / High | Obtain written terms before pricing commitments; keep the trust model verifiable without vendor servers |
| Personal-data exposure through commitments | Medium / High | Salted or keyed commitments for personal data; DPIA; permissioned chain |
| Regulatory scope (CRA, AI Act) | Medium / Medium | Counsel review before EU sales |
| Over-claiming in competition or sales | Low (controlled by register) / High | Claims register is mandatory for every public statement |
| Small-team delivery capacity | Unknown / High | Lean scope (UC1 first); partner with an integrator |
| Licence obligations on GPL-3.0 upstream components when redistributing | Medium / Medium | Package-by-package licence review (P06.01) |

## 12. Validation milestones

| Milestone | Target date (A) | Exit criteria | Kill or pivot signal |
|---|---|---|---|
| M0 Competition package | 13 Dec 2026 | Report ≤ 4 pages, video ≤ 2:00, repository access, genuine Registry evidence attached (VC-G06 unblocked) | Genuine evidence cannot be attached → report shows only VC-G01..G05 and states product-path evidence as pending |
| M1 Integrated candidate | Q1 2027 | MEC04.03+MEC05+F04 integrated; regression per handoff §3; genuine workflow re-run | Genuine re-run fails |
| M2 Discovery | Q1 2027 | ≥ 10 consented qualified conversations; documented handoff frequency and current verification method | Fewer than 3 organizations with recurring cross-organization handoffs |
| M3 Non-production pilot | Q2 2027 | Preregistered metrics met on sealed fixtures; no tenant leak; independent recipient verification completed | Recipient cannot complete verification without vendor help |
| M4 First paid commitment | Q3 2027 | Signed paid pilot or subscription at or above cost floor | No paid commitment after two pilots |
| M5 Security gate for customer data | Before M4 production | §10 requirements closed, third-party test done | Critical finding unresolved |
| M6 Unit economics check | Q4 2027 | Measured onboarding and support effort replaces A-EFF/A-SUP; break-even recomputed | Measured cost-to-serve above achievable price |

Dates are planning assumptions, not commitments.
