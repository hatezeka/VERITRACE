# Proposed initial customer profile

Start with an MSSP or mature mid-market SOC that already runs one supported SIEM, hands off selected incident evidence to a customer or reviewer, and has a technical owner able to approve non-production self-hosting. Users are SOC analysts and an independent reviewer; buyer hypothesis is SOC/MSSP leadership responsible for handling time, evidence quality and privacy. The attraction is a narrow export-only pilot, existing tooling and observable repeat work. This is a fit hypothesis, not proven demand.

Qualifying evidence for discovery includes a workflow diagram and redacted proof inventory, frequency of handoffs, failed or slow verifications, handling approvals, existing contractual controls and the ability to compare incumbent handoffs in a pilot. Exclude high-sensitivity production data, unsupported export permissions and zero-capacity deployment environments from the initial pilot. Discuss integration, access, data residency, processing agreements, approvals and procurement timeline with technical and economic owners. Candidate deliverables are one incident evidence package, one independent verification result and one measured comparator workflow before expanding to CTI and additional tenants.
## Incident evidence handoff

The initial buyer hypothesis is an MSSP or mature mid-market SOC that already operates monitoring and has recurring handoffs to an authorized customer, investigator or auditor in another organization. The recipient may need to check the exact version without using the originating analyst's application account. This proposed workflow informs P07 positioning within the full V3.0 architecture.

| Role | Proposed decision or task |
| --- | --- |
| Intended user | The incident analyst or evidence custodian selects, packages and releases approved evidence within a case. |
| Economic buyer | The MSSP service owner or SOC director owns budget and weighs handoff, staffing, support and procurement costs. |
| Technical decision-maker | A SIEM or platform lead approves connector and export access, deployment effort, identity integration, and operating ownership. |
| Security decision-maker | A security, privacy or evidence-governance owner approves tenant boundaries, allowable disclosure, custody, residency and retention. |
| Independent verifier | An authorized customer reviewer, investigator or auditor checks the exported artifact and trust material using a separate identity and approved external references. |
| External beneficiary | The receiving customer, affected organization or authorized oversight body receives an auditable decision and explicit unresolved items. |

| Step | Proposed operation and observable handoff | Canonical requirements | Participating modules |
| --- | --- | --- | --- |
| 1 | Collect authorized events or case files through scoped collectors and record source identity, collection time and connector context. | ARCH-02, ARCH-05, SEC-02 | M03, M05, M06, M13 |
| 2 | Vault the collected bytes with hashing, retention and access records. Store derived or redacted copies separately and link them to the original. | ARCH-02, ARCH-05, SEC-02, INN-02 | M07, M08, M09, M10 |
| 3 | Produce a versioned canonical manifest with original digests, authorized disclosure scope and provenance pointers. Specify serialization and hash inputs for the relevant profile. | CMP-05, CMP-06, INN-02, INN-04 | M07, M10, M23 |
| 4 | Apply signatures and integrity checks, recording the signing identity, trust context, proof scope and verdict separately. | ARCH-05, INN-01, INN-04 | M07, M11, M21, M22 |
| 5 | Register intended commitments through genuine Compellio Registry. Retain the TAR version reference and chain binding. Use genuine BCBCTI for authorized CTI and retain Asset Explorer for its approved operator role. Keep private bytes off-chain. | OFF-02, CMP-02, CMP-04, CMP-05, CMP-07, BLK-02, BCB-03, BCB-04, BCB-06, ARCH-07, INN-05 | M07, M12, M17, M22, M24 |
| 6 | Track acquisition, derivation, transfers, approvals and receipt with time, actor and typed provenance edges. Report unresolved custody conflicts. | ARCH-05, INN-02, SEC-02 | M03, M10, M11, M23 |
| 7 | Correlate SOC detections, incidents and appropriately scoped CTI. Preserve supporting evidence, source qualifications and contradictions. | ARCH-02, ARCH-07, INN-01, INN-02 | M13, M14, M15, M16, M17, M21 |
| 8 | Assess missing observable evidence under a source-specific expectation. Record known scope, gaps, late arrivals and unknown or unavailable source state. | ARCH-02, ARCH-06, INN-03 | M05, M06, M14, M23 |
| 9 | Produce separate ML scores, NLP extraction and LLM explanations. Link claims to authorized supporting material, represent uncertainty, and preserve deterministic proof verdicts. | ARCH-02, INN-01, INN-06 | M18, M19, M20, M21, M22 |
| 10 | Give the authorized external reviewer a portable evidence package and independent verifier. Capture byte, signer, custody and historical TAR checks, including missing inputs or unavailable services, in a reproducible report. | EVAL-01, CMP-03, CMP-04, CMP-05, ARCH-06, INN-04, INN-06 | M03, M07, M12, M22, M23 |

The adoption hypothesis traces to EVAL-02 and COM-01 through COM-04. Workflow validation requires an observed incumbent handoff, approved disclosure and an independently reviewed pilot. [Requirements register](../requirements/OFFICIAL_REQUIREMENTS_REGISTER.json) · [Master Architecture](../architecture/MASTER_ARCHITECTURE_V3.0.md) · [Discovery protocol](CUSTOMER_DISCOVERY_PROTOCOL.md) · [Pilot](ADOPTION_AND_PILOT_STRATEGY.md)
