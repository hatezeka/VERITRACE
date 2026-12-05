# VERITRACE product specification

**Cyber Trust & Intelligence Platform** · Intelligence You Can Verify · Master Architecture V3.0 · P07.00 design baseline

VERITRACE helps an authorized party inspect what security evidence was acquired, where it came from, how it changed hands and which version an independent verifier can check. A reviewer receives scoped originals or authorized references, a canonical signed manifest, relevant custody and proof material, and an explicit outcome for every check. A proof of bytes, identity or ordering has a stated scope. Analysts investigate factual claims separately using provenance, observations and corroboration.

The primary positioning hypothesis is a SOC or MSSP with existing monitoring that must hand incident evidence to an authorized customer, investigator or auditor in another organization. Intended users include analysts, incident and forensic investigators, CTI analysts, evidence custodians and security auditors. Budget authority may lie with a SOC director or MSSP service owner. Platform leadership and security or evidence governance approve deployments and disclosures. The independently authorized verifier and the organization relying on the decision are separate beneficiaries. Customer demand, purchase commitments, quantitative market size and commercial viability remain unverified. [P06.01 customer profile](../market/IDEAL_CUSTOMER_PROFILE.md) · [Dependency exception](../governance/P07.00_DEPENDENCY_EXCEPTION.md)

## Product scope

| Use case | Product outcome | Scope boundary |
| --- | --- | --- |
| Cross-party incident handoff | Reproducible checks of exact original, authority, observable custody and historical commitment; named unknowns and next evidence. | Integrates with SIEM, forensic and CTI source tooling. Supported connectors, source expectations and export permissions define actual coverage. |
| Internal forensic review | Evidence acquisition record, preserved bytes, derivative timeline, provenance and controlled custody transfers. | Prioritize traceability of authorized sources. Legal admissibility and factual conclusions require authorized professional assessment. |
| SOC detection and triage | Versioned event normalization, rule and correlation results, qualified gaps and case review with references. | Maintain only authorized collection and analysis. Upstream telemetry coverage bounds observable completeness. |
| Private intelligence exchange | STIX 2.1 preparation and TAXII 2.1 exchange through genuine BCBCTI with exact-version Registry verification. | Indicator bytes and retrieval authorization remain private. A proven commitment does not resolve whether the intelligence is accurate. |
| Explainable intelligence | Separate ML observations, NLP extractions and LLM explanations, each with provenance and uncertainty. | Analysts approve decisions. A model has no authority to sign evidence, alter custody, grant access or accept a failed proof. |
| Audit and operational assurance | Tenant-scoped access and custody audit, reproducible reports, queued work and recovery status. | Live external state and recovery claims require separate evidence. |

An MSSP's customer boundaries are modeled explicitly. Each principal acts in one authorized organization and context per operation. Cross-organization review uses a package- and recipient-scoped grant or an independently authorized offline export. The source tenant's evidence remains owned and governed by that tenant. Recipients obtain only the approved disclosure.

## Functional architecture and trust boundaries

| Boundary | Data and authority | Required behavior |
| --- | --- | --- |
| Source to collector | Device identity, signed epoch or heartbeat, exact acquisition bytes, optional trustworthy sequence, source and receipt times. | Collector signs or authenticates its evidence under its scoped identity, with secure local spooling and a documented observation scope. A valid collector signature binds the asserted capture and signing context. |
| Collector to application | Scoped enrollment, immutable input, replay key and quota. | M01–M06 validate service context and stage bytes. Acknowledgment of accepted data follows verified storage and durable evidence/outbox state. |
| Application to data plane | PostgreSQL for primary domain metadata and durable work. The vault is accessed through M08 and encrypted under approved policy. | Tenant-bound identity, scoped query and storage, row-level security, and independently authorized keys. Original and derived objects have separate identities. No final storage adapter, schema DDL or identity-provider selection is implied by P07. |
| Application to Registry, chain and BCBCTI | Explicit adapter boundary with audited staged commitments, approved network/profile and private CTI. | M12 and M17 retain intent and reconcile ambiguity. Off-chain data are governed separately from anchors. A service response or block reference alone does not establish verified history. |
| Asset Explorer | Official supporting client for authorized Registry receipt/asset inspection. | M24 supplies an approved private route and restricted access. Explorer's display is an observation aid. Independent custody and checksum assertions remain with M22. |
| Offline or separately authorized verifier | Package, trusted key and chain policy obtained independently, an optional approved connection for exact external reads. | M22 rechecks each applicable assertion. It reports missing, unavailable, indeterminate, untrusted, invalid and valid outcomes as distinct results. |
| Models and retrieval | Tenant-scoped features, authorized text spans and protected verification outcomes. | M18 scores, M19 extracts and M20 explains. Use explicit corpus versions, policy checks, abstention and human review. |
| Operator and release boundaries | Administrative settings, sanitized health, backup/recovery and review evidence. | Scoped administration and dual control for sensitive transitions. Demonstration and runtime authorization follow existing phase gates. |

Operations use isolated project networking and dedicated credentials. Local Anvil is resettable and its identity and checkpoint scope must be recorded when later used for genuine local verification. The controlled exception is for specification. P02/P03 remain NOT_PASSED, P04 remains NOT_READY, P06 remains NOT_PASSED, and maintenance and runtime blockers carry forward. [External baseline](../integrations/EXTERNAL_INTEGRATION_ARCHITECTURE.md) · [Blockers](../progress/BLOCKERS.md)

## Canonical allocation and interpretation

| Version | Product delivery scope | Principal phases |
| --- | --- | --- |
| V0.0 | Foundation and Technical Feasibility, including product and acceptance design. | P01–P10 |
| V1.0 | Core Trust Infrastructure from persistence, identity and tenancy through acquisition, cryptography, custody, real Registry and independent verification. | P11–P24 |
| V2.0 | Advanced Cyber Intelligence covering SOC and observable gaps, CTI and BCBCTI, separate ML/NLP/LLM, trust and frontend integration. | P25–P34 |
| V3.0 | Professional Validated Release covering hardening, scientific tests, recovery, independent evaluation, commercial evidence and submission. | P35–P40 |

The four versions are cumulative. Follow the [roadmap](../architecture/ENGINEERING_ROADMAP.json) and its dependencies as approved. The [capability phase matrix](CAPABILITY_PHASE_MATRIX.csv) names the owning phase, prerequisite capabilities, external dependencies, validation and gate obligations. A capability can be specified while its genuine execution remains gated. Isolated internal work requires phase authorization and prior dependencies. P08 can author user stories against the P07 controls and explicit dependency states. P09 retains its canonical P04 dependency.

All five pillars, six innovation mechanisms, 24 modules, 16 architecture specifications, 12 scientific experiments, 20 security controls, 18 independent scenarios, 16 dashboard sections, seven release gates and 63 requirements remain in scope. GATE-01 through GATE-07 are release gates in the canonical architecture. P07 acceptance is a specification milestone. [Master Architecture V3.0](../architecture/MASTER_ARCHITECTURE_V3.0.md) · [Functional trace](PRODUCT_REQUIREMENTS_TRACEABILITY.csv)

## Open product decisions

These decisions preserve observable behavior and assign numerical or implementation choices to the owning phases. External occurrence IDs and question IDs are tracked separately in the internal interface specification.

| Decision | Required closure evidence | Owning phase |
| --- | --- | --- |
| PD-01 Identity and service enrollment policies | Choose identity provider and supported interaction profiles, record token ages and revocation propagation bounds, and test revocation with tenant and worker contexts. | P12/P13 |
| PD-02 Retention and controlled disclosures | Approve retention/hold rules, custody disclosure and package access scope per class, including what can be recalled and how external copies are handled. Exercise hold, expiry and controlled restore. | P18/P21/P35 |
| PD-03 Source protocol profiles | Specify supported collector transports and source capabilities, enroll stable source/stream keys, and prove sequence, epoch, heartbeat, buffering and scope assumptions in fixtures. | P14/P15/P26 |
| PD-04 Local signature and verifier trust distribution | Freeze accepted manifest/package and key/checkpoint policy versions and separately trusted distribution, rotation and historical compatibility tests. | P16/P24 |
| PD-05 Workload, service and recovery targets | Preregister cooperating system envelope, isolation load, quotas, response budgets, RTO and RPO. Measure exact stack, combined outage and sustained operation. | P35/P36/P37 |
| PD-06 Separate model and model evaluation selection | Compare approved ML, NLP and LLM approaches on their distinct held-out tasks. Capture calibration, drift, abstention and unsupported input thresholds for each use case. | P29/P30/P31/P36 |
| PD-07 Evidence retrieval and model processing permissions | Approve tenant-sensitive retrieval scopes and model hosting/data processing by classification. Prove ACL prefilter, source recheck, cache isolation and review controls. | P31/P35 |
| PD-08 Gap and batch timing policies | Preregister fixed comparison windows, delay quantiles, deadline and resource bounds by source/readiness cohort. Measure genuine confirmation distributions before admitting service-level claims. | P17/P23/P26/P36/P37 |

## Implementation handoff

- [Actors and permissions](ACTORS_AND_PERMISSIONS.md) and [role matrix](ROLE_CAPABILITY_MATRIX.csv) specify grantable operations and guard conditions.
- [Module specifications](FUNCTIONAL_MODULE_SPECIFICATION.md), [module contracts](MODULE_FUNCTIONAL_CONTRACTS.json) and [capability register](PRODUCT_CAPABILITY_REGISTER.json) define the approved logical boundaries and responsibilities.
- [Workflows](END_TO_END_WORKFLOWS.md), [evidence lifecycle](EVIDENCE_LIFECYCLE_SPECIFICATION.md), [domain catalog](DOMAIN_ENTITY_CATALOG.json), [state transitions](STATE_MACHINE_SPECIFICATION.md) and [interfaces](INTERNAL_INTERFACE_SPECIFICATION.md) describe observable transitions and their records.
- [Innovations](INNOVATION_FUNCTIONAL_CONTRACTS.md), [trust engine](TRUST_ENGINE_PRODUCT_SPECIFICATION.md), [independent verifier](INDEPENDENT_VERIFIER_SPECIFICATION.md) and [dashboards](FRONTEND_FUNCTIONAL_SPECIFICATION.md) specify product outputs and interpretation.
- [Quality targets](NON_FUNCTIONAL_REQUIREMENTS.md), [failures and recovery](FAILURE_AND_RECOVERY_SPECIFICATION.md) and [competition workflow](COMPETITION_DEMONSTRATION_WORKFLOW.md) state validation obligations and outstanding prerequisites.
