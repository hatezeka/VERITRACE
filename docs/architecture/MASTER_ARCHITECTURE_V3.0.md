# Master Architecture V3.0

Canonical scope formalized in P05.01. The catalog identifies architecture, planned engineering and existing evidence. See the [JSON master](MASTER_ARCHITECTURE_V3.0.json) for the complete requirement overlay and [roadmap](ENGINEERING_ROADMAP.json) for dependencies, evidence and delivery criteria. P00 and corrective subphases are outside the 40 principal phases. Existing requirement IDs retain their namespace. Specification ARCH IDs use a separate namespace.

| Version | Scope | Phases |
| --- | --- | --- |
| V0.0 | Foundation and Technical Feasibility | P01–P10 |
| V1.0 | Core Trust Infrastructure | P11–P24 |
| V2.0 | Advanced Cyber Intelligence | P25–P34 |
| V3.0 | Professional Validated Release | P35–P40 |

| Pillar | Modules |
| --- | --- |
| Cryptography | M07, M22 |
| Digital Forensics | M08, M09, M10, M11 |
| SOC/SIEM | M13, M14, M15 |
| Cyber Threat Intelligence | M16, M17 |
| Artificial Intelligence | M18, M19, M20, M21 |

AI retains distinct machine learning, NLP and LLM/RAG capabilities. Genuine Compellio Registry, BCBCTI and Asset Explorer are mandatory.

| Module | Name |
| --- | --- |
| M01 | Identity |
| M02 | Tenancy |
| M03 | Authorization |
| M04 | Assets |
| M05 | Secure Collectors |
| M06 | Evidence Ingestion |
| M07 | Cryptography |
| M08 | Evidence Vault |
| M09 | Digital Forensics |
| M10 | Evidence Provenance |
| M11 | Chain of Custody |
| M12 | Registry Gateway |
| M13 | SOC/SIEM |
| M14 | Detection |
| M15 | Incident Management |
| M16 | Cyber Threat Intelligence |
| M17 | BCBCTI |
| M18 | Machine Learning |
| M19 | Natural Language Processing |
| M20 | LLM and RAG |
| M21 | Cyber Trust Intelligence Engine |
| M22 | Independent Verification |
| M23 | Reporting and Audit |
| M24 | Operations |

| Innovation | Name | Requirement |
| --- | --- | --- |
| IN-01 | Multi-dimensional Cyber Trust Intelligence Engine | INN-01 |
| IN-02 | Evidence Provenance Graph | INN-02 |
| IN-03 | Missing Evidence Detection | INN-03 |
| IN-04 | Independent Verification Toolkit | INN-04 |
| IN-05 | Adaptive Merkle Batching | INN-05 |
| IN-06 | Evidence-grounded Explainable AI | INN-06 |

| Specification ID | Domain | Phases | Modules | Status |
| --- | --- | --- | --- | --- |
| ARCH-01 | System Context | P01, P07 | M21, M23 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-02 | Component Architecture | P07, P34 | M12, M17, M21, M24 | CATALOGUED_PLANNED |
| ARCH-03 | Backend Architecture | P10, P15, P34 | M06, M08, M24 | CATALOGUED_PLANNED |
| ARCH-04 | Database and Data Model | P11, P18, P20 | M02, M08, M10 | CATALOGUED_PLANNED |
| ARCH-05 | API Architecture | P02, P09, P34 | M06, M12, M17, M24 | CATALOGUED_PLANNED |
| ARCH-06 | Cryptographic Architecture | P16, P17, P24 | M07, M12, M22 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-07 | Digital Forensics | P19, P21 | M09, M11, M23 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-08 | SOC/SIEM | P25, P26 | M13, M14, M15 | CATALOGUED_PLANNED |
| ARCH-09 | Cyber Threat Intelligence | P27, P28 | M16, M17 | CATALOGUED_PLANNED |
| ARCH-10 | Machine Learning | P29 | M18, M21 | CATALOGUED_PLANNED |
| ARCH-11 | NLP and LLM | P30, P31 | M19, M20 | CATALOGUED_PLANNED |
| ARCH-12 | Compellio Integration | P02, P03, P04, P22, P23, P28, P34 | M12, M17, M22, M24 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-13 | Security Architecture | P13, P35 | M01, M02, M03, M07, M24 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-14 | Frontend Architecture | P33 | M01, M04, M21, M23 | CATALOGUED_PLANNED |
| ARCH-15 | Testing and Scientific Validation | P09, P36, P37, P38 | M22, M23, M24 | EXISTING_PARTIAL_EVIDENCE |
| ARCH-16 | Deployment Architecture | P03, P10, P34, P37 | M24 | EXISTING_PARTIAL_EVIDENCE |

| Dashboard | Capability | Modules |
| --- | --- | --- |
| DASH-01 | Command | M21, M23 |
| DASH-02 | Evidence Vault | M08 |
| DASH-03 | Evidence Provenance | M10 |
| DASH-04 | Chain of Custody | M11 |
| DASH-05 | Incident Management | M15 |
| DASH-06 | SOC | M13, M14 |
| DASH-07 | Threat Intelligence | M16, M17 |
| DASH-08 | Artificial Intelligence | M18, M19, M20 |
| DASH-09 | Registry | M12 |
| DASH-10 | Independent Verification | M22 |
| DASH-11 | Reports | M23 |
| DASH-12 | Audit | M11, M23 |
| DASH-13 | Assets | M04 |
| DASH-14 | Organizations | M02 |
| DASH-15 | Users and Roles | M01, M03 |
| DASH-16 | System Health | M24 |

| Gate | Definition | Required evidence |
| --- | --- | --- |
| GATE-01 | Specification completeness | Approved scope, contracts and test criteria reconciled |
| GATE-02 | External API and integration proof | Genuine Registry and BCBCTI sandbox and verified contracts |
| GATE-03 | Engine implementation | Implemented core engines demonstrated per requirement |
| GATE-04 | End-to-end integration | Integrated genuine Registry, BCBCTI and Asset Explorer |
| GATE-05 | Security and scientific validation | Applicable controls and EXP-01–12, recovery and performance evidence |
| GATE-06 | Independent evaluation | Independent execution of BB-01–18 |
| GATE-07 | Final submission readiness | Official report, repository, working demo and formal submission checks |

All release gates remain NOT_PASSED. Dashboard capabilities may share pages while retaining independent accessibility and tests. [Controls](../security/SECURITY_CONTROL_CATALOG.md) · [Black-box scenarios](../testing/BLACK_BOX_SCENARIO_CATALOG.md) · [Experiments](../research/SCIENTIFIC_EXPERIMENT_CATALOG.json)