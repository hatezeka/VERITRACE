# Scientific literature synthesis

The [source register](SCIENTIFIC_SOURCE_REGISTER.json) records observations and access limits. Standards establish representations and algorithms. Empirical results inform hypotheses and comparators. Neither establishes VERIFIED_IN_RUNTIME external contracts.

| Pillar | Evidence and decision | Design |
|---|---|---|
| Cryptography | SHA-256 committed bytes versus trust semantics [H01–H06]. Exact JCS remains required, pending Registry parity. | [Crypto](CRYPTOGRAPHY_RESEARCH.md), [batching](ADAPTIVE_MERKLE_BATCHING_MODEL.md), [independent verifier](INDEPENDENT_VERIFICATION_RESEARCH.md) |
| Digital forensics | Preservation principles and attribution typing [F01–F04]. Keep raw artifacts separate from analyst claims. | [Forensics](DIGITAL_FORENSICS_RESEARCH.md), [graph](EVIDENCE_PROVENANCE_GRAPH_MODEL.md) |
| SOC/SIEM | Normalize source data, preserve rule semantics and establish observable coverage [O01–O05]. | [SOC](SOC_SIEM_RESEARCH.md), [missing evidence](MISSING_EVIDENCE_DETECTION_MODEL.md) |
| CTI | Versioned assertions and exchange boundaries [T01–T03]. Provenance and freshness are evidence dimensions. | [CTI](CTI_RESEARCH.md) |
| AI | Imbalance and calibration limits, contextual extraction, retrieval and citation evaluation [M05S, N01, L01, L02]. Distinct ML, NLP and LLM tracks. | [ML](MACHINE_LEARNING_RESEARCH.md), [NLP](NLP_RESEARCH.md), [LLM](LLM_RAG_RESEARCH.md) |

Cross-cutting [trust model](TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md), [innovations](INNOVATION_RESEARCH.md), [experimental designs](SCIENTIFIC_EXPERIMENTS.md), [datasets](DATASET_REGISTER.json), [benchmark](CEIB_BENCHMARK_SPECIFICATION.md), and [controls/scenario matrix](SCIENTIFIC_VALIDATION_MATRIX.csv) define decisions and falsification. Preserve requirements traceability through existing source-backed baselines. Guidance on application controls, isolation, dependency provenance, key and transport management [V01–V10, H05] informs the proposed control map without asserting compliance. [Validity policy](THREATS_TO_VALIDITY.md) · [Gaps](RESEARCH_GAP_ANALYSIS.md)