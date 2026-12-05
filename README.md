# VERITRACE

**Intelligence You Can Verify.**

VERITRACE is a Cyber Trust & Intelligence Platform for preserving digital evidence, verifying its provenance and integrity, and linking it to security operations and threat intelligence. It is a V0.0 foundation and research project for BlockJump Challenge 3. [Master Architecture V3.0](docs/architecture/MASTER_ARCHITECTURE_V3.0.md)

The five pillars are cryptography, digital forensics, SOC/SIEM, cyber threat intelligence and artificial intelligence. Machine learning, natural language processing and LLM/RAG have separate contracts. The six innovation mechanisms are the Cyber Trust Intelligence Engine, Evidence Provenance Graph, Missing Evidence Detection, Independent Verification Toolkit, Adaptive Merkle Batching and Evidence-grounded Explainable AI. [Architecture and requirement trace](docs/architecture/MASTER_ARCHITECTURE_V3.0.json)

## Development status

The Windows-native lab has experimentally verified genuine Compellio Registry commitments on Foundry Anvil, compatibility-patched BCBCTI ingestion and history, and read-only Asset Explorer views. P04.02.02 found CTI version admission, input validation, status and paging defects. Product capability and story contracts, scientific protocols and release gates are specified or planned at the scope stated in their registers. V0.0 release acceptance remains open. [Progress](docs/progress/PROGRESS.md) · [Latest CTI engineering result](docs/reports/P04.02.02_ENGINEERING_REPORT.md)

The Registry preserved-root SHA-256 behavior differs from the guide's RFC 8785 interpretation. Official image validation, Docker storage recovery, the laboratory-only .NET 8 exception, the open external contract observations and competition submission obligations remain tracked. [Blockers](docs/progress/BLOCKERS.md) · [Contract ledger](docs/integrations/runtime/OPEN_CONTRACT_EVIDENCE.md) · [Official materials](docs/official/README.md)

## Repository and lab

| Path | Contents |
|---|---|
| [docs/architecture](docs/architecture) and [docs/requirements](docs/requirements) | Canonical plans, requirements and traceability |
| [docs/product](docs/product) | Modules, workflows, user stories and behavior contracts |
| [docs/research](docs/research), [docs/security](docs/security) and [docs/testing](docs/testing) | Scientific protocols, controls and black-box scenarios |
| [docs/integrations](docs/integrations) and [infrastructure/compellio](infrastructure/compellio) | Pinned dependencies, setup, integration contracts and lab scripts |
| [docs/reports](docs/reports) and [docs/evidence](docs/evidence) | Indexed engineering results and reviewed evidence |

Use the Windows-native runbook for pinned setup, loopback configuration, health checks and controlled startup and shutdown. Use the canonical experiment protocol for synthetic test inputs and independent verification. Live writes and operational transitions require scope-specific approval. Keep signer material, credentials, private evidence, browser profiles and runtime state outside Git. Third-party terms and acquisition sources are recorded alongside the integrations. [Native lab runbook](docs/integrations/runtime/LAB_RUNBOOK.md) · [Test protocol](docs/integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) · [Third-party notices](docs/integrations/THIRD_PARTY_NOTICES.md)

## Parallel development

Use an explicitly approved immutable commit as the branch point. Main is the reviewed baseline. Codex owns the V0.0 foundation branch. The proposed branch names and assignments below require separate developer authorization.

| Branch | Intended scope |
|---|---|
| feature/veritrace-v0-foundation | Codex foundation and native integration evidence |
| feature/veritrace-frontend | Frontend and UX prototypes |
| research/veritrace-ml | Machine learning research |
| research/veritrace-nlp | NLP research |
| research/veritrace-llm | LLM and RAG experiments |
| research/veritrace-mathematics | Mathematics and cryptographic prototypes |
| research/veritrace-validation | Scientific evaluation and independent black-box tests |

Claude AI may contribute to the six proposed branches when authorized. Development belongs on assigned branches, with explicit review and approval for merges. Direct development on main, force pushes, automatic merges and overwriting another agent's branch are prohibited. Changes to shared database schemas, API contracts, authentication, tenancy and cryptographic standards require developer approval. [Engineering instructions](AGENTS.md) · [Governance](docs/governance/ENGINEERING_GOVERNANCE.md)
