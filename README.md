# VERITRACE

**Intelligence You Can Verify.**

VERITRACE is a Cyber Trust & Intelligence Platform for preserving digital evidence, verifying its provenance and integrity, and linking it to security operations and threat intelligence. It is a V0.0 foundation and research project for BlockJump Challenge 3. [Master Architecture V3.0](docs/architecture/MASTER_ARCHITECTURE_V3.0.md)

The five pillars are cryptography, digital forensics, SOC/SIEM, cyber threat intelligence and artificial intelligence. Machine learning, natural language processing and LLM/RAG have separate contracts. The six innovation mechanisms are the Cyber Trust Intelligence Engine, Evidence Provenance Graph, Missing Evidence Detection, Independent Verification Toolkit, Adaptive Merkle Batching and Evidence-grounded Explainable AI. [Architecture and requirement trace](docs/architecture/MASTER_ARCHITECTURE_V3.0.json)

## For BlockJump Challenge 3 reviewers

The runnable PoC is in [product/](product/README.md). The intended submission branch is
`integration/veritrace-total-remediation`, subject to release and submission approval. VERITRACE makes a security-evidence handoff checkable by the recipient: evidence is
sealed, committed to the **Compellio Registry API** as a TAR, bound to its chain transaction, and checked by a
standalone verifier that trusts nothing from the producer.

**Run it (Linux x86-64, PostgreSQL 16, Python 3.12+, as root because the lab script switches to the `postgres` user; synthetic data, loopback only):**

```bash
cd product
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double      # PostgreSQL lab, migrations, two tenants, labelled Registry TEST DOUBLE, API on 127.0.0.1:8780
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061     # 42 checked steps, incl. tamper -> FAILED
PYTHONPATH=src python3 -m pytest -q tests                            # product regression against the PostgreSQL lab
```

The synthetic reviewer workflow above uses a labelled TEST DOUBLE. To run against a Compellio Registry and a local
Anvil chain that you start yourself from the pinned image, use
`scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <hash>`.
A read-only observer records the chain ID, genesis hash and contract code identity as labelled laboratory pins and
prints them. Readiness reports `genuine_compellio: true` only when the observed Registry is not the TEST DOUBLE.
Step-by-step instructions and limitations are in [REVIEWERS.md](REVIEWERS.md).

The guarded [competition workflow](product/scripts/competition_genuine_run.sh) is reserved for a separately
authorized genuine run.

| What | Where |
|---|---|
| Submission status, open decisions and the report source | [docs/competition](docs/competition/SUBMISSION_STATUS.md) |
| Status of all 40 roadmap phases | [Phase reconciliation](docs/architecture/PHASE_STATUS_RECONCILIATION.md) |
| Genuine Registry and BCBCTI laboratory evidence | [P04.01](docs/reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](docs/reports/P04.02.02_ENGINEERING_REPORT.md), [P04.03L](docs/reports/P04.03L_ENGINEERING_REPORT.md) |
| Historical Cloud F05 run D on commit `8907e45` (1,442 passed, 14 blocked, 1 unverified) | [F05 scope and results](docs/evidence/F05_INTEGRATED_RUN/README.md) |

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
