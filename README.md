# VERITRACE

**Intelligence You Can Verify.**

VERITRACE is a Cyber Trust & Intelligence Platform for preserving digital evidence, verifying its provenance and integrity, and linking it to security operations and threat intelligence. Its proof of concept for BlockJump Challenge 3 is the code under review below; the wider platform is a V0.0 foundation and research roadmap. [Master Architecture V3.0](docs/architecture/MASTER_ARCHITECTURE_V3.0.md)

The five pillars are cryptography, digital forensics, SOC/SIEM, cyber threat intelligence and artificial intelligence. Machine learning, natural language processing and LLM/RAG have separate contracts. The six innovation mechanisms are the Cyber Trust Intelligence Engine, Evidence Provenance Graph, Missing Evidence Detection, Independent Verification Toolkit, Adaptive Merkle Batching and Evidence-grounded Explainable AI. [Architecture and requirement trace](docs/architecture/MASTER_ARCHITECTURE_V3.0.json)

## For BlockJump Challenge 3 reviewers

**Code under review:** tag `veritrace-challenge3-submission-v5` (commit `6ed1c4e`) on the default branch
`integration/veritrace-total-remediation`. Later commits on the branch add documents, evidence and the demo-video presenter only (`product/scripts/video_demo.py` and its test); the product code under review (`product/src`) is unchanged.
The runnable PoC is in [product/](product/README.md); the step-by-step guide is [REVIEWERS.md](REVIEWERS.md).

VERITRACE makes a security-evidence handoff checkable by the recipient: evidence is sealed, committed to the
**Compellio Registry API** as a TAR, bound to its chain transaction, and checked by a standalone verifier that
trusts nothing from the producer.

| Deliverable | Where |
|---|---|
| PoC report (official template v1.2, 4 pages) | [docs/competition/report/](docs/competition/report/VERITRACE_PoC_Report.docx) |
| Demo video (under 2 minutes) | https://youtu.be/1SrrTTBZKvs |
| Report statement → evidence | [TRACEABILITY.md](docs/competition/TRACEABILITY.md) |
| Submission status | [SUBMISSION_STATUS.md](docs/competition/SUBMISSION_STATUS.md) |

**Genuine Compellio runs (each recorded once, with its own written authorization):**

| Run | Result | Evidence |
|---|---|---|
| Registry API, product workflow on a local Anvil chain (AUTH-02, first tag) | TAR created, independent verifier `VERIFIED` | [COMPETITION_GENUINE](docs/evidence/COMPETITION_GENUINE/) |
| TAR Profile named in `@context` (AUTH-03, v2) | profile and manifest TARs, verifier `VERIFIED` | [COMPETITION_GENUINE_PROFILE](docs/evidence/COMPETITION_GENUINE_PROFILE/) |
| BCBCTI submission from the product (AUTH-08, v5) | 10 steps, 0 failures; TAR read back from the Registry and bound to the chain: `VERIFIED` | [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5](docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/README.md) |
| Public testnet Etherlink Shadownet, chain 127823 (AUTH-09, v5) | 38 steps, 0 failures; TARs at blocks 7,805,125 and 7,805,128; verifier `VERIFIED` (3 confirmations; not mainnet) | [COMPETITION_TESTNET_V5](docs/evidence/COMPETITION_TESTNET_V5/README.md) |

Earlier partial runs (AUTH-04 to AUTH-07) are kept unchanged and listed in [REVIEWERS.md](REVIEWERS.md). In each
`RECORD.json`, the field `intent.disposition.genuine` refers only to a later read-only requalification
(`latest_requalification == REQUALIFIED_BOUND`) and is `false` because none was needed; the genuine status of a run
is `acceptance.genuine_label_supported` and `intent.genuine_anchor`, both `true`.

**Run it (Linux x86-64, PostgreSQL 16 server binaries, CPython 3.12, root; synthetic data, loopback only).**
One command does the install, lab, 42-step workflow, regression suite and stop:

```bash
git clone https://github.com/hatezeka/VERITRACE.git && cd VERITRACE
git checkout veritrace-challenge3-submission-v5
sudo product/scripts/reviewer-quickstart.sh --with-tests   # ends with REVIEWER QUICKSTART: PASSED
```

The same steps one by one:

```bash
cd product
python3.12 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes --only-binary :all: -r requirements.lock -r requirements-test.lock
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double      # new PostgreSQL lab, migrations, two tenants, labelled Registry TEST DOUBLE, API on 127.0.0.1:8780
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061     # 42 checked steps, incl. tamper -> FAILED
PYTHONPATH=src python3 -m pytest -q tests                            # product regression against the PostgreSQL lab
scripts/lab-up.sh stop && scripts/lab-postgres.sh stop
```

The database is built from the migrations on every `fresh` start; credentials and keys are generated locally in
`$LAB_DIR`. No database dump, secret or developer state is shipped. The synthetic path uses a labelled TEST
DOUBLE, and every result it produces says so. To run against a Compellio Registry and Anvil chain that you start
yourself from the pinned image, see path 2 in [REVIEWERS.md](REVIEWERS.md).

| What | Where |
|---|---|
| Status of all 40 roadmap phases | [Phase reconciliation](docs/architecture/PHASE_STATUS_RECONCILIATION.md) |
| Earlier genuine Registry and BCBCTI laboratory evidence | [P04.01](docs/reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](docs/reports/P04.02.02_ENGINEERING_REPORT.md), [P04.03L](docs/reports/P04.03L_ENGINEERING_REPORT.md) |
| F05 black-box run on v5 (1,457 cases: 1,442 passed, 0 failed, 14 blocked, 1 unverified) | [CHECKLIST_V5](docs/evidence/CLOUD_OPTIONAL/CHECKLIST_V5/README.md) |

## Development status

The competition PoC is a laboratory build: synthetic data, loopback services, a local chain or the public
Shadownet testnet, and laboratory signing keys (`LAB_ONLY_NOT_PD04`). It is not approved for production or real
customer data. Machine learning, NLP and LLM/RAG, managed keys (KMS/HSM), container and TLS hardening and V0.0
release acceptance are planned, not part of the submission. [Progress](docs/progress/PROGRESS.md) ·
[Blockers](docs/progress/BLOCKERS.md) · [Contract ledger](docs/integrations/runtime/OPEN_CONTRACT_EVIDENCE.md) ·
[Official materials](docs/official/README.md)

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
