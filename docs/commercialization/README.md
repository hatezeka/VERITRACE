# VERITRACE commercialization package (E01/E02 and competition preparation)

Branch `feature/veritrace-e01-e02-commercialization`, based on `main@28968c9`. Documentation only; no product code changed. Not submitted anywhere.

| File | Purpose |
|---|---|
| [E01_MARKET_ANALYSIS.md](E01_MARKET_ANALYSIS.md) | E01 record: recovery, segments, sizing frame, competitor capabilities (reused), procurement, deployment, barriers, opportunities, preserved limitations |
| [E01_SOURCE_REGISTER.json](E01_SOURCE_REGISTER.json) | New E01 sources (E01-S01..S17) with what each does and does not support |
| [E02_COMMERCIALIZATION_STRATEGY.md](E02_COMMERCIALIZATION_STRATEGY.md) | E02: segments, positioning, differentiation, use cases, deployment, pricing, costs, go-to-market, regulation, security gate, risks, milestones |
| [E02_MARKET_ASSUMPTIONS.json](E02_MARKET_ASSUMPTIONS.json) | Every model input, labelled E / A / H with its validation method |
| [model/commercial_model.py](model/commercial_model.py) | Deterministic, standard-library model |
| [E02_MODEL_RESULTS.md](E02_MODEL_RESULTS.md) / [.json](E02_MODEL_RESULTS.json) | Generated outputs |
| [VERIFIED_CLAIMS_REGISTER.json](VERIFIED_CLAIMS_REGISTER.json) | Allowed statements by class: genuine, lab-tested, reference, pending, roadmap |
| [CLAIM_EVIDENCE_MATRIX.csv](CLAIM_EVIDENCE_MATRIX.csv) | Claim-to-evidence rows with exact commit and git-verified path |
| [model/build_claim_matrix.py](model/build_claim_matrix.py) | Regenerates the matrix and fails if any cited file is missing |
| [COMPETITION_REPORT_DRAFT.md](COMPETITION_REPORT_DRAFT.md) | Draft text for the official four-page template |
| [DEMO_STORYBOARD.md](DEMO_STORYBOARD.md) | Two-minute shot list, narration and recording rules |
| [ADOPTION_NARRATIVE.md](ADOPTION_NARRATIVE.md) | Plan-to-adoption narrative from supported claims |
| [REMAINING_EVIDENCE_AND_DEPENDENCIES.md](REMAINING_EVIDENCE_AND_DEPENDENCIES.md) | Rules check, D-01..D-09 dependencies, missing external evidence |
| [E01_E02_ENGINEERING_REPORT.md](E01_E02_ENGINEERING_REPORT.md) | What was done, verification and acceptance |
| [SHA256SUMS](SHA256SUMS) | Checksums of this directory |

## Reproduce

```bash
# from the repository root
python3 -I docs/commercialization/model/commercial_model.py \
  docs/commercialization/E02_MARKET_ASSUMPTIONS.json docs/commercialization
git fetch origin claude/hopeful-ramanujan-wxxgeb feature/veritrace-mec05-forensics-provenance-custody \
  feature/veritrace-security-hardening feature/veritrace-f02-ai-integration feature/veritrace-f03-product-frontend \
  research/veritrace-llm research/veritrace-mathematics claude/peaceful-ptolemy-gzlkhz
python3 -I docs/commercialization/model/build_claim_matrix.py \
  docs/commercialization/VERIFIED_CLAIMS_REGISTER.json docs/commercialization/CLAIM_EVIDENCE_MATRIX.csv
(cd docs/commercialization && sha256sum -c SHA256SUMS)
```
