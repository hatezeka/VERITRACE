# F05 reports

| File | Content |
|---|---|
| [F05_RELEASE_CANDIDATE_ASSESSMENT.md](F05_RELEASE_CANDIDATE_ASSESSMENT.md) | Verdict, gate status and the exact corrective requirements. **Start here.** |
| [F05_CANDIDATE_FREEZE_MANIFEST.md](F05_CANDIDATE_FREEZE_MANIFEST.md) | Why there is no final candidate, and the frozen identities of the pre-freeze candidates |
| [F05_SCIENTIFIC_REPORT.md](F05_SCIENTIFIC_REPORT.md) | EXP-01–EXP-12, with preserved hypotheses and threats to validity |
| [F05_BLACK_BOX_RESULTS.md](F05_BLACK_BOX_RESULTS.md) | BB-01–BB-18, with every failed case |
| [F05_PERFORMANCE_RECOVERY_REPORT.md](F05_PERFORMANCE_RECOVERY_REPORT.md) | Bounded load, latency percentiles, restart, crash recovery, backup and restore |
| [F05_SECURITY_EVIDENCE.md](F05_SECURITY_EVIDENCE.md) | SC-01–SC-20, the F04 coordination and the F04-patched cross-check |
| [F05_UNRESOLVED_DEFECT_REGISTER.json](F05_UNRESOLVED_DEFECT_REGISTER.json) | DEF-F05-00 to DEF-F05-12, each with a minimal reproduction |

## Runs

| Run | Candidate | Status |
|---|---|---|
| `runs/A3-mec05-8b6b5c1` | MEC05 qualified tree `8b6b5c1` (product tree `8e0b1d30…`) | **Final pre-freeze run** |
| `runs/B3-mec0402-f04int01` | MEC04.02 + F04-INT-01 (product tree `645fd3c4…`) | **Final targeted cross-check** |
| `runs/A-…`, `runs/A2-…`, `runs/B-…`, `runs/B2-…` | Same trees | Superseded by evaluator harness defects. Each holds a `SUPERSEDED.md` and is kept with every failure. |

`tools/fill_reports.py` generated the tables in these reports from the run files; none was transcribed by hand.
Every run directory has its own `SHA256SUMS`.
