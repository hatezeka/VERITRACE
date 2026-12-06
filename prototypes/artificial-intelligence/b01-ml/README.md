# VERITRACE CLAUDE.B01: Machine Learning research reference

This is a standalone research prototype for P29 / M18, preparing for EXP-10 and BB-13. It is **not** a
VERITRACE production component and does not complete P29, EXP-10, BB-13 or any release gate. It has no
API, database, authentication, Registry, BCBCTI or chain access. Model outputs are advisory. They have no
authority over integrity, authenticity, completeness, CTI reliability or risk.

Results, decisions and limitations are in `docs/cloud/package-b/b01/`.

## Layout

| Path | Purpose |
|---|---|
| `src/veritrace_b01/sources.py`, `acquire.py` | Qualified sources: pinned Zenodo URLs and MD5. Enforces the 2 GiB download budget, verifies digests and extracts archives safely. |
| `templating.py` | Deterministic event keys with no fitted state (`component\|level\|masked message`). |
| `adapters.py`, `dataset.py`, `prepare.py` | HDFS_v1 block and BGL 300 s window adapters. They write a pickle-free derived dataset with a content digest. |
| `split.py` | Chronological four-way split (train/validation/calibration/test) with purge and embargo, plus an independent split verifier. |
| `features.py`, `leakage.py` | Training-only feature pipeline (JSON-serialized) and leakage diagnostics. |
| `models.py`, `calibration.py` | Prior and robust-MAD baselines; Isolation Forest, Logistic Regression and Random Forest; Platt calibration fitted on the calibration split. |
| `metrics.py` | Metrics implemented from their definitions, and a block bootstrap. |
| `sealing.py` | Sealed test set. It opens once, and only against a matching freeze record. |
| `artifacts.py` | skops bundles. The manifest digest, file digests and trusted types are verified **before** anything is deserialized. |
| `inference.py` | Offline inference engine (`veritrace.b01.unit.v1` → `veritrace.b01.result.v1`). |
| `experiment.py` | Runs the full pipeline for one dataset. Writes incremental results to `runs/<dataset>/`. |
| `e2e_check.py`, `reproduce.py`, `diagnose.py`, `bench.py` | Raw-log inference parity, deterministic reconstruction, post-hoc guard diagnostic and performance measurement. |
| `synthetic.py` | SYNTHETIC fixtures for tests and benchmarks only. |
| `tests/` | Unit, property-based and oracle tests. They use synthetic fixtures only. |

`data/`, `runs/` and `.venv*/` are excluded by this package's `.gitignore`. Raw data, derived features and
trained artifacts are never tracked.

## Reproduce

Requirements: Linux with Python 3.12 (3.13 is also verified), `uv`, network access to `zenodo.org` and
PyPI, about 3 GiB of free disk and 2 GiB of RAM.

```bash
cd prototypes/artificial-intelligence/b01-ml
```

```bash
uv venv --python 3.12 .venv3.12 && VIRTUAL_ENV=.venv3.12 uv pip install --require-hashes -r requirements-dev.lock
```

```bash
.venv3.12/bin/python -m pytest -q --cov
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.acquire --data-dir data HDFS_v1 BGL
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.prepare --data-dir data
```

```bash
for d in BGL HDFS_v1; do PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.experiment --dataset $d; done
```

```bash
for d in BGL HDFS_v1; do for m in e2e_check reproduce diagnose bench; do PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.$m --dataset $d; done; done
```

Measured on 4 vCPU: acquisition takes about 1 min, preparation about 4 min, the BGL experiment about 6 min,
the HDFS_v1 experiment about 3 min, and the checks and benchmarks about 15 min. Seeds are fixed
(`20261206`), and the reconstruction check found bit-identical scores. If a stage's JSON already exists,
selection reuses those records instead of rewriting them.

`experiment.py` unseals the test split once per run. **A rerun opens the same held-out data again.**
Report any rerun as a repeated evaluation, not as an independent sealed result.

## Using the inference engine

```python
from pathlib import Path
from veritrace_b01.inference import InferenceEngine, unit_from_lines
eng = InferenceEngine.load(Path("runs/BGL/bundles/RANDOM_FOREST"), "<trusted manifest sha256 from FREEZE_RECORD.json>")
eng.predict(unit_from_lines("BGL", [{"time": 1000000000, "component": "KERNEL", "level": "FATAL",
                                     "message": "synthetic example message", "node": "node-a"}]))
```

This example returns `UNSUPPORTED` (`UNSEEN_EVENT_TYPES_DOMINANT`), because that synthetic event type does not occur in the BGL training period (illustrative input, not a dataset record).

The engine returns one of these states: `NORMAL`, `ANOMALOUS`, `UNCERTAIN`, `UNSUPPORTED`, `INVALID` or
`MODEL_UNAVAILABLE`. Every result also carries the model identity, score semantics, raw score, the
calibrated probability (classifiers only), the threshold, reason codes and descriptive feature context.

### Abstention policy versions (D-B01-01)

Without a policy file the engine applies the original frozen rule `b01-abstention-v1` (unchanged, so the
published v1 results stay reproducible). v1 has defect D-B01-01: its fixed ±0.10 probability band makes
ANOMALOUS unreachable when the threshold is near 1, and NORMAL unreachable when it is near 0.

The corrected rule `b01-abstention-v2` keeps the threshold and measures the uncertainty margin in log-odds
(classifiers) or score units (Isolation Forest). The margin is selected on the validation split only, and
the test split is never loaded:

```bash
for d in BGL HDFS_v1; do PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.correct --dataset $d; done
```

```python
eng = InferenceEngine.load(bundle_dir, "<trusted manifest sha256>",
                           policy_path=Path("runs/policies/BGL_RANDOM_FOREST.policy.json"),
                           expected_policy_sha256="<trusted policy sha256>")
```

A v2 policy is loaded only if its SHA-256 matches the trusted value and it is bound to the same bundle
manifest; otherwise the engine is `MODEL_UNAVAILABLE`. Outputs carry `policy_version` and, for v2,
`policy_id`. v2 is a prototype research policy: its independent evaluation is pending (see
`docs/cloud/package-b/b01/B01_ABSTENTION_CORRECTION_REPORT.md`).

## Secure artifact loading

1. Get the expected `manifest.json` SHA-256 from a trusted record, such as `FREEZE_RECORD.json` or the B01
   results file, not from the bundle itself.
2. `load_verified` refuses the bundle if the manifest digest, any file digest, or the set of skops types
   outside the reviewed allowlist (`numpy.log1p`, `numpy.dtype`) differs from the expected values.
3. Only after those checks pass is the model deserialized, with that explicit trusted list. Pickle and
   joblib files are never loaded.

## Attribution

The data comes from Loghub (Zenodo DOI 10.5281/zenodo.8196385). Cite Zhu et al., *Loghub*, ISSRE 2023.
For HDFS_v1, also cite Xu et al., SOSP 2009; for BGL, also cite Oliner and Stearley, DSN 2007. The
repository licence notice applies: the data is "freely available for research or academic work" and the
loghub repository URL must be referenced.
