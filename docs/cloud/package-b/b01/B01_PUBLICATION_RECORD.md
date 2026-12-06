# B01 publication record

**Directive:** CLAUDE.B01.PUBLICATION_AND_CORRECTION
**Date:** 2026-12-06
**Repository:** `hatezeka/VERITRACE` (private)
**Baseline:** `28968c9e35f5a7b7231825e94e3bf8bea0950558`

## 1. Branch

**Publication branch:** `research/veritrace-ml`.
- This was the preferred branch, and the cloud permitted publication to it.
- The fallback `claude/pensive-lamport-o6m6xl` was **not** used.
- Exactly one publication branch was used.
- No force push, merge or pull request.

## 2. Commit 1: original B01 snapshot

| Field | Value |
|---|---|
| Commit | `9d08bc4af1c308ab8e22249650711b92234db0c2` |
| Message | `feat(research): implement B01 machine learning reference pipeline` |
| Parent | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Files | 61 (10,955 insertions, 0 deletions) |
| Paths | `prototypes/artificial-intelligence/b01-ml/` and `docs/cloud/package-b/b01/` only |
| Remote verification | `git ls-remote origin refs/heads/research/veritrace-ml` = `9d08bc4af1c308ab8e22249650711b92234db0c2`, equal to local |

**Content.** The commit holds the package source, the 93 original tests, the lock files, the engineering report, the results, benchmark and qualification JSON, 6 manifest files, 6 decision JSON files, 6 model cards and the integration handoff.

**Evidence values.** The historical evidence values are unchanged:
- 15,923,592 lines; 48 fits; 6 models; the splits.
- The held-out metrics and the findings.
- The 93 tests.
- B01-16 and B01-26 **PARTIAL**.
- D-B01-01, SD-B01-01, PD-06 and PD-07.
- The v1 policy and its identity.

## 3. Pre-publication scan

Before commit 1, the staged files were scanned:

- **Secrets.** Grep patterns for private keys, tokens, `password`/`secret`/`api_key` assignments, AWS-style keys and bearer strings. **No credentials found.**
- **Privacy.** Email addresses, personal names, host paths and IP addresses. No personal data. The user's account details do not appear in any committed file.
- **Raw-content check.** The scan looked for verbatim Loghub log lines, real HDFS block IDs and BGL node names.

The scan led to four **redaction edits**. Each replaced values copied from the raw logs with synthetic test fixtures; no result changed:

1. `tests/test_templating.py`: synthetic block IDs (`blk_-1234567890123`, `blk_9876543210`), private-range IPs `10.0.0.5` and `10.0.0.6`, and a plain-words fixture.
2. `src/veritrace_b01/synthetic.py`: a synthetic epoch (1,000,000,000 / 2001-09-09) and a synthetic event text ("synthetic fatal/informational fixture event").
3. `tests/test_dataset_adapters.py`: synthetic adapter fixtures.
4. `README.md`: a synthetic example message and node name `node-a`.

The 93 tests passed after the edits.

**Retained as aggregate derived metadata:**
- Masked event keys of the form `component|level|masked message` (variables replaced by placeholders such as `<*>`, `<IP>`, `<HEX>`), as they appear in feature-importance and drift tables of `B01_RESULTS.json` (48 distinct keys in commit 1).
- The epoch split boundaries.

These are needed to verify the vocabulary and the splits. They contain no raw log line. This follows the narrower licence interpretation (SD-B01-01): **no raw data and no trained artifact is redistributed**.

## 4. Exclusions (not tracked)

These are enforced by `prototypes/artificial-intelligence/b01-ml/.gitignore` and checked in the staged inventory:

| Excluded | Reason |
|---|---|
| `data/` (raw Zenodo archives, extracted logs, derived `.npz`) | licence and size; restricted derived data |
| `runs/` (per-run JSON, freeze records, sealed-set records, `runs/policies/`) | contains unit-level derived data |
| `artifacts/` (`model.skops` bundles) | trained artifacts are not redistributed |
| `.venv*/`, `.hypothesis/`, `.coverage`, `coverage.xml`, `htmlcov/` | environments and caches |

Credentials: none in the tree.

## 5. Reconstruction

Anyone with access to the licensed Loghub Zenodo record 8196385 can reconstruct the excluded material:

```bash
cd prototypes/artificial-intelligence/b01-ml
uv venv --python 3.12 .venv3.12 && VIRTUAL_ENV=.venv3.12 uv pip install --require-hashes -r requirements-dev.lock
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.acquire --data-dir data HDFS_v1 BGL
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.prepare --data-dir data
for d in BGL HDFS_v1; do PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.experiment --dataset $d; done
for d in BGL HDFS_v1; do PYTHONPATH=src .venv3.12/bin/python -m veritrace_b01.reproduce --dataset $d; done
```

These are the README commands. `reproduce` checks deterministic reconstruction against the stored results.

- **Integrity.** `acquire.py` requires the Zenodo-published MD5 to match and records a SHA-256; the values are in `B01_DATASET_QUALIFICATION.json`.
- **Scores.** Splits and scores are deterministic, with fixed seeds and pinned libraries, so they can be checked at score level against `B01_RESULTS.json` and the manifests.
- **Model files.** Byte identity of the `.skops` files is **not guaranteed** across platforms. Bundles are verified by their manifest content digests.
- **Model reconstruction status:** `RECONSTRUCTIBLE_FROM_SCRIPTS_AND_PINNED_SOURCES`. Trained artifacts are not published.

## 6. Commit 2: correction (D-B01-01)

The second commit adds:
- `policy.py`, `selective.py` and `correct.py`.
- An update to `inference.py`. It adds optional v2 policy loading; v1 remains the default. It also fixes the always-null `artifact_manifest_sha256` output field.
- `tests/test_abstention_v2.py`, with 19 tests.
- The coverage omission for `correct.py`.
- A README usage note.
- `policies/`, with the 6 v2 policy JSON files.
- `B01_ABSTENTION_CORRECTION_REPORT.md`, `B01_VALIDATION_CORRECTION_RESULTS.json`, `B01_EXP10_PROPOSED_EVALUATION_PROTOCOL.md` and this record.

The commit does not modify any commit-1 evidence file:
- the engineering report;
- `B01_RESULTS.json`, the benchmark and qualification JSON;
- manifests and model cards;
- the integration handoff.

The SHA of commit 2 is reported with the push result and verified against the remote.

The policy JSON files contain the model ID, the bundle manifest digest, the threshold, the margin and validation-only selection statistics: aggregate fractions and counts, with no unit-level data.

## 7. Protected branches (checked with `git ls-remote` before each push)

| Ref | Required value | Observed |
|---|---|---|
| `main` | `28968c9e35f5a7b7231825e94e3bf8bea0950558` | unchanged |
| `feature/veritrace-v0-foundation` | `28968c9e35f5a7b7231825e94e3bf8bea0950558` | unchanged |
| `research/veritrace-mathematics` (Package C) | `abc5b7a4b4e5594502e04742524b4d075ae79ffb` | unchanged |
