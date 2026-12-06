# VERITRACE CLAUDE.B02: cybersecurity NLP research reference

This is a standalone research prototype for **P30 / M19** (CAP-19-01, CAP-19-02, interface IF-25). It
prepares the NLP part of **EXP-11**. It is **not** a production component. It does not complete P30,
EXP-11, BB-09/13/15 or any release gate. It has no API, database, authentication, Registry, BCBCTI or
chain access. Outputs are textual assertions attributed to a source document. They are not verified facts
or maliciousness verdicts, and they have no authority over cryptographic verification or trust decisions.

Results, decisions and limitations are recorded in `docs/cloud/package-b/b02/`.

## What it does

| Stage | Module | Method label |
|---|---|---|
| Bounded intake: strict UTF-8, size, binary and control checks, warnings for BIDI/zero-width/BOM/non-NFC text, SHA-256 of the unmodified bytes, exact char↔byte offsets | `document.py` | — |
| Sentence and token segmentation over the original text | `document.py` | deterministic |
| IPv4, IPv6, domain, URL, email, MD5, SHA-1, SHA-256, SHA-512, CVE, CWE, ATT&CK technique and tactic IDs. Handles defanged forms, IDNA, the pinned ICANN TLD list, filename and reverse-DNS ambiguity, and overlap resolution | `indicators.py` | `DETERMINISTIC_VALIDATED_RULE` |
| Dictionary NER against pinned ATT&CK Enterprise 20.1 names and aliases. Ambiguous aliases keep every candidate | `entities.py` | `DICTIONARY` |
| Heuristic NER for unfamiliar names ("the X backdoor", "threat actor X", APT/UNC/FIN IDs) | `entities.py` | `RULE` |
| Trained sequence labeller: averaged structured perceptron with BIO-constrained Viterbi, trained on CyNER | `perceptron.py` | `STATISTICAL` |
| Re-tagging of further exact occurrences of rule- or model-found names | `pipeline.py` | `DOCUMENT_PROPAGATION` |
| Negation, hypothesis, uncertainty, third-party attribution, quotation, history and claimed disposition, each with reason codes and cue spans | `context.py` | deterministic |
| Explicit-predicate relations: uses, exploits, communicates-with, drops, variant-of, attributed-to, targets, and uncertain related-to. Co-occurrence alone never creates a relation | `relations.py` | `PATTERN_RULE` |
| Normalization, KB resolution, ambiguity, contradiction flags and deterministic identifiers | `pipeline.py` | — |
| Prototype STIX 2.1-shaped export: SCO IDs per §2.9, no `indicator` SDOs, only asserted or reported explicit relations | `stix_export.py` | prototype only |

Regular expressions and dictionaries are not described as trained models. The only trained component is
the perceptron. The runtime needs only the Python standard library. Model and gazetteer artifacts are
JSON, and their digests are verified before parsing.

## Layout

| Path | Purpose |
|---|---|
| `src/veritrace_b02/sources.py`, `acquire.py` | Commit-pinned URLs and SHA-256 values. Enforces the aggregate 2 GiB Package B budget with an acquisition ledger. |
| `build_resources.py` | Builds `resources/icann_tlds.json` (tracked) and `data/derived/attack_gazetteer.json` (untracked). |
| `corpora.py` | CyNER CoNLL loader (orphan-tag repair, text reconstruction) and the ATT&CK relation corpus, with a group-level DEV/TEST split. |
| `metrics.py`, `sealing.py` | Metrics written from their definitions, bootstrap CIs, and freeze-then-open-once sealing. |
| `experiment_cyner.py`, `experiment_attack.py`, `synthetic_eval.py` | Real and SYNTHETIC evaluations. |
| `bench.py`, `mutation.py` | Performance measurement and targeted mutation checks. |
| `__main__.py` | Offline CLI (`extract`, `validate`, `demo`). |
| `tests/` | Unit, property-based (Hypothesis), oracle and regression tests. |

`data/`, `artifacts/`, `runs/` and `.venv*/` are excluded by `.gitignore`. Raw corpora, the derived
gazetteer, the trained model and run outputs are never tracked.

## Reproduce

Requirements: Linux with Python 3.12 (3.13 is also verified), `uv`, network access to
`raw.githubusercontent.com` and `files.pythonhosted.org` for the pinned sources, and about 100 MB of disk.

```bash
cd prototypes/artificial-intelligence/b02-nlp
```

```bash
uv venv --python 3.12 .venv3.12 && VIRTUAL_ENV=.venv3.12 uv pip install --require-hashes -r requirements-dev.lock
```

```bash
.venv3.12/bin/python -m pytest -q
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.acquire --data-dir data
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.build_resources --data-dir data
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.experiment_cyner develop
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.experiment_attack dev
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.experiment_attack freeze
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.experiment_cyner test
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.experiment_attack test
```

The `test` phases open the sealed partitions. They refuse to run unless a freeze record exists and the
frozen source files are unchanged. A second opening must pass `--reproduction` and is logged as such.

Run the standalone demonstration (SYNTHETIC input) and an extraction:

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02 demo --model-sha256 "$(python3 -c 'import json;print(json.load(open("runs/cyner/model_manifest.json"))["sha256"])')" --stix-created 2026-12-06T00:00:00Z --out runs/demo_result.json
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02 extract report.txt --model-sha256 <sha256> --out result.json
```

Without the model or gazetteer, the pipeline still runs. It returns `PARTIAL` with the reasons
`STATISTICAL_MODEL_UNAVAILABLE_DETERMINISTIC_FALLBACK` / `DICTIONARY_UNAVAILABLE_DETERMINISTIC_FALLBACK`.

Coverage, mutation checks and benchmarks:

```bash
.venv3.12/bin/python -m coverage run -m pytest -q && .venv3.12/bin/python -m coverage report
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.mutation --python .venv3.12/bin/python
```

```bash
PYTHONPATH=src .venv3.12/bin/python -m veritrace_b02.bench --reps 5
```

### Performance correction (PERF-B02-01, v0.1.1)

The v0.1.1 correction replaces quadratic overlap, sentence and seed scans with linear or `O(n log n)`
indexes (`src/veritrace_b02/intervals.py`, `bisect`, single-pass seed scan). Extraction semantics are
unchanged. The model is unchanged and was not retrained. See
`docs/cloud/package-b/b02/B02_PERFORMANCE_CORRECTION_REPORT.md`. Benchmark workloads in `scripts/workloads.py` are
synthetic. To compare against the original v0.1.0 source tree (`<orig_src>`):

```bash
.venv3.12/bin/python scripts/differential.py run --impl <orig_src> --out /tmp/orig.jsonl
```

```bash
.venv3.12/bin/python scripts/differential.py run --impl src --out /tmp/new.jsonl
```

```bash
.venv3.12/bin/python scripts/differential.py compare /tmp/orig.jsonl /tmp/new.jsonl --out /tmp/diff_report.json
```

```bash
.venv3.12/bin/python scripts/bench_compare.py --ref <orig_src> --new src --out /tmp/bench.json
```

## Security notes

* Input text is data. Instruction-like passages are located and reported (`instructionLikeText`) and are
  never followed. Extraction performs no network access, DNS resolution, URL retrieval or execution
  (tested with sockets and subprocess disabled).
* Extracted MD5/SHA-1 values are CTI observables (`CTI_OBSERVABLE_NOT_INTEGRITY_PROOF`). They are never
  used for VERITRACE evidence integrity, which uses SHA-256 of the original bytes.
* CVE and CWE identifiers are `TEXTUAL_REFERENCE_ONLY`. No severity, CVSS, exploitability or description
  is produced.
* Model artifacts are JSON only. The SHA-256 is checked against the manifest before parsing, and the
  label and weight structure is validated. No pickle or other executable format is used.
