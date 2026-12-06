# B02 performance correction report (PERF-B02-01)

| | |
|---|---|
| Original research commit | `f69b1ee8d139c56c257dabc931f84555b69e5ffd` (pipeline 0.1.0, published on `research/veritrace-nlp`) |
| Corrected implementation | pipeline 0.1.1; code digest `51779d3213263f183bad27e15b84a3fdd88b049fdeea6134a24a5609b95a8582` |
| Scope | Algorithmic correction only. No model retraining, taxonomy change, rule change, threshold change, or new sealed evaluation |
| Machine-readable evidence | `B02_PERFORMANCE_CORRECTION_RESULTS.json` |

## 1. Root cause (measured)
I profiled the original (cProfile, full pipeline) on three synthetic workloads at 100k and 400k characters:
- **DENSE_REPEAT**: the original benchmark document, repeated.
- **DENSE_VARIED**: many distinct fictional names.
- **SPARSE**: neutral prose with occasional reports.

Quadrupling the input raised total time ×7.2 (DENSE_REPEAT), ×8.3 (DENSE_VARIED) and ×4.5 (SPARSE). Superlinear growth came from repeated linear scans whose cost multiplies the number of mentions, sentences, candidates or seeds:

| Operation | Original location (f69b1ee) | Original cost | Self time, 100k → 400k |
|---|---|---|---|
| Candidate overlap resolution (`_merge`) | `pipeline.py:259` | O(C·K) | 0.12 → 3.23 s (×27) |
| Per-sentence mention filtering for relation lookup | `pipeline.py:352` | O(S·M) | 0.10 → 2.45 s (×24); 0.10 → 3.34 s on DENSE_VARIED |
| Sentence association of mentions | `pipeline.py:164/166` | O(M·S) | 0.09 → 1.79 s (×20) |
| Propagation overlap check with `mentions + added` copied per occurrence | `pipeline.py:292` | O(P·(M+P)) | 0.11 → 2.02 s (×19) |
| One full-text regex scan per propagation seed | `pipeline.py:290` | O(seeds·N) | `_propagate` self 1.04 → 11.93 s (DENSE_VARIED) |
| Indicator overlap resolution | `indicators.py:349` | O(I·T) | 0.07 → 0.97 s (×15) |
| Atomic-indicator selection per sentence for the model | `pipeline.py:225` | O(S·I) | 0.07 → 1.23 s (×17) |
| Instruction-span check per mention, with the instruction scan run twice | `pipeline.py:182/199` | O(M·I) | not dominant here; quadratic in the adversarial case |
| Surface-form de-duplication | `pipeline.py:327` | O(forms) per mention | minor |

Already linear and left unchanged:
- character-to-byte offsets, from a prefix array built once per document;
- evidence span attribution and verification;
- Perceptron features and Viterbi;
- sentence segmentation, tokenisation, the gazetteer trie, rule NER and indicator regexes.

## 2. Algorithms
| Operation | Previous | New | Time | Space and index cost | Worst case |
|---|---|---|---|---|---|
| `_merge` clashes | scan all kept spans | `CoverageIndex` (byte coverage plus int32 owner per position; `bytearray.find`, jumping to the end of the owner span) | O(C log C + Σ candidate length + N) | 5(N+1) bytes; O(N) allocation; O(span) per insert | Σ candidate length (candidates are name-, indicator- or sentence-bounded) |
| Propagation overlap | scan `mentions + added` | `CoverageIndex` without owners | O(N + Σ occurrence length) | N+1 bytes | linear |
| Seed occurrence search | `re.finditer` per seed over the full text | one scan for look-behind-valid starts; 4-character prefix dictionary; verification with the seed's own pattern; leftmost non-overlapping selection | O(N + candidates × seeds per prefix) | O(seeds + candidates) | many seeds sharing one 4-character prefix degrade toward O(N·seeds) |
| `resolve_overlaps` | scan taken indicators | `CoverageIndex` | O(I log I + Σ length) | max-end + 1 bytes | linear |
| Sentence association | linear scan | `bisect` on starts. Sentences are verified sorted, disjoint and non-empty; otherwise, and for empty mentions, the original scan runs | O(M log S) | O(S) | O(M log S) |
| Relation buckets | filter all mentions per sentence | one bucketing pass that preserves order | O(M+S) | O(M) | linear |
| Model atoms | scan all indicators | `bisect` on starts and ends of verified sorted, disjoint indicators | O(S log I + atoms) | O(I) | linear |
| Instruction flag | scan per mention; two scans | `IntervalMaxIndex` (sorted starts, prefix-max of ends), cached per sentence; one scan reused | O(I log I + M) | O(I+S) | logarithmic per query |
| Surface forms | list membership | auxiliary set (internal, not emitted) | O(M) | O(forms) | linear |

**Exactness.** Every replacement returns exactly what the original predicate `a < x_end and x_start < b`, or the original scan, returns. Where a fast path relies on a precondition (sorted, disjoint, non-empty spans; in-range positions), the precondition is checked and the original algorithm runs otherwise. `CoverageIndex` treats empty or out-of-range spans as "irregular" and evaluates them with the predicate itself.

## 3. Before and after benchmark
Protocol (`scripts/bench_compare.py`):
- full pipeline with the ATT&CK gazetteer and the perceptron;
- a fresh subprocess per cell, with one warm-up;
- 5 repetitions up to 100k characters and 3 from 500k (p95 is interpolated, so with 3 repetitions it approximates the maximum);
- tracemalloc in a separate run;
- one CPython 3.12.3 process on a 4-vCPU cloud container, with no other workload running;
- the index and seed-search column is cumulative time inside the new structures, measured in a separate profiled run (cProfile overhead included);
- both implementations measured under the same protocol, from 2026-12-06T10:47:48Z to 2026-12-06T11:27:36Z.

| Workload | Chars | Orig median s | Orig p95 s | New median s | New p95 s | Speedup (median) | Peak RSS MiB orig / new | tracemalloc MB orig / new | New: index / seed-search ms | Output equivalent |
|---|---|---|---|---|---|---|---|---|---|---|
| DENSE_REPEAT | 1,000 | 0.011 | 0.012 | 0.014 | 0.015 | 0.78× | 39.4 / 39.5 | 0.1 / 0.1 | 0.1 / 0.1 | yes |
| DENSE_REPEAT | 10,000 | 0.116 | 0.117 | 0.136 | 0.173 | 0.86× | 39.3 / 39.4 | 1.3 / 1.3 | 1.1 / 0.3 | yes |
| DENSE_REPEAT | 100,000 | 1.757 | 1.823 | 1.147 | 1.339 | 1.53× | 59.8 / 59.9 | 11.8 / 12.1 | 9.4 / 2.9 | yes |
| DENSE_REPEAT | 500,000 | 22.886 | 24.226 | 5.867 | 5.869 | 3.90× | 149.8 / 149.1 | 59.1 / 60.0 | 88.7 / 25.8 | yes |
| DENSE_REPEAT | 1,000,000 | 89.915 | 94.455 | 13.183 | 13.414 | 6.82× | 249.2 / 253.1 | 118.3 / 120.1 | 161.0 / 33.9 | yes |
| DENSE_VARIED | 1,000 | 0.021 | 0.021 | 0.013 | 0.014 | 1.54× | 40.9 / 40.7 | 0.1 / 0.1 | 0.2 / 0.2 | yes |
| DENSE_VARIED | 10,000 | 0.133 | 0.138 | 0.152 | 0.170 | 0.88× | 40.9 / 40.9 | 1.4 / 1.5 | 1.4 / 8.6 | yes |
| DENSE_VARIED | 100,000 | 2.551 | 2.804 | 1.345 | 1.486 | 1.90× | 64.2 / 63.6 | 13.7 / 13.9 | 12.6 / 75.4 | yes |
| DENSE_VARIED | 500,000 | 52.849 | 55.332 | 6.409 | 6.888 | 8.25× | 157.5 / 161.4 | 64.8 / 65.6 | 59.4 / 379.5 | yes |
| DENSE_VARIED | 1,000,000 | 170.230 | 170.426 | 12.967 | 13.667 | 13.13× | 272.2 / 275.6 | 127.5 / 129.3 | 119.0 / 407.9 | yes |
| SPARSE | 1,000 | 0.011 | 0.013 | 0.010 | 0.012 | 1.04× | 39.4 / 39.5 | 0.1 / 0.1 | 0.0 / 0.0 | yes |
| SPARSE | 10,000 | 0.098 | 0.100 | 0.098 | 0.098 | 1.01× | 39.4 / 39.4 | 0.6 / 0.6 | 0.1 / 0.6 | yes |
| SPARSE | 100,000 | 1.077 | 1.119 | 1.100 | 1.256 | 0.98× | 40.8 / 40.6 | 5.0 / 5.1 | 0.8 / 6.7 | yes |
| SPARSE | 500,000 | 5.726 | 6.067 | 5.447 | 5.548 | 1.05× | 60.9 / 61.2 | 24.8 / 24.9 | 2.9 / 21.8 | yes |
| SPARSE | 1,000,000 | 13.101 | 13.623 | 10.582 | 11.370 | 1.24× | 87.7 / 88.2 | 49.5 / 49.7 | 6.0 / 45.7 | yes |

**Scaling ratios (median time):**

| Workload | Original t(1M)/t(100k) | Corrected t(1M)/t(100k) | Original t(500k)/t(100k) | Corrected t(500k)/t(100k) |
|---|---|---|---|---|
| DENSE_REPEAT | 51.2 | 11.5 | 13.0 | 5.1 |
| DENSE_VARIED | 66.7 | 9.6 | 20.7 | 4.8 |
| SPARSE | 12.2 | 9.6 | 5.3 | 5.0 |

Linear scaling would give 10 and 5. The corrected implementation is near-linear on all three workloads.

**Measured result**
- Dense 1M-character documents: 89.9 s → 13.2 s (6.8×) on DENSE_REPEAT and 170.2 s → 13.0 s (13.1×) on DENSE_VARIED.
- At 100k characters: 1.5× and 1.9×.
- SPARSE: 1.0–1.24×. SPARSE was never quadratic in practice, and its time is dominated by the linear model.
- 1k–10k characters (0.78–1.54×): within run-to-run variability. A 60-repetition re-check found medians varying about 30% between repeated runs of the same implementation, with comparable minimums. Direct profiling attributes 0.1 ms (1k) and 1.1 ms (10k) to the new index structures. No small-document regression or gain is established.

**Memory.**
- Peak RSS and tracemalloc peaks are within about 2% of the original. The added indexes cost about 5 bytes per character for `_merge` and 1 byte per character for propagation.
- At 1M characters, tracemalloc rose from 118.3 to 120.1 MB (DENSE_REPEAT) and from 127.5 to 129.3 MB (DENSE_VARIED). Peak RSS rose from 249 to 253 MiB and from 272 to 276 MiB respectively.
- The model and gazetteer account for about 40 MiB of baseline RSS.

**Comparability.** The original B02 benchmark measured DENSE_REPEAT at 1M as 82.35 s (2 repetitions in one process). This protocol measures the same implementation at 89.9 s (3 repetitions, fresh process). The historical numbers in `B02_BENCHMARK_RESULTS.json` are preserved unchanged.

## 4. Remaining worst cases (documented, not removed)
1. **Documents without sentence boundaries (output-sensitive, unchanged).**
   - `context.analyse` scans each mention's clause and sentence for cues, and every mention's assertion lists all cues in that scope. With one giant sentence, both output size and time are quadratic in both implementations.
   - Measured times, original / corrected: 3.76 / 3.70 s at 25k, 14.45 / 14.22 s at 50k, 60.37 / 59.03 s at 100k. Result digests are identical.
   - Deterministic output grows from 6,618 to 23,178 to 94,080 cue entries, and from 0.84 to 2.72 to 10.49 MB of JSON, as the input goes 12.5k → 25k → 50k.
   - Removing this cost requires a policy decision on cue scope or cue de-duplication in the output, which is out of scope here because it would change semantics. **Operational implication:** a service must cap sentence length or chunk input (for example at about 20k characters without a sentence break) until that policy is decided.
2. **Seed search** degrades toward O(N·seeds) when many propagation seeds share a 4-character prefix that occurs at many positions.
3. `CoverageIndex` allocates O(N) per document, at most about 10.5 MB for the 2 MiB input cap.
4. The statistical model and per-mention context analysis remain the dominant linear costs. In the corrected 400k DENSE_VARIED profile, the statistical path took 9.34 of 12.67 s (74%) and context analysis 1.05 s.

## 5. Semantic preservation and differential regression
`scripts/differential.py` ran the exported original (`f69b1ee`, 0.1.0) and the corrected tree (0.1.1) over the same corpus, comparing whole results.

**Configurations:** FULL, DETERMINISTIC, NO_RESOURCES, and the ATT&CK experiment's KNOWN_ENTITY and HELD_OUT_SOFTWARE pipelines.

**Result:** **1966 / 1966 records identical, 0 differences.**

| Category | Records identical |
|---|---|
| HANDCRAFTED | 54 / 54 |
| INVALID_OR_UNSUPPORTED | 21 / 21 |
| SHORT_SYNTHETIC | 900 / 900 |
| UNICODE_MULTIBYTE | 360 / 360 |
| BYTES_INPUT | 120 / 120 |
| LARGE_DENSE_REPEAT | 9 / 9 |
| LARGE_DENSE_VARIED | 9 / 9 |
| LARGE_SPARSE | 9 / 9 |
| LARGE_GIANT_SENTENCE | 6 / 6 |
| ATTACK_DEV | 208 / 208 |
| ATTACK_TEST | 270 / 270 |

**Compared on every record:**
- the SHA-256 of the canonical JSON of the full result: offsets, byte offsets, text, normalized values, types, order, relations, evidence, context, confidence, reasons, rejected candidates, document metadata and status;
- status reasons;
- exceptions;
- components and configuration;
- result size;
- the SHA-256 of the prototype STIX bundle.

**Excluded, and declared non-semantic:**
- `job.elapsedSeconds`: wall-clock time;
- `job.pipelineVersion`: 0.1.0 → 0.1.1, deliberately bumped so outputs identify the implementation;
- `job.recipeDigest`: a SHA-256 over components, configuration and version. Components and configuration were compared in full and are identical.

**ATT&CK records.** The ATT&CK items are MITRE-licensed and processing rights are established. They are labelled **HISTORICAL_REGRESSION_CHECK**: identical outputs imply the published ATT&CK DEV and TEST metrics are unchanged. This is **not** a new sealed evaluation, and no metric was recomputed or replaced.

**CyNER.** CyNER text was **not** processed (SD-B02-01), so the CyNER test was not replayed. The corrected code digest differs from the freeze digest, and `open_sealed` refuses to reopen the original freezes.

**Golden fixture.** `tests/fixtures/golden_v0_1_0.json` holds 216 normalized result digests generated by the original implementation on data-free configurations. The corrected implementation reproduces all of them in the test suite.

## 6. Surviving mutant M14
- **Mutation** (`relations.py`): `if not left or not right: continue` → `if not left and not right: continue`.
- **Reachable difference:** only when exactly one of `left` / `right` is empty.
  - **`left` empty:** `li` is `None`, because it is searched over `reversed(left)`. The DURING_CAMPAIGN fallback also iterates `left` and yields `None`, so the loop `continue`s.
  - **`right` empty, `left` not:** `ri` is `None`, so whatever `li` becomes, the guard `if ri is None or …: continue` fires before any `emit` or `seen` update.
  - Everything evaluated in between is side-effect free (local variables, regex searches, generators over valid indices) and cannot raise.
- **Conclusion: EQUIVALENT for all inputs, by proof.** No counterexample can exist. The original guard is only a short-circuit.
- The earlier 30,000-layout probe is retained as empirical support.
- The mutant stays in the denominator. Four boundary tests were added to document the behaviour.

## 7. Tests and mutation
**Tests:**
- 134 original tests, unmodified.
- 278 added cases (parametrized) in `tests/test_performance_correction.py`:
  - brute-force oracles for the interval indexes;
  - verbatim original algorithms as oracles for `_merge`, propagation and `resolve_overlaps`;
  - a Hypothesis property test against per-seed `re.finditer`;
  - a linear-scan oracle for sentence lookup;
  - the golden fixture;
  - M14 boundary tests;
  - a scaling test that the original fails (ratio 10.9) and the correction passes (5.1), with bound 8.
- **412 passed, 0 skipped**, on CPython 3.12.3 and 3.13.18.

**Coverage** (3.12 and 3.13): statements 1666/1756 (94.87%), branches 660/748 (88.24%). `intervals.py` is 100% / 100%. The uncovered new lines are the exact fallbacks for unsorted or overlapping inputs, which the pipeline's own outputs cannot produce, and the path for seeds shorter than 4 characters.

**Mutation:**
- **Original 22:** 21 killed; M14 survived and is proven equivalent.
- M08 was retargeted to the new form of the same rule, `if index.overlaps(...)`, and is still killed.
- **Added M23–M26** (coverage bound, finditer non-overlap, sentence bisect, atom bisect): 4/4 killed.
- **All 26:** 25 killed, 1 equivalent.

## 8. Preserved scientific state
- **Model:** perceptron `d74e014d…` not retrained. Its digest is checked at load, and mutant M20 is killed.
- **Unchanged:** the taxonomy, rules, negation semantics, thresholds and calibration.
- **Historical evidence unchanged:**
  - all historical results in `B02_RESULTS.json`, `B02_BENCHMARK_RESULTS.json`, the engineering report, the model card and the reproducibility evidence;
  - the original freeze code digest `64b9bba9…` and the opening logs, untouched.
- **Open obligations still in place:**
  - CyNER sentence-level leakage (9 repeated test sentences, no document boundaries) and the deduplicated result;
  - low recall on unseen names (0.381) and on held-out software relations (0.081);
  - mixed micro-F1 / macro-F1;
  - 50 synthetic negation-scope disagreements;
  - decisions B02-PD-01..08 and disagreements SD-B02-01 and SD-B02-02;
  - no CEIB corpus; NVD existence verification and transformer comparators blocked; independent evaluator pending.

## 9. Remaining integration obligations
- A service wrapper must bound sentence length or chunk input because of §4.1, and should keep the 2 MiB input cap.
- The open decisions in `B02_INTEGRATION_HANDOFF.md` are unchanged. A possible new decision, **cue scope and de-duplication in assertion output**, is raised for P30 as a proposal only; it was not adopted.
- P30, EXP-11 and independent black-box validation remain incomplete.

## Appendix A: exact source diff (f69b1ee → corrective commit, `src/`)
New files (full content in the corrective commit):
- `src/veritrace_b02/intervals.py`
- `scripts/workloads.py`, `scripts/differential.py`, `scripts/make_golden.py`, `scripts/bench_compare.py`
- `tests/test_performance_correction.py`, `tests/fixtures/golden_v0_1_0.json`

```diff
diff --git a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/__init__.py b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/__init__.py
index 5e577a5..6bba222 100644
--- a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/__init__.py
+++ b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/__init__.py
@@ -1,5 +1,5 @@
 """VERITRACE CLAUDE.B02 cybersecurity NLP research reference (P30 / M19 prototype, not production)."""
 
-__version__ = "0.1.0"
+__version__ = "0.1.1"
 PIPELINE_ID = "veritrace.b02.nlp"
 RESULT_SCHEMA = "veritrace.b02.nlp_result.v1"
diff --git a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/indicators.py b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/indicators.py
index 234ba89..e42c900 100644
--- a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/indicators.py
+++ b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/indicators.py
@@ -18,6 +18,8 @@ from dataclasses import dataclass, field
 from functools import lru_cache
 from pathlib import Path
 
+from .intervals import CoverageIndex
+
 RULESET_ID = "veritrace.b02.indicators"
 RULESET_VERSION = "1.0.0"
 
@@ -345,10 +347,14 @@ def resolve_overlaps(cands: list[Indicator]) -> tuple[list[Indicator], list[Indi
     live = [c for c in cands if c.state != "REJECTED"]
     live.sort(key=lambda c: (-(c.end - c.start), _PRIORITY.get(c.type, 9), c.start))
     taken: list[Indicator] = []
+    # Equivalent to testing c against every span in ``taken`` with the half-open overlap predicate
+    # (see intervals.CoverageIndex); O(length of c) instead of O(len(taken)).
+    index = CoverageIndex(max((c.end for c in live), default=0))
     for c in live:
-        if any(c.start < t.end and t.start < c.end for t in taken):
+        if index.overlaps(c.start, c.end):
             continue
         taken.append(c)
+        index.add(c.start, c.end)
     taken.sort(key=lambda c: (c.start, c.end))
     rejected.sort(key=lambda c: (c.start, c.end))
     return taken, rejected
diff --git a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/mutation.py b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/mutation.py
index b5514f4..68c9f18 100644
--- a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/mutation.py
+++ b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/mutation.py
@@ -26,7 +26,7 @@ MUTANTS = [
     ("M05", "indicators.py", 'HASH_TYPES = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}', 'HASH_TYPES = {32: "MD5", 40: "SHA256", 64: "SHA1", 128: "SHA512"}', "hash length->type map", "tests/test_indicators.py"),
     ("M06", "indicators.py", 'if tld not in icann_tlds():', 'if False:', "TLD validation disabled", "tests/test_indicators.py"),
     ("M07", "indicators.py", 'out = re.sub(r"(?i)\\[\\s\\.\\s\\]|\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\[dot\\]|\\(dot\\)", ".", s)', 'out = s', "refang disabled", "tests/test_indicators.py"),
-    ("M08", "indicators.py", 'if any(c.start < t.end and t.start < c.end for t in taken):', 'if False:', "overlap resolution disabled", "tests/test_indicators.py"),
+    ("M08", "indicators.py", 'if index.overlaps(c.start, c.end):', 'if False:', "overlap resolution disabled", "tests/test_indicators.py"),
     ("M09", "document.py", "return 1 if o < 0x80 else 2 if o < 0x800 else 3 if o < 0x10000 else 4", "return 1 if o < 0x80 else 2 if o < 0x800 else 3", "UTF-8 width of astral chars", "tests/test_document.py tests/test_pipeline.py"),
     ("M10", "context.py", 'a.polarity = "NEGATED" if neg else "AFFIRMED"', 'a.polarity = "AFFIRMED"', "negation ignored", "tests/test_context.py tests/test_pipeline.py"),
     ("M11", "context.py", "        if m.end() <= pos_start:\n            left = m.end()", "        if False:\n            left = m.end()", "negation scope crosses clause break", "tests/test_context.py"),
@@ -41,7 +41,13 @@ MUTANTS = [
     ("M20", "perceptron.py", '        if digest != expected_sha256:', '        if False:', "model digest check removed", "tests/test_metrics_and_model.py"),
     ("M21", "entities.py", '            if len(uniq) > 1:\n                reasons.append("MULTIPLE_KB_CANDIDATES")', '            if False:\n                reasons.append("MULTIPLE_KB_CANDIDATES")', "ambiguity not flagged", "tests/test_entities.py tests/test_pipeline.py"),
     ("M22", "stix_export.py", 'elif st not in ("ASSERTED", "REPORTED"):', 'elif False:', "negated relations exported to STIX", "tests/test_pipeline.py"),
+    # PERF-B02-01 correction (added after the original 22; reported separately)
+    ("M23", "intervals.py", "if self.cov.find(1, a, b) != -1:", "if self.cov.find(1, a, b - 1) != -1:", "coverage query misses last position", "tests/test_performance_correction.py tests/test_pipeline.py"),
+    ("M24", "pipeline.py", "if a >= last_end:", "if True:", "seed occurrences may overlap (finditer semantics lost)", "tests/test_performance_correction.py tests/test_pipeline.py"),
+    ("M25", "pipeline.py", "k = bisect_right(sent_starts, start) - 1\n        if k >= 0 and end <= sent_index[k][1]:", "k = bisect_left(sent_starts, start) - 1\n        if k >= 0 and end <= sent_index[k][1]:", "sentence lookup off by one at sentence start", "tests/test_performance_correction.py tests/test_pipeline.py"),
+    ("M26", "pipeline.py", "lo, hi = bisect_left(starts, s), bisect_right(ends, e)", "lo, hi = bisect_left(starts, s), bisect_left(ends, e)", "indicator atoms ending at sentence end dropped", "tests/test_performance_correction.py tests/test_pipeline.py"),
 ]
+ORIGINAL_MUTANTS = 22
 
 
 def run(python: str) -> list[dict]:
@@ -76,8 +82,13 @@ def main(argv=None):
     res = run(a.python)
     killed = sum(r["outcome"] == "KILLED" for r in res)
     applicable = sum(r["outcome"] != "NOT_APPLICABLE" for r in res)
+    orig = res[:ORIGINAL_MUTANTS]
     summary = {"mutants": len(res), "applicable": applicable, "killed": killed,
-               "survived": [r["id"] for r in res if r["outcome"] == "SURVIVED"], "results": res}
+               "survived": [r["id"] for r in res if r["outcome"] == "SURVIVED"],
+               "original22": {"applicable": sum(r["outcome"] != "NOT_APPLICABLE" for r in orig),
+                              "killed": sum(r["outcome"] == "KILLED" for r in orig),
+                              "survived": [r["id"] for r in orig if r["outcome"] == "SURVIVED"]},
+               "results": res}
     a.out.parent.mkdir(parents=True, exist_ok=True)
     a.out.write_text(json.dumps(summary, indent=1))
     print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
diff --git a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/pipeline.py b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/pipeline.py
index 0a4be10..8c5f106 100644
--- a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/pipeline.py
+++ b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/pipeline.py
@@ -14,6 +14,7 @@ import hashlib
 import json
 import re
 import time
+from bisect import bisect_left, bisect_right
 from dataclasses import dataclass
 from pathlib import Path
 
@@ -22,6 +23,7 @@ from .context import CONTEXT_ID, CONTEXT_VERSION, analyse, instruction_like_span
 from .document import DEFAULT_MAX_BYTES, Document, DocumentRejected, load_document, sentence_spans, token_spans
 from .entities import GAZETTEER_ID, GAZETTEER_VERSION, RULE_NER_ID, RULE_NER_VERSION, EntityMention, GazetteerNER, RuleNER
 from .indicators import RULESET_ID, RULESET_VERSION, extract_indicators
+from .intervals import CoverageIndex, IntervalMaxIndex, sorted_disjoint_nonempty
 from .perceptron import MODEL_ID, Perceptron, bio_to_spans, token_features
 from .relations import RELATIONS_ID, RELATIONS_VERSION, extract_relations
 
@@ -145,11 +147,14 @@ class NLPPipeline:
         elif c.use_gazetteer:
             status_reasons.append("DICTIONARY_UNAVAILABLE_DETERMINISTIC_FALLBACK")
         if c.use_statistical and self.model:
+            ind_spans = [(i.start, i.end) for i in indicators]
+            ind_index = (([a for a, _ in ind_spans], [b for _, b in ind_spans])
+                         if sorted_disjoint_nonempty(ind_spans) else None)
             for s in sents:
                 if s.end - s.start > MAX_SENTENCE_CHARS_FOR_MODEL:
                     status_reasons.append("SENTENCE_TOO_LONG_FOR_MODEL_SKIPPED")
                     continue
-                for m in self._statistical(text, s.start, s.end, indicators):
+                for m in self._statistical(text, s.start, s.end, indicators, ind_index):
                     cands.append((2, self._ent(m)))
         elif c.use_statistical:
             status_reasons.append("STATISTICAL_MODEL_UNAVAILABLE_DETERMINISTIC_FALLBACK")
@@ -157,13 +162,14 @@ class NLPPipeline:
             for m in self.rules.find(text):
                 cands.append((3, self._ent(m)))
 
-        mentions = self._merge(cands)
+        mentions = self._merge(cands, len(text))
         mentions = self._propagate(text, mentions)
         sent_index = [(s.start, s.end) for s in sents]
+        sent_starts = [a for a, _ in sent_index] if sorted_disjoint_nonempty(sent_index) else None
         for m in mentions:
-            si = next((k for k, (a, b) in enumerate(sent_index) if a <= m["start"] and m["end"] <= b), None)
+            si = self._sentence_of(sent_index, sent_starts, m["start"], m["end"])
             if si is None:  # mention crosses a sentence boundary: attach to the containing span
-                si = next(k for k, (a, b) in enumerate(sent_index) if a <= m["start"] < b)
+                si = self._sentence_containing_start(sent_index, sent_starts, m["start"])
                 m.setdefault("flags", []).append("CROSSES_SENTENCE_BOUNDARY")
             m["sentenceIndex"] = si
             sb = sent_index[si]
@@ -177,9 +183,14 @@ class NLPPipeline:
                              "charEnd": m["end"], "byteStart": bs, "byteEnd": be}
             m["mentionId"] = "mention--" + _h(doc.sha256, m["start"], m["end"], m["type"], m["methodId"])[:32]
         instr = instruction_like_spans(text)
+        instr_index = IntervalMaxIndex([(i["start"], i["end"]) for i in instr])
+        instr_sentence: dict[int, bool] = {}
         for m in mentions:
-            a, b = sent_index[m["sentenceIndex"]]
-            if any(i["start"] < b and a < i["end"] for i in instr):
+            si = m["sentenceIndex"]
+            if si not in instr_sentence:
+                a, b = sent_index[si]
+                instr_sentence[si] = instr_index.overlaps(a, b)
+            if instr_sentence[si]:
                 m["assertion"]["reasons"].append("IN_SENTENCE_WITH_INSTRUCTION_LIKE_TEXT")
         entities = self._resolve(mentions)
         relations = self._relations(doc, sent_index, mentions)
@@ -196,7 +207,7 @@ class NLPPipeline:
         if not mentions:
             status_reasons.append("NO_SUPPORTED_ENTITIES_FOUND")
         return {"status": status, "statusReasons": sorted(set(status_reasons)),
-                "document": self._doc_meta(doc, source_ref, instruction_like_spans(text)),
+                "document": self._doc_meta(doc, source_ref, instr),
                 "sentences": [{"index": k, "start": a, "end": b} for k, (a, b) in enumerate(sent_index)],
                 "mentions": mentions, "entities": entities, "relations": relations,
                 "documentReferences": doc_refs,
@@ -221,8 +232,37 @@ class NLPPipeline:
                                "MULTIPLE_KB_CANDIDATES" in m.reasons else "CANDIDATE", "reasons": m.reasons},
                 "kbCandidates": m.kb_candidates}
 
-    def _statistical(self, text: str, s: int, e: int, indicators) -> list[EntityMention]:
-        atoms = [(i.start, i.end) for i in indicators if s <= i.start and i.end <= e]
+    @staticmethod
+    def _sentence_of(sent_index, sent_starts, start: int, end: int):
+        """First sentence k with a <= start and end <= b (None if none)."""
+        if sent_starts is None or start >= end:
+            return next((k for k, (a, b) in enumerate(sent_index) if a <= start and end <= b), None)
+        # Sorted, disjoint, non-empty sentences: only the last sentence starting at or before ``start`` can
+        # contain it.
+        k = bisect_right(sent_starts, start) - 1
+        if k >= 0 and end <= sent_index[k][1]:
+            return k
+        return None
+
+    @staticmethod
+    def _sentence_containing_start(sent_index, sent_starts, start: int) -> int:
+        """First sentence k with a <= start < b; raises StopIteration like the original scan if none."""
+        if sent_starts is None:
+            return next(k for k, (a, b) in enumerate(sent_index) if a <= start < b)
+        k = bisect_right(sent_starts, start) - 1
+        if k >= 0 and start < sent_index[k][1]:
+            return k
+        raise StopIteration
+
+    def _statistical(self, text: str, s: int, e: int, indicators, ind_index=None) -> list[EntityMention]:
+        if ind_index is None:
+            atoms = [(i.start, i.end) for i in indicators if s <= i.start and i.end <= e]
+        else:
+            # Sorted, disjoint, non-empty indicators: starts and ends both increase, so the contained ones
+            # form one contiguous run beginning at the first start >= s and ending at the last end <= e.
+            starts, ends = ind_index
+            lo, hi = bisect_left(starts, s), bisect_right(ends, e)
+            atoms = [(starts[k], ends[k]) for k in range(lo, hi)]
         toks = token_spans(text, s, e, atoms)
         words = [text[t.start:t.end] for t in toks]
         if not words:
@@ -252,14 +292,18 @@ class NLPPipeline:
         return out
 
     @staticmethod
-    def _merge(cands: list[tuple[int, dict]]) -> list[dict]:
+    def _merge(cands: list[tuple[int, dict]], length: int) -> list[dict]:
         cands.sort(key=lambda pc: (pc[0], -(pc[1]["end"] - pc[1]["start"]), pc[1]["start"]))
         kept: list[dict] = []
+        # Kept spans are pairwise disjoint (a candidate is kept only when it clashes with nothing), so a
+        # coverage index returns the same clash set, in the same kept order, as scanning ``kept``.
+        index = CoverageIndex(length, track_owners=True)
         for prec, m in cands:
-            clash = [k for k in kept if m["start"] < k["end"] and k["start"] < m["end"]]
+            clash = [kept[i] for i in index.overlapping(m["start"], m["end"])]
             if not clash:
                 m["alternatives"] = []
                 kept.append(m)
+                index.add(m["start"], m["end"])
                 continue
             for k in clash:
                 if (k["start"], k["end"], k["type"]) != (m["start"], m["end"], m["type"]) or k["method"] != m["method"]:
@@ -286,11 +330,19 @@ class NLPPipeline:
                     and len(m["surface"]) >= 4 and any(ch.isupper() for ch in m["surface"]):
                 seeds.setdefault(m["surface"], m)
         added = []
+        if not seeds:
+            return sorted(mentions, key=lambda m: (m["start"], m["end"]))
+        # Overlap with existing or already-added mentions; coverage gives the same answer as scanning
+        # ``mentions + added`` (see intervals.CoverageIndex).
+        index = CoverageIndex(len(text))
+        for x in mentions:
+            index.add(x["start"], x["end"])
+        occurrences = seed_occurrences(text, list(seeds))
         for surf, seed in seeds.items():
-            for mm in re.finditer(r"(?<![\w-])" + re.escape(surf) + r"(?![\w-])", text):
-                a, b = mm.span()
-                if any(a < x["end"] and x["start"] < b for x in mentions + added):
+            for a, b in occurrences[surf]:
+                if index.overlaps(a, b):
                     continue
+                index.add(a, b)
                 added.append({"type": seed["type"], "start": a, "end": b, "surface": surf,
                               "method": "DOCUMENT_PROPAGATION", "methodId": seed["methodId"] + "+propagation",
                               "confidence": round(seed["confidence"] * 0.8, 4),
@@ -322,9 +374,10 @@ class NLPPipeline:
             g = groups.setdefault(key, {"type": m["type"], "normalizedValue": m["normalizedValue"],
                                         "resolution": resolution, "knowledgeBaseRef": kb,
                                         "candidates": cands, "mentionIds": [], "surfaceForms": [],
-                                        "statuses": set(), "dispositions": set()})
+                                        "statuses": set(), "dispositions": set(), "surfaceSet": set()})
             g["mentionIds"].append(m["mentionId"])
-            if m["surface"] not in g["surfaceForms"]:
+            if m["surface"] not in g["surfaceSet"]:
+                g["surfaceSet"].add(m["surface"])
                 g["surfaceForms"].append(m["surface"])
             g["statuses"].add(m["assertion"]["polarity"])
             g["dispositions"].add(m["assertion"]["disposition"])
@@ -348,8 +401,11 @@ class NLPPipeline:
 
     def _relations(self, doc: Document, sent_index, mentions: list[dict]) -> list[dict]:
         out = []
+        by_sentence: dict[int, list[dict]] = {}
+        for m in mentions:  # one pass; each bucket keeps the order of ``mentions``
+            by_sentence.setdefault(m["sentenceIndex"], []).append(m)
         for si, (a, b) in enumerate(sent_index):
-            ms = [m for m in mentions if m["sentenceIndex"] == si]
+            ms = by_sentence.get(si, [])
             for r in extract_relations(doc.text, (a, b), ms):
                 subj, obj = ms[r.subject], ms[r.object]
                 trig = analyse(doc.text, (a, b), r.trigger[0], r.trigger[1])
@@ -378,6 +434,54 @@ class NLPPipeline:
         return out
 
 
+def _seed_pattern(surf: str) -> re.Pattern:
+    return re.compile(r"(?<![\w-])" + re.escape(surf) + r"(?![\w-])")
+
+
+def seed_occurrences_reference(text: str, surfaces: list[str]) -> dict[str, list[tuple[int, int]]]:
+    """Original algorithm (one full-text ``re.finditer`` per surface), kept as the test oracle."""
+    return {surf: [m.span() for m in _seed_pattern(surf).finditer(text)] for surf in surfaces}
+
+
+def seed_occurrences(text: str, surfaces: list[str]) -> dict[str, list[tuple[int, int]]]:
+    """For each surface, the spans ``re.finditer`` of its seed pattern yields, computed in one text scan.
+
+    Every match starts at a position that satisfies the pattern's look-behind and begins with the surface's
+    first four characters (surfaces are at least four characters long; shorter ones use the reference scan).
+    Those positions are enumerated once. Each candidate is checked with the surface's own compiled pattern,
+    and the leftmost non-overlapping selection that ``finditer`` makes for a fixed-length pattern is then
+    applied. Cost O(N + candidates x surfaces sharing a 4-character prefix) instead of O(N x surfaces).
+    """
+    out: dict[str, list[tuple[int, int]]] = {}
+    short = [s for s in surfaces if len(s) < 4]
+    if short:
+        out.update(seed_occurrences_reference(text, short))
+    long_ = [s for s in surfaces if len(s) >= 4]
+    if not long_:
+        return out
+    by_prefix: dict[str, list[str]] = {}
+    for surf in long_:
+        by_prefix.setdefault(surf[:4], []).append(surf)
+    patterns = {surf: _seed_pattern(surf) for surf in long_}
+    firsts = "".join(sorted({re.escape(surf[0]) for surf in long_}))
+    starts = re.compile(r"(?<![\w-])(?=[" + firsts + r"])")
+    found: dict[str, list[tuple[int, int]]] = {surf: [] for surf in long_}
+    for m in starts.finditer(text):
+        p = m.start()
+        for surf in by_prefix.get(text[p:p + 4], ()):
+            mm = patterns[surf].match(text, p)
+            if mm is not None:
+                found[surf].append(mm.span())
+    for surf in long_:
+        spans, last_end = [], -1
+        for a, b in found[surf]:  # positions ascending; keep leftmost non-overlapping, like finditer
+            if a >= last_end:
+                spans.append((a, b))
+                last_end = b
+        out[surf] = spans
+    return out
+
+
 def result_digest(result: dict) -> str:
     r = dict(result)
     r["job"] = {k: v for k, v in r["job"].items() if k != "elapsedSeconds"}
diff --git a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/sealing.py b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/sealing.py
index 4b2cb8c..c3fbcd1 100644
--- a/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/sealing.py
+++ b/prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/sealing.py
@@ -16,7 +16,7 @@ SRC = Path(__file__).parent
 # Files whose behaviour determines extraction or scoring. Reporting/CLI/benchmark code is excluded so that
 # fixes there do not invalidate a freeze; any change to these files does.
 FROZEN_FILES = ["__init__.py", "document.py", "indicators.py", "entities.py", "perceptron.py", "context.py",
-                "relations.py", "pipeline.py", "corpora.py", "metrics.py", "resources/icann_tlds.json"]
+                "relations.py", "pipeline.py", "intervals.py", "corpora.py", "metrics.py", "resources/icann_tlds.json"]
 
 
 def code_digest() -> str:
```
