# D01 integration handoff

**Status:** the harness is ready to receive real targets. Every formal experiment is blocked until the prerequisites below are met. D01 changes nothing outside `prototypes/validation/scientific/` and `docs/cloud/package-d/d01/`. All D01 changes are uncommitted and await publication authorization.

## 1. How a real target plugs in

Each experiment scores a **target**. A target is a callable in an isolated worker, or an external command, that reads one case input as JSON and returns one output as JSON. The interface is in `src/veritrace_d01/adapters.py`:

| Adapter | Use |
|---|---|
| `SubprocessCallableAdapter("module:function")` | In-process product code. It runs in a bounded worker subprocess. |
| `CommandAdapter([...])` | A product CLI or service client. Inputs arrive as JSON lines on stdin, and each output is one JSON line. The environment is stripped. A missing executable gives `BLOCKED`. |
| `SubprocessCallableAdapter` over `engines/package_c.py` | Published Package C engines at a pinned commit, extracted read-only (`raw_verify`, `jcs_digest`, `merkle_inclusion`, `ed25519_manifest`) |
| `UnavailableAdapter` | The current product targets. Each is recorded with its reason. |

Each experiment's case input and output schema is the one its reference SUT uses (`experiments/expNN.py:reference_sut`). A product adapter must map product I/O onto that schema without reading expected answers. The answer-field guard rejects inputs that carry answer-bearing fields.

## 2. Prerequisites per experiment

| Experiment | Product target needed | Data needed | Other prerequisites |
|---|---|---|---|
| EXP-01, 02, 03, 04 | Integrated VERITRACE verifier (M07/M08/M12/M22) or the Package A browser verifier | CEIB (DS09) qualified | EXP-02: genuine Registry `getChecksum` read (read-only), and an owner decision on OD-JCS-1. EXP-04: product Merkle width policy (OD-MERKLE-2). |
| EXP-05 | Missing-evidence detector (M05/M06/M14) | CEIB (DS09); DS04 registered for EXP-05 | Approved latency budget; adaptive grace parameters |
| EXP-06 | **Genuine Compellio Registry** under P04 rules (one TAR at a time) | Genuine P04 fixtures | P04 authorization (P09 keeps its canonical P04 prerequisite). The mock must be replaced, not extended. |
| EXP-07 | Provenance service (M10/M11) | CEIB (DS09) | Flat-ledger comparator implementation (OD-PROV-1); an independent re-implementation of the shared classification code |
| EXP-08 | SOC/SIEM pipeline (M13–M15) | CEIB (DS09) plus authorized LANL/CIC (datasets registered for EXP-08: DS01–DS05, DS07, DS08; licence recorded) | Approved rule catalog and thresholds (OD-SOC-1..3) |
| EXP-09 | CTI service (M16/M17/M21) with **genuine BCBCTI** | CEIB (DS09) plus ATT&CK data (DS06 is registered for EXP-09; licence recorded) | Relevance-judgment protocol (OD-CTI-1..3) |
| EXP-10 | ML scoring service (M18/M21) | Gated Loghub/LANL/CEIB intake; a **new, unopened** holdout | Preregistered primary metric, ECE bins, abstention policy (OD-ML-1..2). Do not use or re-tune against any opened B01/B02/B03 holdout. |
| EXP-11 | NLP extractor (M19), retriever, LLM/RAG answerer (M20/M23), as three separate targets | CEIB annotated reports with human annotation | OD-NLP-1, OD-RAG-1..2; injection corpus with reserved canaries |
| EXP-12 | Batching/anchoring service (M07/M12/M24) | Approved service observations | Genuine Registry latency profile; deadline values (OD-PERF-1..3); target host class |

## 3. Steps for a formal run

1. Qualify the dataset: provenance, licence, digest and split. Make sure its digest is not in `sealing.OPENED_HOLDOUTS`.
2. Record approved thresholds, with a citable `approvedSource`, in the configuration.
3. Implement the product adapter. Validate it first against the harness fixtures: the product adapter must reproduce the reference SUT's 0 mismatches on the synthetic set, or each disagreement must be explained.
4. Freeze the configuration and seed. Commit them before the run.
5. Run with an independent evaluator present (see `D01_INDEPENDENT_EVALUATOR_GUIDE.md`). Retain the result JSON and the manifests.
6. Only then can `formalStatus` move beyond `BLOCKED`, and only through a code change that is reviewed and authorized for that phase. D01 contains no path that produces formal `PASS`.

## 4. Findings handed over

| ID | Finding | Owner decision needed |
|---|---|---|
| F-D01-01 | EXP-05 `lateAfterClose` was initially credited as on time. Corrected in the harness. | none (harness) |
| F-D01-02 | The EXP-03 oracle took the signature domain from the envelope. Corrected to use the expected domain. | none (harness) |
| F-D01-03 | The EXP-09 normaliser accepted "999.0.2.1" as a domain. Corrected: the TLD must be alphabetic. | none (harness) |
| F-D01-04 | EXP-11 counted a quoted injected directive as support. Corrected: the quote must state the claim. | OD-RAG-1 (entailment method) |
| F-D01-05 | Two EXP-12 fixture expectations were wrong (hand-computed p95 5.8 instead of 5.9; overlap corruption never generated). Replaced by an independent per-item oracle and assertions made at generation time. | none (harness) |
| F-D01-06 | `resultDigest` was not reproducible (random seal salt and timing values inside the digest). Fixed with a stable digest body; the salt is published and re-verified. | none (harness) |
| F-D01-07 | Mutation `exp01-exact-bytes` survived at first; fixed by adding an "appended newline" fixture. | none (harness) |
| OD-JCS-1 | Package C engine B rejects integers above 2^53; the D01 JCS oracle accepts them. One EXP-02 engine mismatch is preserved. | Specification owner |
| D-B01-01 | Historical B01 v1 abstention band makes decision regions unreachable. Reproduced analytically, without re-tuning. | ML owner (OD-ML-1) |

## 5. Things the harness does not provide

- No product code, Registry client, BCBCTI client or model.
- No approved thresholds, rule catalogs or relevance judgments.
- No dataset intake or licensing review.
- No evaluator sign-off.
