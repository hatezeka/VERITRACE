# F02 to Master Engineering handoff

## 1. Baseline and branch

| Item | Value |
|---|---|
| Baseline commit | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02, `claude/hopeful-ramanujan-wxxgeb`), verified |
| Baseline product tree | `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` (directive reference, matches) |
| F02 branch | `feature/veritrace-f02-ai-integration`, **local only, uncommitted**, created from the baseline |
| Tracked files modified | **0**. Additions only; no shared route, migration, authorization catalog or product module was edited. |

## 2. New files

- **`product/src/veritrace_ai/`:** 20 files, the F02 package (see `F02_ENGINEERING_REPORT.md` §1).
- **`product/src/veritrace_b01/`, `veritrace_b02/`, `veritrace_b03/`:** 25, 24 and 24 files. These are byte-identical copies of the research branches, recorded in `veritrace_ai/REFERENCE_PROVENANCE.json` and enforced by `test_f02_provenance.py`.
- **`product/tests/f02/`:** 9 Python files plus fixtures (2 NLP assertion sets and the B03 synthetic dev split, 5 files with verified manifest digests).
- **`product/scripts/`:** `f02_exp10.py`, `f02_exp11.py`, `f02_mutation.py` and `f02_perf.py`.
- **`docs/cloud/package-f/f02/`:** all F02 records, with `SHA256SUMS`.

## 3. Entry points

```python
from veritrace_ai.authz import AIRequestContext            # build from veritrace.identity.Principal
ctx = AIRequestContext.from_principal(principal, purpose=..., case_id=..., granted_evidence_ids=None)

from veritrace_ai.ml.service import ModelRegistry, MLService, observe_drift
from veritrace_ai.ml.train import train_candidates          # B01 protocol; returns bundles and trusted digests
from veritrace_ai.nlp.service import NLPService, adjudicate
from veritrace_ai.rag.service import RAGService             # provider=None means UnavailableProvider (PD-06/07)
from veritrace_ai.trust_boundary import load_engine_i, evaluate_with_models
from veritrace_ai.contracts import validate_result          # run before persisting or returning any AI result
from veritrace_ai.projection import to_frontend
from veritrace_ai.audit import ProductAuditSink             # bind inside the tenant transaction
```

## 4. Dependencies and runtime

**No new third-party package.** F02 uses the product's installed numpy 2.5.3, scipy 1.18.1 and scikit-learn 1.9.1.

| Component | Requirement |
|---|---|
| `veritrace_b02`, `veritrace_b03` | Standard library only. |
| `veritrace_b01` | Its `artifacts.py` needs `skops`. F02 never imports it: F02 bundles are JSON. |
| Engine I | Optional. Set `VERITRACE_ENGINE_I_SRC=<mathematics>/prototypes/mathematical-engines/c02/src:<…>/c03/src`, taken from `research/veritrace-mathematics@abc5b7a`. It runs on the product `veritrace_math`. |
| Genuine LLM | Not available. B03 `LoopbackHTTPProvider` can be injected only after the PD-06/PD-07 approval, with a `ModelIdentity` carrying the weight SHA-256. |

## 5. Commands (from `product/`)

```bash
# Engine I sources (read-only export of the F01-owned branch)
mkdir -p /tmp/vt-math && git -C .. archive origin/research/veritrace-mathematics prototypes/mathematical-engines | tar -x -C /tmp/vt-math
export VERITRACE_ENGINE_I_SRC=/tmp/vt-math/prototypes/mathematical-engines/c02/src:/tmp/vt-math/prototypes/mathematical-engines/c03/src

PYTHONPATH=src python3 -m pytest -q tests/f02                    # 123 tests (Engine I tests skip without the variable)
scripts/lab-postgres.sh init   # first time only, if the laboratory cluster does not exist yet
scripts/lab-postgres.sh start  # the original suite needs the laboratory cluster running
PYTHONPATH=src python3 -m pytest -q tests                        # 438 = 315 original + 123 F02
python3 scripts/f02_mutation.py --json /tmp/mut.json             # 27/27 killed
PYTHONPATH=src python3 scripts/f02_exp10.py --out /tmp/exp10 --json /tmp/F02_ML.json
PYTHONPATH=src python3 scripts/f02_exp11.py --fixtures tests/f02/fixtures --nlp-json /tmp/nlp.json --llm-json /tmp/llm.json
PYTHONPATH=src python3 scripts/f02_perf.py --json /tmp/perf.json --sections ml,rag,trust
PYTHONPATH=src python3 scripts/f02_perf.py --json /tmp/perf.json --sections nlp --limit 120
```

## 6. Integration steps (ordered)

1. **Review and adopt the package layout.** Keep `veritrace_b0*` byte-identical and record their provenance.
2. **Add the `OPERATIONS` entries** listed in `F02_DATABASE_AND_API_REQUIREMENTS.md` §2.
3. **Create the next migration**, numbered by you, for the tables in §1 of the same document, with FORCE RLS.
4. **Add API routes.** They take tenant and principal from the session and read evidence bytes and digests from the vault. They build `protected_checks` from `vt.verify_run` and Engine K outcomes, call `validate_result` before persisting, and audit denials.
5. **Bind `ProductAuditSink`** and the SM-12 job persistence through `vt.work` leases.
6. **Store ML bundles content-addressed.** Keep the trusted manifest digest in `vt.ai_model`. Approve models only through the two-principal transition.
7. **Wire the UI.** Expose `veritrace.f02.ai_projection.v1` to F03.
8. **Coordinate the remaining items.** Agree the Engine I packaging and OD-I-8 with F01/P32. Pass F02-RES-01 (resource bound) and the dependency scan to F04.

## 7. Limitations that must stay visible

**Data and models:**

- ML results are qualified only on SYNTHETIC data.
- The B01 real-data bundles are not loadable here.
- No genuine LLM ran in F02.
- The NLP statistical model and gazetteer are unavailable, so NLP runs on deterministic rules only.

**Evaluation evidence:**

- All evaluation is same-author.
- Independent sealing and human adjudication (EXP-10, EXP-11, BB-13, BB-15) are outstanding.

**Open issues:**

- **F02-RES-01:** 1.9 MB of unbroken text peaks at about 3.9 GB RSS.
- **B01 OOV policy:** the policy (`oovUncertainShare = 0.0`) gives about 44 % coverage under template drift.
- **Unresolved decisions:** PD-06, PD-07, B02-PD-02, B03-PD-01 to PD-08, and OD-I-8.

## 8. Not done, by design

- No commit, push, merge or pull request.
- No genuine Registry, STIX, BCBCTI or blockchain write.
- No access to private evaluation references.
- No change to canonical phase or acceptance status.

## 9. Publication addendum (F02.PUBLICATION, 2026-12-08)

The branch `feature/veritrace-f02-ai-integration` is published; see `F02_PUBLICATION_RECORD.md`. Integration inputs added at publication:

| Topic | Record | Owner |
|---|---|---|
| NLP resource limits (deployment-blocking; the NLP route must stay disabled) | `F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md` | Master Engineering + F04 (thresholds), F02 (hooks) |
| F04 `ai_guard` adapter steps and regression GA-01 to GA-07 | `F02_F04_AI_GUARD_COMPATIBILITY.md` | F02 (adapter) after Master Engineering adds the F04 package |
| OD-I-8 options A/B/C | `F02_OD_I_8_DECISION_REQUEST.md` | Developer + F01/P32 |
| F03 projection contracts; GAP-F02-BR08-01 (input digest) | `F02_FRONTEND_PROJECTION_CONTRACTS.md` | F02 (patch), F03 (consumer) |
| Migration numbering after MEC05 0006; outbox events; rate and resource limits | `F02_DATABASE_AND_API_REQUIREMENTS.md` §6 | Master Engineering |

Reproduce the compatibility probe:

```bash
mkdir -p /tmp/vt-f04 && git -C .. archive origin/feature/veritrace-security-hardening security/f04/src | tar -x -C /tmp/vt-f04
PYTHONPATH=src VT_F04_SRC=/tmp/vt-f04/security/f04/src python3 scripts/f02_f04_compat_probe.py --fixtures tests/f02/fixtures --json /tmp/probe.json
```
