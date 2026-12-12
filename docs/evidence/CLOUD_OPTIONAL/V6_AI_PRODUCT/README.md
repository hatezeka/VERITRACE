# CLOUD_OPTIONAL / V6_AI_PRODUCT: NLP extraction and ML inference executed by the product (laboratory)

Branch `cloud/v6-ai-product`, based on `cloud/report-v5` (`7aa3663`), which is integration `005f830` plus the v5
documents. Everything was run in the Cloud workspace on 2026-12-12 against the labelled Registry TEST DOUBLE. No
genuine Registry, BCBCTI or chain write was made, and none is authorized.

**Independence class:** a Claude session that also wrote the change. This is not an independent evaluation (P38).

## The problem, reproduced (before)

| Check | Observed on `7aa3663` | File |
|---|---|---|
| NLP extraction through the API | No route: `POST /api/v1/ai/nlp/evidence/{id}/extract` and `POST /api/v1/ai/nlp/extract` answer **405** on a running lab. `NLPAdmission` existed but nothing called it ("Exposure waits for product execution and qualification"). | `BEFORE/http-probe-on-7aa3663.txt` |
| ML inference through the API | **503** `ml_availability_worker` in the lab (no worker login). With a worker, every job ends `MODEL_UNAVAILABLE`: the worker "loads no model" (`ai_execution.py` docstring; `test_durable_ai_execution.py` asserts it). | same file |
| Model lifecycle | No way to move a model through CANDIDATE → VALIDATED → APPROVED: the runtime role had SELECT only on `vt.ai_model`, and there was no route. | `BEFORE/test_v6_ai_product-on-7aa3663.txt` |
| The new tests on the old code | **3 failed**: 405 instead of 403/202, and `veritrace.ai_models` missing. | same file |

## What changed

| Area | Change | Requirement |
|---|---|---|
| Migration `0020_ai_product_execution.sql` | SM-12 states `RESULT_READY`, `ABSTAINED`, `FAILED` for job events; B01 states for `vt.ml_result`; new append-only `vt.nlp_result` and `vt.ai_model_event` (RLS, tenant isolation); trigger `vt.ai_model_guard` keeps a model's identity immutable, allows only CANDIDATE → VALIDATED → APPROVED → RETIRED (any → DISABLED), and refuses a state change without its lifecycle event; EXECUTE revoked from PUBLIC; the runtime role may update `state` only. | SM-12, ENT-MODEL |
| `nlp_execution.py` (new) | Worker for `NLP_EXTRACT` jobs from the shared admission queue: re-checks the requester's grant and the evidence state, re-reads the exact vault bytes (digest and size verified), runs `NLPWorkerGateway` (fresh `python -I` subprocess per job, kernel resource limits), stores one IN-06 result, writes the SM-12 history, the audit records and the admission completion in one transaction. An admission whose job record is missing or no longer queued is finished `FAILED` (`JOB_RECORD_MISSING` / `JOB_STATE_MISMATCH`) instead of blocking the queue. | CAP-19-01, IF-25 |
| `ai_execution.py` | When the model is APPROVED, its identity still matches the request and its bundle exists, the worker loads the F02 engine against the trusted manifest and policy digests and runs it on the exact vault unit with mandatory evidence binding. Otherwise the earlier explicit `MODEL_UNAVAILABLE` result, unchanged. | CAP-18-02, IF-24 |
| `ai_models.py` (new) | `register_synthetic_model` (CLI): trains one B01 family on the labelled synthetic generator, opens the sealed test split once for a validation report, registers a `SYNTHETIC` CANDIDATE submitted by a holder of `ai.ml.candidate.train`. `ModelLifecycle`: list, and transitions with `ai.ml.candidate.train` for validation and `ai.ml.promote` for approval by a principal other than the submitter and the validator, each with an evidence reference, an event and an audit record. | CAP-18-01, CAP-18-03 |
| `api_ai.py` | `POST /api/v1/ai/nlp/evidence/{id}/extract`, `GET /api/v1/ai/nlp/jobs/{job}`, `GET /api/v1/ai/ml/models`, `POST /api/v1/ai/ml/models/{id}/{ver}/transitions` (the ML infer and result routes existed). | IF-24, IF-25 |
| Job identity | `MLService.infer`, `NLPService.extract` and `NLPWorkerGateway.extract` accept the durable product job ID, so the stored envelope's `jobId` is the job the requester holds. Defaults are unchanged. | IN-06 |
| Audit | `JobStateAudit` maps the services' SM-12 outcome onto the product audit vocabulary (SUCCESS/FAILED) and keeps the job state in the detail; before, a result would have violated `audit_outcome_check`. | |
| Laboratory | `lab-postgres.sh ai-worker` creates the `veritrace_ai_worker` login (runtime + admission worker roles only, fresh password in `$LAB_DIR/ai-worker.env`, mode 0600); `lab-up.sh fresh` uses it and runs `veritrace admission configure-lab` (laboratory admission budgets). Lab principals `analyst`, `analyst-2`, `soc-manager` added. | |
| Walk-through | `product/scripts/ai_lab_flow.py`: the HTTP flow below, with its refusals. | |
| Console | Unchanged except the pinned digest of `api.py` in `incidents-manifest.json`; the AI section still shows `BACKEND_UNAVAILABLE` (README updated). Frontend gates must be rerun by the integration owner: Cloud has no `node_modules`. | |

## Results (after)

| Check | Result | File |
|---|---|---|
| Backend suite on a fresh lab | **748 passed** (744 before + 4 new) | `AFTER/pytest-748.txt` |
| E2E against the TEST DOUBLE | **42 steps, 0 failures**; with `--tar-profile` **46, 0** | `AFTER/e2e-42.txt`, `AFTER/e2e-tar-profile-46.txt` |
| F04 security suite on this branch | v1.1 **44/44**; v1.0 42/44 (the known `_Throttle` ImportError, as on v4 and v5) | `AFTER/F04/` |
| AI and DB-security modules | 18 passed (`test_nlp_durable_admission`, `test_durable_ai_execution`, `test_v6_ai_product`, `test_security_db`) | `AFTER/ai-and-security-modules-18.txt` |
| Synthetic model registration | Random Forest, 3,000 synthetic units (seed 20261208). Sealed test split, opened once: 450 units; ANOMALOUS 10, NORMAL 170, **UNCERTAIN 270** (abstained); on the 180 scored units precision 1.0, recall 0.71, F1 0.83. Synthetic data only. | `AFTER/register-synthetic-model.json` |
| HTTP walk-through | NLP: auditor 403, wrong digest 400, extraction 202 → `RESULT_READY`; 4 findings with exact byte spans (IPv4, SHA-256, URL, and CVE-2024-3400 marked **NEGATED** because the text says it was not exploited), all `TEXTUAL_ASSERTION_UNVERIFIED`; another principal 404. ML: CANDIDATE → APPROVED directly 409; validation by `analyst-2` 200; submitter approving 403; SOC manager approval 200. Inference: synthetic anomalous unit → `ANOMALOUS` (calibrated probability 0.94 against threshold 0.33), normal unit → `NORMAL` (0.07); runtime `GENUINE_MODEL`, training data `SYNTHETIC`, authority `ADVISORY_ONLY`. | `AFTER/ai_lab_flow.txt` |

New tests (`product/tests/test_v6_ai_product.py`): NLP through HTTP with grant, digest, body and visibility checks
and span re-verification against the evidence bytes; a job whose requester's grant changed before execution ends
`CANCELLED` with no result; the full model lifecycle including the database guard; inference on the approved
model; a **tampered bundle** (one byte added to `model.json`) is never executed and the job ends `MODEL_UNAVAILABLE`;
an orphan admission is finished `FAILED` and does not block the queue.

## What this does not cover

- **LLM:** no model runs in the product. `RAGService` still reports `NO_AUTHORIZED_MODEL_PD06_PD07_UNRESOLVED`.
- **Real data:** the model is trained and validated on synthetic units only and says nothing about real incidents.
- **Approval (PD-06):** approval here is the laboratory lifecycle with separation of duties, not a production model
  approval. The NLP limits are `LAB_PROVISIONAL`; RL-08 (a shared limiter for several API processes) is still open,
  but execution happens only in the worker, behind the shared PostgreSQL admission queue.
- **Console:** no console view of NLP or ML results yet.
- **Frontend gates and the clean install** were not rerun here (no npm or PyPI access from Cloud).
- The scripts in `SCRIPTS/` name Cloud workspace paths; they record what ran.
