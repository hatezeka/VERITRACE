"""F03.01 sample capture (scratch worktree only, not part of F02): dumps real veritrace.f02.ai_projection.v1
projections produced by F02's own services and fixtures."""
import json, os
from veritrace_ai.projection import to_frontend
from veritrace_ai.ml.service import MLService
from .test_f02_rag import world  # noqa: F401  (fixture)
from .test_f02_ml import ml_service  # noqa: F401  (fixture)

OUT = os.environ["F0301_OUT"]

def _dump(name, p):
    os.makedirs(OUT, exist_ok=True)
    json.dump(p, open(os.path.join(OUT, name + ".json"), "w"), indent=1, sort_keys=True)

def test_capture_rag(world):
    svc, a, _ = world
    _dump("rag_no_model", to_frontend(svc.explain(a, query_id="f0301-a", query="Which web shell did the attacker upload?")))
    _dump("rag_extractive", to_frontend(svc.explain(a, query_id="f0301-b", query="Which web shell did the attacker upload?", mode="EXTRACTIVE_BASELINE")))

def test_capture_ml(ml_service, ml_candidates):
    reg, worker, mgr = ml_service
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    svc = MLService(reg)
    u = ml_candidates["data"]["units"][1]
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    checks = [{"checkId": "c1", "tenantId": "tenant-alpha", "evidenceId": "e1", "kind": "RAW_SHA256", "outcome": "INVALID"}]
    _dump("ml_synthetic_integrity_failed", to_frontend(svc.infer(worker, model_id="lr", version="1", unit=u, input_refs=refs, protected_checks=checks)))
