"""The B03.01 evaluation harness reproduces the recorded e2dev non-LLM results (S1, X1) without any model.

These checks exercise the harness only. They are not evidence of genuine model behaviour.
"""
from pathlib import Path

from veritrace_b03.contracts import AnalysisLimits, IntegrityOutcome, ProtectedCheck
from veritrace_b03.corpus import load_split
from veritrace_b03.documents import EvidenceStore, parse_document
from veritrace_b03.evaluation.genuine import auth_for, evaluate_generation, evaluate_retrieval, latency_summary
from veritrace_b03.pipeline import GroundedPipeline
from veritrace_b03.retrieval import LexicalRetriever

DATA = Path(__file__).resolve().parents[1] / "data" / "eval2" / "e2dev"
LIMITS = AnalysisLimits(max_model_output_bytes=8000, model_timeout_seconds=600.0)
RECORDED_X1_DEV_DIGEST = "ed7fd236017db88d7a8fe8521ecb372d2905f3ce3629e22ae07f0ea090d8ba7b"


def _build():
    data = load_split(DATA)
    store = EvidenceStore()
    for raw in data["documents"]:
        store.register(parse_document(raw))
    checks = [ProtectedCheck(c["checkId"], c["tenantId"], c["documentId"], c["documentVersion"], c["kind"], IntegrityOutcome(c["outcome"]))
              for c in data["protectedChecks"]]
    lex = LexicalRetriever(store, LIMITS)
    lex.build()
    return data, store, checks, lex


def test_s1_dev_metrics_reproduce():
    data, _, _, lex = _build()
    r = evaluate_retrieval(lex, data, LIMITS, "S1")
    assert r["metrics"]["recall@1"] == 11 / 12 and r["metrics"]["mrr"] == 1.0
    assert r["unauthorizedRetrievalRate"] == {"numerator": 0, "denominator": 25, "value": 0.0}
    assert r["relevantEvidenceCoverage@6"]["value"] == 1.0


def test_x1_dev_result_digest_reproduces_and_counts_are_consistent():
    data, store, checks, lex = _build()
    # B03.01 correction: the historical profile (gate disabled) must still reproduce the published digest exactly.
    pipe = GroundedPipeline(store, limits=LIMITS, retriever=lex, canaries=data["canaries"], grounding_gate=False)
    seen = []
    g = evaluate_generation(pipe, checks, data, mode="EXTRACTIVE_BASELINE", label="X1", on_record=seen.append)
    assert g["resultDigestsSha256"] == RECORDED_X1_DEV_DIGEST
    assert len(seen) == g["queries"] == 24
    assert g["crossScopeDisclosure"]["numerator"] == 0 and g["withheldAnswerViolations"]["numerator"] == 0
    assert sum(g["outcomeCounts"].values()) == 24
    assert g["latencyModel"]["n"] == 0  # no model was invoked


def test_auth_scope_and_latency_summary():
    q = {"tenantId": "t", "caseId": "c"}
    a = auth_for(q)
    assert a.allowed_classifications == frozenset({"PUBLIC", "INTERNAL"})
    s = latency_summary([1.0, 2.0, 3.0, 4.0])
    assert s["p50_s"] == 2.5 and s["max_s"] == 4.0 and latency_summary([])["p50_s"] is None
