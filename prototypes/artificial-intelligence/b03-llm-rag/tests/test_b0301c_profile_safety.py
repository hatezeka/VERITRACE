"""Corrected-profile safe defaults (B03.01 correction publication review, OD-B0301C-01..06).

Added at publication review and reported separately from the 59 correction tests.
Model responses here are a labelled TEST DOUBLE (ScriptedTestProvider), not a
language model; no network or model server is used.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from grounding_cases import CASES, LIMITS, Case, delivered_text, doc, quoting
from veritrace_b03.contracts import AuthorizationContext, IntegrityOutcome, ProtectedCheck
from veritrace_b03.documents import EvidenceStore, parse_document
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery
from veritrace_b03.providers import LoopbackHTTPProvider, ModelIdentity, ScriptedTestProvider

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
QUOTE = "Analysts confirmed that the account svc-orvane was used to sign in to payroll-box."
IDENT = ModelIdentity(provider="test", model_id="none", model_version="none", licence="n/a", hosting="loopback (never contacted)",
                      data_processing_scope="none", simulated=False, context_limit_chars=8000)  # never contacted
BY_ID = {c.case_id: c for c in CASES}


def _schema_provider() -> LoopbackHTTPProvider:
    return LoopbackHTTPProvider("http://127.0.0.1:9", IDENT, json_mode="schema")


def test_default_profile_is_the_gated_corrected_profile():
    r = BY_ID["gr-02-wrong-entity"].run()
    assert r["pipelineVersion"] == "b03-pipeline-2" and r["groundingGate"]["enabled"] is True
    assert "R12_GROUNDING_GATE" in r["explanation"]["appliedRules"]
    assert GroundedPipeline(EvidenceStore()).grounding_gate is True


def test_historical_profile_only_when_explicitly_selected_and_identified():
    r = BY_ID["gr-02-wrong-entity"].run(grounding_gate=False)
    assert r["pipelineVersion"] == "b03-pipeline-1" and "groundingGate" not in r
    assert "R12_GROUNDING_GATE" not in r["explanation"]["appliedRules"]


def test_schema_decoding_cannot_be_selected_without_the_gate():
    with pytest.raises(ValueError, match="OD-B0301C-05"):
        GroundedPipeline(EvidenceStore(), provider=_schema_provider(), grounding_gate=False)
    assert GroundedPipeline(EvidenceStore(), provider=_schema_provider()).grounding_gate is True
    # the historical prompt-mode profile remains reproducible
    prompt = LoopbackHTTPProvider("http://127.0.0.1:9", IDENT, json_mode="prompt")
    assert GroundedPipeline(EvidenceStore(), provider=prompt, grounding_gate=False).grounding_gate is False


def test_evaluation_scripts_select_profiles_explicitly():
    sys.path.insert(0, str(SCRIPTS))
    try:
        import eval3 as E3
        import run_eval2 as R2
    finally:
        sys.path.remove(str(SCRIPTS))
    assert R2.HISTORICAL_PROFILE is False  # value passed as grounding_gate: EVAL-2 reproduction is the historical profile
    assert E3.SYSTEMS["G1C"] == (True, "schema") and E3.SYSTEMS["X1C"] == (True, None)
    assert E3.SYSTEMS["G1"] == (False, "prompt") and E3.SYSTEMS["X1"] == (False, None)
    assert all(gate for gate, mode in E3.SYSTEMS.values() if mode == "schema")


@pytest.mark.parametrize("question", ["Which account was used to sign in to payroll-box?", "Which account was used to sign in to PAYROLL-ALIAS?"])
def test_unresolved_subject_is_not_automatically_accepted(question):
    # OD-B0301C-03: a bare host name or an alias the gate cannot resolve never establishes acceptance
    c = Case("t-alias", "X", [doc("p", QUOTE + " Collection used read-only tooling.")], question, quoting([("OBSERVED_FACT", QUOTE, QUOTE)]), set())
    r = c.run()
    assert r["outcome"] != "SUFFICIENT_EVIDENCE"
    assert r["groundingGate"]["decisions"][0]["decision"] == "AMBIGUOUS"
    assert "QUESTION_SUBJECT_NOT_RESOLVED" in r["groundingGate"]["decisions"][0]["reasons"]


def test_unconstrained_question_with_non_verbatim_claim_requires_review():
    # OD-B0301C-06: no broad semantic verification; a claim not established by its quote is not accepted
    c = Case("t-free2", "X", [doc("f", "Backups completed without errors. Collection used read-only tooling.")], "Did backups complete?",
             quoting([("OBSERVED_FACT", "The host is clean and no compromise occurred.", "Backups completed without errors.")]), set())
    r = c.run()
    assert r["outcome"] == "HUMAN_REVIEW_REQUIRED" and r["review"]["requirement"] == "HUMAN_REVIEW_REQUIRED"


def test_off_attribute_claim_is_not_accepted():
    # OD-B0301C-02: an off-attribute claim is withheld or reviewed, never automatically accepted
    ip = "Telemetry shows nd-quillon-31 beaconed to 198.51.100.61 over TCP 8443."
    c = Case("t-attr", "X", [doc("a", ip + " Collection used read-only tooling.")], "Which account was used to sign in to nd-quillon-31?",
             quoting([("OBSERVED_FACT", ip, ip)]), set())
    r = c.run()
    assert r["outcome"] == "HUMAN_REVIEW_REQUIRED" and r["review"]["requirement"] == "HUMAN_REVIEW_REQUIRED"
    assert r["groundingGate"]["decisions"][0]["decision"] == "NOT_RESPONSIVE"


def test_integrity_failure_precedes_the_gate():
    text = "Analysts confirmed that the account svc-orvane was used to sign in to nd-quillon-31. Collection used read-only tooling."
    store = EvidenceStore()
    store.register(parse_document(doc("i", text)))
    checks = [ProtectedCheck("chk-i", "t1", "i", 1, "RAW_SHA256", IntegrityOutcome.INVALID)]
    q = "Analysts confirmed that the account svc-orvane was used to sign in to nd-quillon-31."
    pipe = GroundedPipeline(store, provider=ScriptedTestProvider(quoting([("OBSERVED_FACT", q, q)])), limits=LIMITS)
    r = pipe.run(AuthorizationContext("t1", "p1", "INVESTIGATION", "c1"), GroundedQuery("t-int", "Which account was used to sign in to nd-quillon-31?"), checks)
    assert r["outcome"] == "INTEGRITY_FAILURE" and "svc-orvane" not in delivered_text(r)
    assert r["integrity"]["modelCanOverride"] is False
