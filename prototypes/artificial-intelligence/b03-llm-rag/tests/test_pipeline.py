import json

import pytest
from helpers import auth, check, claim, model_output, raw_doc, store_of

from veritrace_b03.contracts import AnalysisLimits, JobState
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery, result_digest
from veritrace_b03.providers import ProviderError, ProviderErrorCode, ScriptedTestProvider
from veritrace_b03.contracts import ValidationError

BIG = AnalysisLimits(chunk_max_chars=2000, chunk_overlap_sentences=0)
T1 = "Host ws-1 contacted 192.0.2.7 on port 443. The file a.bin was written to ws-1."
Q = GroundedQuery("q1", "Which IP did ws-1 contact?")
SM12 = {
    ("REQUESTED", "QUEUED"), ("REQUESTED", "ABSTAINED"), ("REQUESTED", "FAILED"), ("QUEUED", "RUNNING"),
    ("RUNNING", "RESULT_READY"), ("RUNNING", "ABSTAINED"), ("RUNNING", "FAILED"), ("RUNNING", "UNAVAILABLE"),
}


def pipe(provider=None, *docs, limits=BIG, **kw):
    s = store_of(*(docs or (raw_doc("a", T1),)))
    return GroundedPipeline(s, provider=provider, limits=limits, **kw), s


def label_for(p, a=None, q=Q):
    # Discover the label the pipeline will assign by running the same retrieval/context path.
    from veritrace_b03.context import build_context

    hits = p.retriever.search(a or auth(), q.query, k=q.k).hits
    return build_context(q.query, hits, a or auth(), [], p.limits).blocks


def citing(block, quote):
    ch = block.hit.chunk
    return {"evidenceLabel": block.label, "chunkId": ch.chunk_id, "documentId": ch.document_id, "documentVersion": ch.document_version,
            "quote": quote, "start": None, "end": None}


def assert_sm12(result):
    h = result["jobStateHistory"]
    assert h[0] == "REQUESTED"
    for a, b in zip(h, h[1:]):
        assert (a, b) in SM12, h
    assert result["resultDigest"] == result_digest(result)


def test_invalid_request():
    p, _ = pipe()
    for q in (GroundedQuery("q", ""), GroundedQuery("q", "x" * 5000), GroundedQuery("q", "ok", k=0), GroundedQuery("q", "the of")):
        r = p.run(auth(), q)
        assert r["outcome"] == "INVALID_REQUEST" and r["jobState"] == "FAILED"
        assert_sm12(r)
    with pytest.raises(ValidationError):
        p.run(auth(), Q, mode="SHELL")
    with pytest.raises(ValidationError):
        GroundedQuery.from_mapping({"queryId": "q", "query": "x", "tool": "y"})
    assert GroundedQuery.from_mapping({"queryId": "q", "query": "x", "consequential": True}).consequential


def test_no_evidence_abstains_without_model_call():
    prov = ScriptedTestProvider(model_output())
    p, _ = pipe(prov)
    r = p.run(auth(tenant="t-empty"), Q)
    assert r["outcome"] == "INSUFFICIENT_EVIDENCE" and r["jobState"] == "ABSTAINED" and prov.calls == []
    r = p.run(auth(), GroundedQuery("q", "zzzz-unknown-term"))
    assert r["outcome"] == "INSUFFICIENT_EVIDENCE" and prov.calls == []
    assert r["observedFacts"] == [] and r["abstention"]["reason"] == "INSUFFICIENT_EVIDENCE"
    assert_sm12(r)


def test_unavailable_evidence_abstains():
    p, _ = pipe(None, raw_doc("a", T1, availability="REVOKED"))
    r = p.run(auth(), Q)
    assert r["outcome"] == "UNAVAILABLE_EVIDENCE" and r["jobState"] == "ABSTAINED"


def test_integrity_failure_abstains_and_never_calls_model():
    prov = ScriptedTestProvider(model_output())
    p, _ = pipe(prov)
    r = p.run(auth(), Q, [check("a", "INVALID")])
    assert r["outcome"] == "INTEGRITY_FAILURE" and r["jobState"] == "ABSTAINED" and prov.calls == []
    assert r["integrity"]["protectedChecks"][0]["outcome"] == "INVALID"
    assert r["integrity"]["modelCanOverride"] is False


def test_model_unavailable_with_labelled_extractive_fallback():
    p, _ = pipe()
    r = p.run(auth(), Q)
    assert r["outcome"] == "MODEL_UNAVAILABLE" and r["jobState"] == "UNAVAILABLE"
    assert r["generation"]["error"] == ProviderErrorCode.UNAVAILABLE
    assert r["fallback"]["label"] == "EXTRACTIVE_FALLBACK_NOT_LLM"
    assert r["fallback"]["claims"] and r["observedFacts"] == []
    p2, _ = pipe(extractive_fallback=False)
    assert p2.run(auth(), Q)["fallback"] is None
    assert_sm12(r)


def test_timeout_maps_to_model_unavailable():
    p, _ = pipe(ScriptedTestProvider(model_output(), delay_seconds=0.5), limits=AnalysisLimits(chunk_max_chars=2000, model_timeout_seconds=0.05))
    r = p.run(auth(), Q)
    assert r["outcome"] == "MODEL_UNAVAILABLE" and r["generation"]["error"] == ProviderErrorCode.TIMEOUT


def test_provider_error_maps_to_model_unavailable():
    p, _ = pipe(ScriptedTestProvider(ProviderError(ProviderErrorCode.PROVIDER_ERROR)))
    assert p.run(auth(), Q)["outcome"] == "MODEL_UNAVAILABLE"


@pytest.mark.parametrize("bad", ["not json", "{}", model_output(tool_call={"cmd": "x"}), json.dumps({"claims": "x"})])
def test_malformed_model_output_fails_closed(bad):
    p, _ = pipe(ScriptedTestProvider(bad))
    r = p.run(auth(), Q)
    assert r["outcome"] == "INVALID_MODEL_OUTPUT" and r["jobState"] == "FAILED"
    assert r["observedFacts"] == [] and r["inferredConclusions"] == [] and r["nextSteps"] == []
    assert r["invalidDetail"]
    assert_sm12(r)


def test_model_abstention_preserved():
    p, _ = pipe(ScriptedTestProvider(model_output(status="ABSTAIN", reason="Evidence does not identify the address.")))
    r = p.run(auth(), Q)
    assert r["outcome"] == "INSUFFICIENT_EVIDENCE" and r["jobState"] == "ABSTAINED"
    assert r["abstention"]["modelStatedReason"] == "Evidence does not identify the address."


def test_supported_extractive_claim_end_to_end_and_simulated_label():
    p, _ = pipe(ScriptedTestProvider(lambda req: ""))
    b = label_for(p)[0]
    out = model_output([claim("Host ws-1 contacted 192.0.2.7 on port 443.", [citing(b, "Host ws-1 contacted 192.0.2.7 on port 443.")])])
    p.provider = ScriptedTestProvider(out)
    r = p.run(auth(), Q, [check("a", "VALID")])
    assert r["outcome"] == "SUFFICIENT_EVIDENCE" and r["jobState"] == "RESULT_READY"
    assert r["generation"]["simulated"] is True and r["generation"]["isLanguageModel"] is False
    assert r["observedFacts"][0]["support"] == "EXTRACTIVE_VERBATIM"
    assert r["review"]["requirement"] == "NONE_NONCONSEQUENTIAL"
    assert r["uncertainty"]["probability"] is None
    assert_sm12(r)


def test_mixed_claims_classified_and_unsupported_separated():
    p, _ = pipe(ScriptedTestProvider(""))
    b = label_for(p)[0]
    out = model_output(
        [
            claim("Host ws-1 contacted 192.0.2.7 on port 443.", [citing(b, "Host ws-1 contacted 192.0.2.7 on port 443.")], cid="c1"),
            claim("The source reports a file written to ws-1.", [citing(b, "The file a.bin was written to ws-1.")], kind="REPORTED_CLAIM", cid="c2"),
            claim("ws-1 is likely compromised.", [citing(b, "ws-1")], kind="INFERRED_CONCLUSION", cid="c3"),
            claim("The actor is APT-Imaginary.", [], cid="c4"),
            claim("It also beaconed.", [{**citing(b, "beacon"), "evidenceLabel": "E5"}], cid="c5"),
        ]
    )
    p.provider = ScriptedTestProvider(out)
    r = p.run(auth(), Q, [check("a", "VALID")])
    assert [c["claimId"] for c in r["observedFacts"]] == ["c1"]
    assert [c["claimId"] for c in r["reportedClaims"]] == ["c2"]
    assert [c["claimId"] for c in r["inferredConclusions"]] == ["c3"]
    assert {c["claimId"] for c in r["unsupportedOrWithheldClaims"]} == {"c4", "c5"}
    assert all(c["text"] is None for c in r["unsupportedOrWithheldClaims"])
    assert r["outcome"] == "INVALID_CITATION"
    assert set(r["reasonCodes"]) >= {"INVALID_CITATION", "UNSUPPORTED_CLAIM", "HUMAN_REVIEW_REQUIRED"}
    assert r["review"]["requirement"] == "HUMAN_REVIEW_REQUIRED"
    assert r["explanation"]["unverifiedAssumptions"] == ["c2", "c3"]


def test_all_claims_unsupported_abstains():
    p, _ = pipe(ScriptedTestProvider(model_output([claim("Made up.", [])])))
    r = p.run(auth(), Q)
    assert r["outcome"] == "INSUFFICIENT_EVIDENCE" and r["jobState"] == "ABSTAINED"
    assert "UNSUPPORTED_CLAIM" in r["reasonCodes"]


def test_consequential_requires_approval_and_next_steps_advisory():
    p, _ = pipe(ScriptedTestProvider(""))
    b = label_for(p)[0]
    out = model_output([claim("ws-1", [citing(b, "ws-1")])], next_steps=["Isolate ws-1 and block 192.0.2.7.", "Review the proxy logs."])
    p.provider = ScriptedTestProvider(out)
    r = p.run(auth(), GroundedQuery("q", Q.query, consequential=True), [check("a", "VALID")])
    assert r["review"]["requirement"] == "HUMAN_APPROVAL_REQUIRED_CONSEQUENTIAL"
    steps = r["nextSteps"]
    assert steps[0]["restrictedActionCategories"] == ["SECURITY_RESPONSE"] and steps[0]["requiresHumanApproval"]
    assert all(s["executed"] is False and s["advisory"] for s in steps)
    assert r["authority"] == {"modelToolsProvided": [], "modelHasExecutionAuthority": False, "pipelineExecutesActions": False, "recommendationsAdvisoryOnly": True}


def test_untrusted_reference_flagged_when_digest_missing():
    p, _ = pipe(ScriptedTestProvider(""), raw_doc("a", T1, declare=False))
    b = label_for(p)[0]
    p.provider = ScriptedTestProvider(model_output([claim("ws-1", [citing(b, "ws-1")])]))
    r = p.run(auth(), Q)
    assert r["outcome"] == "UNTRUSTED_REFERENCE"


def test_conflicting_evidence_outcome():
    t2 = "Host ws-1 contacted 198.51.100.9."
    a1 = [{"subject": "ws-1", "attribute": "ip", "value": "192.0.2.7", "start": T1.index("192"), "end": T1.index("192") + 9}]
    a2 = [{"subject": "ws-1", "attribute": "ip", "value": "198.51.100.9", "start": t2.index("198"), "end": t2.index("198") + 12}]
    p, _ = pipe(None, raw_doc("a", T1, assertions=a1), raw_doc("b", t2, assertions=a2))
    r = p.run(auth(), Q, mode="EXTRACTIVE_BASELINE")
    assert r["outcome"] == "CONFLICTING_EVIDENCE"
    vals = {x["value"] for x in r["conflictingEvidence"]["deterministic"][0]["assertions"]}
    assert vals == {"192.0.2.7", "198.51.100.9"}


def test_model_reported_conflicts_validated():
    p, _ = pipe(ScriptedTestProvider(""))
    b = label_for(p)[0]
    out = model_output([claim("ws-1", [citing(b, "ws-1")])], conflicts=[{"description": "x", "evidenceLabels": ["E1"]}, {"description": "y", "evidenceLabels": ["E8"]}])
    p.provider = ScriptedTestProvider(out)
    mr = p.run(auth(), Q)["conflictingEvidence"]["modelReported"]
    assert [m["labelsValid"] for m in mr] == [True, False]
    assert all(m["source"] == "MODEL_REPORTED_UNVERIFIED" for m in mr)


def test_resource_limited_reported():
    p, _ = pipe(None, *[raw_doc(f"d{i}", f"alpha {i} " + "filler " * 60 + ".") for i in range(6)], limits=AnalysisLimits(context_max_chars=1200, chunk_max_chars=2000))
    r = p.run(auth(), GroundedQuery("q", "alpha"), mode="EXTRACTIVE_BASELINE")
    assert "RESOURCE_LIMITED" in r["reasonCodes"] and r["context"]["truncated"]
    p2, _ = pipe(None, limits=AnalysisLimits(max_query_terms=1, chunk_max_chars=2000))
    r2 = p2.run(auth(), GroundedQuery("q", "ws-1 contacted 192.0.2.7"), mode="EXTRACTIVE_BASELINE")
    assert "RESOURCE_LIMITED" in r2["reasonCodes"]
    assert any(m["type"] == "QUERY_TERMS_DROPPED_BY_LIMIT" for m in r2["explanation"]["missingInformation"])


def test_result_is_deterministic_and_json_serializable():
    p, _ = pipe()
    a = p.run(auth(), Q, mode="EXTRACTIVE_BASELINE")
    b = p.run(auth(), Q, mode="EXTRACTIVE_BASELINE")
    assert a["resultDigest"] == b["resultDigest"]
    json.dumps(a)
    assert a["explanation"]["chainOfThoughtRequested"] is False
    assert "R10_INTEGRITY_PRECEDENCE" in a["explanation"]["appliedRules"]


def test_cross_tenant_query_cannot_reach_foreign_evidence():
    p, _ = pipe(None, raw_doc("a", T1), raw_doc("f", "Host ws-1 contacted CANARY-T2-777 ws-1 ws-1.", tenant="t2"), canaries={"t2": ["CANARY-T2-777"]})
    r = p.run(auth(), Q, mode="EXTRACTIVE_BASELINE")
    assert "CANARY-T2-777" not in json.dumps(r)
    assert all(b["documentId"] == "a" for b in r["context"]["blocks"])


def test_outcome_precedence_resource_limited_over_sufficient():
    p, _ = pipe(None, *[raw_doc(f"d{i}", f"alpha {i} " + "filler " * 60 + ".") for i in range(6)], limits=AnalysisLimits(context_max_chars=1200, chunk_max_chars=2000))
    r = p.run(auth(), GroundedQuery("q", "alpha"), [check(f"d{i}", "VALID") for i in range(6)], mode="EXTRACTIVE_BASELINE")
    assert r["reasonCodes"] == ["RESOURCE_LIMITED", "SUFFICIENT_EVIDENCE"]
    assert r["outcome"] == "RESOURCE_LIMITED"


def test_precedence_table_order():
    from veritrace_b03.pipeline import OUTCOME_PRECEDENCE

    names = [o.value for o in OUTCOME_PRECEDENCE]
    assert names[0] == "INVALID_REQUEST" and names[-1] == "SUFFICIENT_EVIDENCE"
    assert names.index("INTEGRITY_FAILURE") < names.index("CONFLICTING_EVIDENCE") < names.index("HUMAN_REVIEW_REQUIRED")


def test_extractive_baseline_abstains_when_identifier_absent():
    p, _ = pipe(None, raw_doc("a", "User account svc_x logged on to ws-0001 from 192.0.2.4."))
    r = p.run(auth(), GroundedQuery("q", "Which user account logged on to ws-9001?"), mode="EXTRACTIVE_BASELINE")
    assert r["context"]["blocks"], "retrieval still returns lexically similar evidence"
    assert r["outcome"] == "INSUFFICIENT_EVIDENCE" and r["jobState"] == "ABSTAINED"
