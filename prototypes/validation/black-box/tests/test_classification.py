from veritrace_d02.protocol import Case, Step
from veritrace_d02.runner import classify_target
from veritrace_d02.scenarios.base import CaseDef, Scenario
from veritrace_d02.vocab import PROTOTYPE_ONLY, CaseVerdict, Status


def test_outcome_vocabulary_is_exactly_the_directive_set():
    assert {s.value for s in Status} == {"PASS", "FAIL", "PARTIAL", "BLOCKED", "NOT_EXECUTED", "NOT_VERIFIED",
                                         "INVALID_EVALUATION", "TARGET_UNAVAILABLE"}
    assert PROTOTYPE_ONLY  # extra vocabularies are labelled prototype-only


def _rows(*verdicts):
    return [{"verdict": v.value} for v in verdicts]


def test_classify_target():
    V = CaseVerdict
    assert classify_target(_rows(V.CASE_PASS), False) is Status.TARGET_UNAVAILABLE
    assert classify_target(_rows(V.CASE_PASS, V.CASE_EVALUATOR_ERROR, V.CASE_FAIL), True) is Status.INVALID_EVALUATION
    for bad in (V.CASE_FAIL, V.CASE_TIMEOUT, V.CASE_TARGET_ERROR, V.CASE_RESOURCE_LIMIT, V.CASE_UNSUPPORTED):
        assert classify_target(_rows(V.CASE_PASS, bad), True) is Status.FAIL, bad
    assert classify_target(_rows(V.CASE_DIAGNOSTIC), True) is Status.NOT_EXECUTED
    assert classify_target(_rows(V.CASE_PASS, V.CASE_NOT_EXECUTED), True) is Status.PARTIAL
    assert classify_target(_rows(V.CASE_PASS, V.CASE_DIAGNOSTIC), True) is Status.PASS


class _S(Scenario):
    CONTRACT = {"operations": {"op": {}}}

    def check(self, case, ref, obs, extra):
        if ref.get("boom"):
            raise KeyError("x")
        return [] if (obs[0].get("response") or {}).get("ok") else ["not ok"]


def _ev(obs, ref=None, scored=True):
    cd = CaseDef(Case("t", [Step("request", "op", {})]), ref or {}, scored)
    return _S().evaluate(cd, ref or {}, obs, {})[0]


def test_evaluate_maps_observations_to_verdicts():
    base = {"kind": "request", "step": 0, "op": "op"}
    V = CaseVerdict
    assert _ev([{**base, "status": "OK", "response": {"ok": True}}]) is V.CASE_PASS
    assert _ev([{**base, "status": "OK", "response": {}}]) is V.CASE_FAIL
    assert _ev([{**base, "status": "TIMEOUT"}]) is V.CASE_TIMEOUT
    assert _ev([{**base, "status": "RESOURCE_LIMIT"}]) is V.CASE_RESOURCE_LIMIT
    assert _ev([{**base, "status": "TARGET_ERROR"}]) is V.CASE_TARGET_ERROR
    assert _ev([{**base, "status": "PROTOCOL_VIOLATION"}]) is V.CASE_TARGET_ERROR
    assert _ev([{**base, "status": "UNAVAILABLE"}]) is V.CASE_NOT_EXECUTED
    assert _ev([{**base, "status": "LEAK_BLOCKED"}]) is V.CASE_EVALUATOR_ERROR
    assert _ev([{**base, "status": "OK", "response": {"result": "UNSUPPORTED_OPERATION"}}]) is V.CASE_UNSUPPORTED
    assert _ev([{**base, "status": "OK", "response": {"ok": True}}], {"boom": 1}) is V.CASE_EVALUATOR_ERROR
    assert _ev([{**base, "status": "OK", "response": {}}], scored=False) is V.CASE_DIAGNOSTIC
