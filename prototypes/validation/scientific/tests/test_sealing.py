import pytest

from veritrace_d01 import sealing


def test_commitment_and_single_reveal():
    s = sealing.SealedEvaluation({"c1": "VALID"})
    assert sealing.verify_reveal({"c1": "VALID"}, s.salt, s.commitment)
    assert not sealing.verify_reveal({"c1": "INVALID"}, s.salt, s.commitment)
    assert s.reveal() == {"c1": "VALID"} and s.opened
    with pytest.raises(sealing.SealViolation, match="already opened"):
        s.reveal()
    with pytest.raises(ValueError):
        sealing.commitment({}, b"short")


@pytest.mark.parametrize("payload,msg", [
    ([{"caseId": "a", "input": {}, "expected": 1}], "non-input"),
    ([{"caseId": "a", "input": {"label": 1}}], "answer field"),
    ([{"caseId": "a", "input": {"x": [{"y": {"groundTruth": 1}}]}}], "answer field"),
    ([{"caseId": "a", "input": {"verdict": "VALID"}}], "answer field"),
])
def test_answer_leakage_blocked(payload, msg):
    with pytest.raises(sealing.SealViolation, match=msg):
        sealing.assert_public(payload)


def test_public_payload_accepted_and_deep_nesting_bounded():
    deep = {"caseId": "a", "input": {}}
    cur = deep["input"]
    for _ in range(40):
        cur["n"] = {}
        cur = cur["n"]
    sealing.assert_public([deep, {"caseId": "b", "input": [1, {"ok": True}]}])


@pytest.mark.parametrize("digest", list(sealing.OPENED_HOLDOUTS))
def test_opened_holdouts_rejected(digest):
    with pytest.raises(sealing.SealViolation, match="already opened"):
        sealing.check_fresh(digest)


def test_unopened_digest_accepted_and_register_complete():
    assert sealing.check_fresh("f" * 64)["previouslyOpened"] is False
    pkgs = sorted(v["package"] for v in sealing.OPENED_HOLDOUTS.values())
    assert pkgs == ["B01", "B01", "B02", "B02", "B03", "B03.01"]
