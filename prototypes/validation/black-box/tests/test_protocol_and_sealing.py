import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_d02.protocol import FORBIDDEN_KEYS, LeakageError, check_request, resolve_refs
from veritrace_d02.sealing import RevealError, SealedReferences

benign_keys = st.text(alphabet="mnpqrstuvwxyz", min_size=1, max_size=6)
values = st.recursive(st.one_of(st.integers(), st.text(alphabet="mnpqrstuvwxyz", max_size=5)),
                      lambda c: st.dictionaries(benign_keys, c, max_size=3), max_leaves=8)


@settings(max_examples=200, deadline=None)
@given(st.dictionaries(benign_keys, values, max_size=4), st.sampled_from(sorted(FORBIDDEN_KEYS)), st.integers(0, 3))
def test_forbidden_key_rejected_at_any_depth(payload, bad, depth):
    node = {bad.upper(): 1}
    for _ in range(depth):
        node = {"x": [node]}
    check_request({"scenario": "S", "case": "c", "step": 0, "op": "o", "payload": payload, "meta": {}})
    with pytest.raises(LeakageError):
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "o", "payload": {**payload, "zz": node}, "meta": {}})


def test_request_bound_and_shape():
    with pytest.raises(LeakageError):
        check_request(["not", "a", "dict"])
    with pytest.raises(LeakageError):
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "o", "payload": {"b": "x" * (5 * 1024 * 1024)}, "meta": {}})


def test_resolve_refs():
    obs = [{"response": {"a": {"b": [10, 20]}}}]
    assert resolve_refs({"k": {"$fromStep": 0, "path": "a.b.1"}, "l": [1]}, obs) == {"k": 20, "l": [1]}
    assert resolve_refs({"$fromStep": 0, "path": "a.zz.q"}, obs) is None


def test_sealing_lifecycle_and_tamper_evidence():
    refs = {"t1": {"v": 1}, "t2": {"v": 2}}
    s = SealedReferences(refs, b"key")
    with pytest.raises(RevealError):
        s.get("t1")
    with pytest.raises(RevealError):
        s.open(executions_complete=False)
    s.open(executions_complete=True)
    assert s.get("t2") == {"v": 2}
    assert SealedReferences.verify(refs, s.salt_hex(), s.commitment)
    assert not SealedReferences.verify({**refs, "t2": {"v": 3}}, s.salt_hex(), s.commitment)
    assert s.per_case_digest("t1") != s.per_case_digest("t2")
