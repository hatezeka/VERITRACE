"""Release-gate evidence checker semantics."""
import copy
import hashlib

from veritrace_d03 import catalog, gates

GATES = [f"GATE-{i:02d}" for i in range(1, 8)]


def _status(inv, content=None):
    return {g: v["status"] for g, v in gates.assess(inv, content).items()}


def test_requirements_cover_all_canonical_gates():
    req = gates.gate_requirements()
    assert [g["id"] for g in req] == GATES == [g["id"] for g in catalog.release_gates()]
    for g in req:
        assert g["items"], g["id"]


def test_complete_synthetic_inventory_passes():
    inv, content = gates.synthetic_complete_inventory()
    assert set(_status(inv, content).values()) == {"PASS"}


def test_missing_item_blocks_and_propagates():
    inv, content = gates.synthetic_complete_inventory()
    inv = [e for e in inv if e["item"] != "CONTROL:SC-05"]
    st = _status(inv, content)
    assert st["GATE-05"] == "BLOCKED"
    assert st["GATE-01"] == "PASS"
    assert st["GATE-07"] in ("BLOCKED",)


def test_digest_mismatch_fails():
    inv, content = gates.synthetic_complete_inventory()
    ev = next(e for e in inv if e["artifact"].get("path") in content)
    content = dict(content)
    content[ev["artifact"]["path"]] = b"tampered"
    assert "FAIL" in _status(inv, content).values() or "BLOCKED" in _status(inv, content).values()
    states = gates.assess(inv, content)
    assert any(i["state"] == "INVALID" and "digest" in i["reason"] for g in states.values() for i in g["itemStates"])


def test_harness_evidence_not_eligible_for_formal_control():
    inv, content = gates.synthetic_complete_inventory()
    inv = copy.deepcopy(inv)
    for e in inv:
        if e["item"] == "CONTROL:SC-01":
            e["evidenceClass"] = "CONTROLLED_SYNTHETIC_TARGET"
    st = _status(inv, content)
    assert st["GATE-05"] != "PASS"


def test_self_review_rejected():
    req = {"item": "X", "allowedClasses": ["INDEPENDENT_EVALUATOR"]}
    ev = {"item": "X", "status": "PASS", "evidenceClass": "INDEPENDENT_EVALUATOR", "producer": "p1",
          "artifact": {"commit": "a" * 40, "sha256": "b" * 64}, "reviewers": [{"id": "p1", "independent": True, "approved": True}]}
    assert gates.validate_item(req, ev)[0] == "INVALID"
    ev["reviewers"] = [{"id": "r2", "independent": True, "approved": True}]
    assert gates.validate_item(req, ev)[0] == "SATISFIED"
    ev["status"] = "FAIL"
    assert gates.validate_item(req, ev)[0] == "FAILED"
    ev["status"] = "PARTIAL"
    assert gates.validate_item(req, ev)[0] == "INCOMPLETE"
    ev["artifact"] = {"commit": "short", "sha256": "b" * 64}
    assert gates.validate_item(req, ev)[0] == "INVALID"
    assert gates.validate_item(req, None)[0] == "MISSING"


def test_conflicting_duplicates_invalid():
    inv, content = gates.synthetic_complete_inventory()
    dup = copy.deepcopy(next(e for e in inv if e["item"] == "CONTROL:SC-02"))
    dup["status"] = "FAIL"
    assert _status(inv + [dup], content)["GATE-05"] != "PASS"
    same = copy.deepcopy(next(e for e in inv if e["item"] == "CONTROL:SC-02"))
    assert _status(inv + [same], content)["GATE-05"] == "PASS"


def test_actual_repository_never_passes():
    st = _status(gates.actual_inventory())
    assert "PASS" not in st.values()
    harness_pass = {f"SC-{i:02d}": {"status": "PASS", "sha256": hashlib.sha256(b"x").hexdigest()} for i in range(1, 21)}
    st2 = _status(gates.actual_inventory(harness_pass, hashlib.sha256(b"p").hexdigest()))
    assert "PASS" not in st2.values(), "harness PASS must not satisfy a formal gate"


def test_prerequisite_gates_follow_roadmap():
    pre = gates.prerequisite_gates()
    assert "GATE-05" in pre["GATE-06"] or "GATE-04" in pre["GATE-05"]
