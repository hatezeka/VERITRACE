"""``scripts/genuine_run_record.py`` labels a run genuine only when every input says so (D-05 record)."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "genuine_run_record.py"
spec = importlib.util.spec_from_file_location("genuine_run_record", SCRIPT)
grr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(grr)

BINDING = {"tar_id": "urn:tar:eip155.31337:0xabc", "registry_version": 1, "chain_id": 31337,
           "contract_address": "0xabc", "block_number": 30, "tx_hash": "0x" + "1" * 64, "status": "VERIFIED",
           "upstream_kind": "GENUINE_LAB", "receipt_status": "SUCCESS", "confirmation_status": "CONFIRMED_LAB_POLICY"}
GENUINE = {
    "readiness": {"version": "t", "dependencies": {
        "registry": {"status": "UP", "genuine_compellio": True, "batch_anchoring": False,
                     "declared_upstream_kind": "GENUINE_LAB", "test_double_observed": False},
        "chain_rpc": {"status": "UP", "chain_id": 31337},
        "chain_trust": {"status": "PINNED", "genesis_observed": "MATCHES_PIN"}}},
    "summary": {"steps": 2, "failures": 0, "genuine_compellio": True, "intent_id": "i"},
    "intent": {"intent_id": "i", "state": "VERIFIED", "reason": "VERIFIED", "upstream_kind": "GENUINE_LAB",
               "genuine_anchor": True, "tar_id": BINDING["tar_id"], "registry_version": 1,
               "payload": {"must": "not be copied"}, "attempts": [{"attempt_no": 1, "kind": "DISPATCH",
                                                                   "http_status": 201}],
               "bindings": [BINDING]},
    "steps": [{"step": "1 application ready", "result": "PASS"}, {"step": "10 verifier", "result": "PASS"}],
    "verify": {"disposition": "VERIFIED", "exit_code": 0, "genuine_anchoring": True, "profile": "anchored"},
}


def _materialize(tmp: Path, data: dict) -> tuple[Path, Path]:
    e2e = tmp / "e2e"
    e2e.mkdir()
    (e2e / "readiness.json").write_text(json.dumps(data["readiness"]))
    (e2e / "summary.json").write_text(json.dumps(data["summary"]))
    (e2e / "intent.json").write_text(json.dumps(data["intent"]))
    (e2e / "steps.jsonl").write_text("".join(json.dumps(s) + "\n" for s in data["steps"]))
    verify = tmp / "verify.json"
    verify.write_text(json.dumps(data["verify"]))
    return e2e, verify


def test_genuine_inputs_produce_a_sanitized_genuine_record(tmp_path):
    e2e, verify = _materialize(tmp_path, GENUINE)
    out = tmp_path / "COMPETITION_GENUINE"
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0", "--out", str(out)]) == 0
    rec = json.loads((out / "RECORD.json").read_text())
    assert rec["label"] == "GENUINE_COMPELLIO_REGISTRY_LOCAL_LAB_CHAIN"
    assert rec["acceptance"] == {"genuine_label_supported": True, "problems": []}
    assert rec["intent"]["bindings"][0]["tx_hash"] == BINDING["tx_hash"]
    assert "payload" not in rec["intent"]  # bodies are never copied, only digests
    sums = (out / "SHA256SUMS").read_text()
    assert "RECORD.json" in sums and "README.md" in sums


@pytest.mark.parametrize("mutate, needle", [
    (lambda d: d["readiness"]["dependencies"]["registry"].update(genuine_compellio=False), "genuine laboratory"),
    (lambda d: d["readiness"]["dependencies"]["registry"].update(batch_anchoring=True), "batch anchoring"),
    (lambda d: d["readiness"]["dependencies"]["chain_trust"].update(genesis_observed="MISMATCH"), "genesis"),
    (lambda d: d["summary"].update(failures=1), "failed expectation"),
    (lambda d: d["intent"].update(upstream_kind="TEST_DOUBLE"), "intent is"),
    (lambda d: d["intent"]["bindings"][0].update(status="MANUAL_REVIEW"), "binding"),
    (lambda d: d["verify"].update(disposition="INCONCLUSIVE"), "verify-commitment"),
])
def test_any_non_genuine_input_refuses_the_genuine_label(tmp_path, mutate, needle):
    data = copy.deepcopy(GENUINE)
    mutate(data)
    e2e, verify = _materialize(tmp_path, data)
    out = tmp_path / "COMPETITION_GENUINE"
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0", "--out", str(out)]) == 1
    assert not out.exists()
    _, problems = grr.build(e2e, verify, 0, rehearsal=False)
    assert any(needle in p for p in problems)


def test_nonzero_verifier_exit_refuses_the_genuine_label(tmp_path):
    e2e, verify = _materialize(tmp_path, GENUINE)
    out = tmp_path / "rec"
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "2", "--out", str(out)]) == 1


def test_rehearsal_is_labelled_and_cannot_use_the_genuine_path(tmp_path):
    data = copy.deepcopy(GENUINE)
    data["intent"]["upstream_kind"] = "TEST_DOUBLE"
    e2e, verify = _materialize(tmp_path, data)
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0",
                     "--out", str(tmp_path / "COMPETITION_GENUINE"), "--rehearsal"]) == 64
    out = tmp_path / "rehearsal"
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0", "--out", str(out),
                     "--rehearsal"]) == 0
    rec = json.loads((out / "RECORD.json").read_text())
    assert rec["label"] == "TEST_DOUBLE_REHEARSAL"
    assert rec["acceptance"]["genuine_label_supported"] is False


def test_secret_like_content_is_never_written(tmp_path):
    data = copy.deepcopy(GENUINE)
    data["intent"]["reason"] = "password=hunter2"
    e2e, verify = _materialize(tmp_path, data)
    with pytest.raises(SystemExit):
        grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0", "--out", str(tmp_path / "o")])
    assert not (tmp_path / "o" / "RECORD.json").exists()


def test_public_testnet_run_is_labelled_as_testnet_not_local_chain(tmp_path):
    """A genuine run on the approved public testnet (PUBLIC_TESTNET_DEPTH, chain 127823) must not be described as
    a local Anvil chain; the label and statement follow the readiness chain trust, and the binding chain must be
    the testnet the readiness reported."""
    data = copy.deepcopy(GENUINE)
    data["readiness"]["dependencies"]["chain_rpc"]["chain_id"] = 127823
    data["readiness"]["dependencies"]["chain_trust"].update(
        confirmation_policy="PUBLIC_TESTNET_DEPTH", min_confirmations=3,
        network="Etherlink Shadownet (BlockJump Getting Started Guide v1.1, p.1 step 6 and p.3)")
    for b in data["intent"]["bindings"]:
        b.update(chain_id=127823, tar_id="urn:tar:eip155.127823:0xabc")
    data["intent"]["tar_id"] = "urn:tar:eip155.127823:0xabc"
    e2e, verify = _materialize(tmp_path, data)
    out = tmp_path / "COMPETITION_TESTNET"
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0", "--out", str(out)]) == 0
    rec = json.loads((out / "RECORD.json").read_text())
    assert rec["label"] == "GENUINE_COMPELLIO_REGISTRY_PUBLIC_TESTNET"
    assert "Etherlink Shadownet" in rec["statement"] and "Anvil" not in rec["statement"]
    readme = (out / "README.md").read_text()
    assert "PUBLIC_TESTNET" in readme and "local Anvil" not in readme


def test_binding_on_another_chain_than_readiness_refuses_the_genuine_label(tmp_path):
    data = copy.deepcopy(GENUINE)
    data["intent"]["bindings"][0]["chain_id"] = 127823
    e2e, verify = _materialize(tmp_path, data)
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0",
                     "--out", str(tmp_path / "COMPETITION_GENUINE")]) == 1


@pytest.mark.parametrize("dirname", ["COMPETITION_GENUINE_PROFILE", "COMPETITION_TESTNET", "competition_genuine_x",
                                     "BCBCTI_PRODUCT_SUBMISSION_GENUINE"])
def test_rehearsal_cannot_use_any_genuine_evidence_path(tmp_path, dirname):
    """Found by VS Code during AUTH-03: the guard compared the exact name COMPETITION_GENUINE only, so a rehearsal
    record could have been written to COMPETITION_GENUINE_PROFILE (or any later genuine record directory)."""
    data = copy.deepcopy(GENUINE)
    data["intent"]["upstream_kind"] = "TEST_DOUBLE"
    e2e, verify = _materialize(tmp_path, data)
    target = tmp_path / "docs" / "evidence" / dirname
    assert grr.main(["--e2e", str(e2e), "--verify", str(verify), "--verify-exit", "0",
                     "--out", str(target), "--rehearsal"]) == 64
    assert not target.exists()
