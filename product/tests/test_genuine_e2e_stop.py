"""Synthetic stop-rule checks for the genuine workflow driver."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/e2e_workflow.py"
spec = importlib.util.spec_from_file_location("c0_genuine_workflow", SCRIPT)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


@pytest.mark.parametrize("batch_anchoring, expected_gets", [(True, ["/health/ready"]),
                         (False, ["/health/ready", "/api/v1/evidence"])])
def test_genuine_check_failure_stops_before_any_post(monkeypatch, tmp_path, batch_anchoring, expected_gets):
    ready = {"dependencies": {
        "registry": {"status": "UP", "genuine_compellio": True, "batch_anchoring": batch_anchoring},
        "migrations": {"status": "CURRENT"},
        "chain_trust": {"status": "PINNED", "genesis_observed": "MATCHES_PIN"},
    }}
    credentials = tmp_path / "credentials.json"
    credentials.write_text("{}")
    out = tmp_path / "run"
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--credentials", str(credentials),
                                     "--trust", str(tmp_path / "trust.json"), "--out", str(out),
                                     "--require-genuine"])
    requests = []

    def http(self, method, path, *args, **kwargs):
        requests.append((method, path))
        return 200, json.dumps(ready).encode() if path == "/health/ready" else b"{}", {}

    monkeypatch.setattr(driver.Run, "http", http)
    with pytest.raises(SystemExit, match="STOP: genuine workflow check failed"):
        driver.main()
    assert requests == [("GET", received) for received in expected_gets]
    last = json.loads((out / "steps.jsonl").read_text().splitlines()[-1])
    assert last["result"] == "FAIL"


def test_genuine_driver_preserves_existing_output(monkeypatch, tmp_path):
    marker = tmp_path / "existing.txt"
    marker.write_text("retain")
    monkeypatch.setattr(driver.shutil, "rmtree", lambda *args: pytest.fail("existing output would be deleted"))
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--credentials", str(marker),
                                     "--trust", str(marker), "--out", str(tmp_path), "--require-genuine"])
    with pytest.raises(SystemExit, match="requires a fresh output directory"):
        driver.main()
    assert marker.read_text() == "retain"
