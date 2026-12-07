"""PUB-01 regression: a TEST DOUBLE commitment can never be presented or accepted as genuine.

Covers configuration, gateway classification, evidence presentation, package content, and the
independent verifier's profiles and network-kind handling.
"""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from conftest import ROOT, drain, make_settings
from test_workflow_services import commit, intent_state, login


def test_registry_requires_declared_upstream_kind(lab_env, double):
    with pytest.raises(ValueError, match="upstream_kind"):
        make_settings(lab_env, double, upstream_kind=None)


def test_double_commitment_is_simulated_everywhere(lab_env, services):
    c, eid, iid = commit(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "VERIFIED" and d["upstream_kind"] == "TEST_DOUBLE" and d["genuine_anchor"] is False
    assert d["reason"] == "VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED"
    assert all(b["upstream_kind"] == "TEST_DOUBLE" for b in d["bindings"])
    ev = services.evidence.detail(c.tenant_id, eid)
    assert ev["registry_status"] == "SIMULATED_COMMITMENT_TEST_DOUBLE"
    assert all(not i["genuine_anchor"] for i in ev["registry_intents"])
    listed = {e["evidence_id"]: e for e in services.evidence.list(c.tenant_id)}
    assert listed[eid]["registry_status"] == "SIMULATED_COMMITMENT_TEST_DOUBLE"
    assert "CONFIRMED_COMMITMENT" not in json.dumps(ev, default=str)


def test_double_behind_genuine_declaration_is_never_verified(lab_env, double):
    from veritrace.api import Services
    s = Services(make_settings(lab_env, double, upstream_kind="GENUINE_LAB"))
    try:
        c, eid, iid = commit(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "MANUAL_REVIEW" and d["reason"] == "UPSTREAM_IDENTITY_CONFLICT"
        assert d["genuine_anchor"] is False
        assert s.evidence.detail(c.tenant_id, eid)["registry_status"] == "RECONCILIATION_REQUIRED"
    finally:
        s.db.close()


def test_undeclared_historical_rows_are_not_confirmed():
    from veritrace.evidence import registry_status
    assert registry_status("VERIFIED", "UNDECLARED") == "UNDECLARED_UPSTREAM_NOT_CONFIRMED"
    assert registry_status("VERIFIED", None) == "UNDECLARED_UPSTREAM_NOT_CONFIRMED"
    assert registry_status("VERIFIED", "TEST_DOUBLE") == "SIMULATED_COMMITMENT_TEST_DOUBLE"
    assert registry_status("VERIFIED", "GENUINE_LAB") == "CONFIRMED_COMMITMENT"


@pytest.fixture()
def double_package(lab_env, services, tmp_path):
    c, eid, _ = commit(services)
    drain(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    path = tmp_path / "pkg.zip"
    path.write_bytes(data)
    return path


def run_verifier(pkg: Path, trust: dict, tmp_path: Path, *extra) -> tuple[int, dict]:
    tp = tmp_path / f"trust-{len(list(tmp_path.glob('trust-*')))}.json"
    tp.write_text(json.dumps(trust))
    out = tmp_path / "report.json"
    proc = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "verify", str(pkg), "--trust", str(tp),
                           "--format", "json", "--out", str(out), *extra], capture_output=True,
                          env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}, timeout=120)
    return proc.returncode, json.loads(out.read_text()) if out.exists() else {}


def trust_for(lab_env, double, kind):
    from veritrace.keys import Keyring
    net = {"chain_id": 31337, "rpc_url": double.rpc_url, "expected_code_sha256": double.code_sha256}
    if kind is not None:
        net["kind"] = kind
    return {"schema": "veritrace.verifier-trust/v0", "signing_keys": Keyring(lab_env["data"]).public_trust_entries(),
            "networks": [net]}


def test_package_declares_test_double(double_package):
    with zipfile.ZipFile(double_package) as z:
        obs = json.loads(z.read("registry/01-evidence-manifest/producer-observation.json"))
        inv = json.loads(z.read("veritrace-package.json"))
    assert obs["upstream_kind"] == "TEST_DOUBLE" and obs["genuine_anchor"] is False
    assert all(c["producer_declared_upstream_kind"] == "TEST_DOUBLE" for c in inv["commitments"])


def test_verifier_default_profile_refuses_simulated_anchor(lab_env, double, double_package, tmp_path):
    code, rep = run_verifier(double_package, trust_for(lab_env, double, "TEST_DOUBLE"), tmp_path)
    assert (code, rep["disposition"], rep["genuine_anchoring"]) == (2, "INCONCLUSIVE", False)
    assert any(c["reason"] == "SIMULATED_OR_UNDECLARED_NETWORK" for c in rep["checks"])


def test_verifier_simulated_profile_is_explicit(lab_env, double, double_package, tmp_path):
    code, rep = run_verifier(double_package, trust_for(lab_env, double, "TEST_DOUBLE"), tmp_path,
                             "--profile", "simulated-anchor")
    assert (code, rep["disposition"], rep["genuine_anchoring"]) == (4, "VERIFIED_SIMULATED", False)
    assert "NOT a genuine" in rep["scope"]


def test_verifier_rejects_double_declared_genuine(lab_env, double, double_package, tmp_path):
    for profile in ("anchored", "simulated-anchor"):
        code, rep = run_verifier(double_package, trust_for(lab_env, double, "GENUINE"), tmp_path, "--profile", profile)
        assert (code, rep["disposition"], rep["genuine_anchoring"]) == (1, "FAILED", False), profile
        assert any(c["reason"] == "SIMULATED_NETWORK_DECLARED_GENUINE" for c in rep["checks"])


def test_verifier_undeclared_network_is_not_genuine(lab_env, double, double_package, tmp_path):
    code, rep = run_verifier(double_package, trust_for(lab_env, double, None), tmp_path)
    assert (code, rep["disposition"], rep["genuine_anchoring"]) == (2, "INCONCLUSIVE", False)
