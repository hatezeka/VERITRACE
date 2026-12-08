"""Restricted networking: the nftables egress candidate, loaded in a throw-away network namespace only.

Control (no ruleset) and treatment (ruleset) run in separate fresh namespaces. The host's network
configuration and ruleset are never touched.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import F0402, SERVICE, record

PROBE = Path(__file__).with_name("netns_probe.py")
RULES = F0402 / "deploy" / "veritrace-egress.nft"


def _probe(ruleset: str) -> dict:
    if os.geteuid() != 0 or not shutil.which("unshare") or not shutil.which("nft"):
        pytest.skip("needs root, unshare and nft")
    cp = subprocess.run(["unshare", "-n", sys.executable, "-I", str(PROBE), ruleset, SERVICE], capture_output=True,
                        text=True, timeout=60, cwd="/")
    if cp.returncode != 0:
        pytest.skip(f"network namespace unavailable: {cp.stderr.strip()[:200]}")
    return json.loads(cp.stdout)


def test_egress_candidate_blocks_only_the_service_account_off_loopback():
    control = _probe("-")
    treated = _probe(str(RULES))
    assert control["as_service"] == {"127.0.0.1": "CONNECTED", "10.77.0.1": "CONNECTED"}
    assert treated["as_root"] == {"127.0.0.1": "CONNECTED", "10.77.0.1": "CONNECTED"}
    assert treated["as_service"]["127.0.0.1"] == "CONNECTED"
    assert treated["as_service"]["10.77.0.1"].startswith("REFUSED")
    assert any("packets 1" in ln for ln in treated["counter_line"])
    record("network_restriction_netns.json", {"control_without_ruleset": control, "with_ruleset": treated,
                                              "note": "isolated network namespaces; host ruleset untouched"})
