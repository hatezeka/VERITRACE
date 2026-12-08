"""Static checks of deployment files, and the reproduction of the F04 unit defect.

Static results are never counted as runtime acceptance; they are recorded as STATIC in the evidence.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import F0402, PRODUCT, REPO, record

F04_UNIT = REPO / "security" / "f04" / "deploy" / "veritrace-api.service"
F0402_UNIT = F0402 / "deploy" / "veritrace-api.service"
RESULTS: dict = {}


def _unit_value(text: str, key: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", text)
    return [ln.split("=", 1)[1].strip() for ln in joined.splitlines() if ln.startswith(key + "=")]


def test_f04_unit_execstart_cannot_import_the_product():
    """DEPLOY-DEF-01: F04's ExecStart uses `python3 -I`, which ignores the unit's PYTHONPATH. Reproduced by running
    the same command line with the unit's WorkingDirectory and PYTHONPATH mapped onto this checkout."""
    text = F04_UNIT.read_text()
    exec_start = _unit_value(text, "ExecStart")[0].split()
    pythonpath = [v for v in _unit_value(text, "Environment") if v.startswith("PYTHONPATH=")][0]
    assert exec_start[1] == "-I" and pythonpath == "PYTHONPATH=/opt/veritrace/product/src"
    cmd = [shutil.which("python3")] + exec_start[1:]
    cmd[cmd.index("--port") + 1] = "18998"
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(PRODUCT / "src"), "MALLOC_ARENA_MAX": "2"}
    cp = subprocess.run(cmd, cwd=str(PRODUCT), env=env, capture_output=True, text=True, timeout=30)
    assert cp.returncode != 0 and "No module named 'veritrace'" in cp.stderr
    RESULTS["DEPLOY-DEF-01"] = {"f04_exec_start": " ".join(exec_start), "environment": pythonpath,
                                "observed": cp.stderr.strip().splitlines()[-1], "exit_code": cp.returncode}


def test_f0402_unit_static_verification():
    if not shutil.which("systemd-analyze"):
        pytest.skip("systemd-analyze unavailable")
    v = subprocess.run(["systemd-analyze", "verify", str(F0402_UNIT)], capture_output=True, text=True)
    s = subprocess.run(["systemd-analyze", "security", "--offline=true", str(F0402_UNIT)], capture_output=True,
                       text=True)
    m = re.search(r"Overall exposure level for \S+: ([0-9.]+)", s.stdout)
    assert v.returncode == 0, v.stderr
    assert m and float(m.group(1)) <= 2.0, s.stdout[-500:]
    text = F0402_UNIT.read_text()
    assert not _unit_value(text, "EnvironmentFile") and _unit_value(text, "LoadCredential")[0].startswith("veritrace.env:")
    assert "VT_DEPLOY_PG_WAIVER" not in "\n".join(_unit_value(text, "Environment"))
    b = subprocess.run(["systemd-analyze", "verify", str(F0402 / "deploy" / "veritrace-backup.service"),
                        str(F0402 / "deploy" / "veritrace-backup.timer")], capture_output=True, text=True)
    assert b.returncode == 0, b.stderr
    RESULTS["systemd_static"] = {"status": "STATIC (no PID 1 systemd; unit never started)",
                                 "verify_exit": v.returncode, "exposure": float(m.group(1)),
                                 "backup_units_verify_exit": b.returncode,
                                 "systemd": subprocess.run(["systemd-analyze", "--version"], capture_output=True,
                                                           text=True).stdout.splitlines()[0]}


def test_reverse_proxy_candidate_is_not_verified_here():
    if shutil.which("nginx"):
        pytest.skip("nginx present: run the proxy qualification instead")
    RESULTS["nginx_reverse_proxy"] = "NOT_VERIFIED: nginx is not installed in this workspace; not loaded or tested"


def test_zz_record():
    record("deploy_static.json", RESULTS)
