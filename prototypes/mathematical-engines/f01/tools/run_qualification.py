"""F01 qualification runner: produces F01_TEST_RESULTS.json from ACTUAL runs (nothing is hand-entered).

Runs, each in its own interpreter as published:
  1. the historical C01, C02 and C03 suites at the reference commit (a separate checkout, --baseline-dir);
  2. the same, unchanged suites at the F01 head (this tree);
  3. the F01 suites;
  4. the F01 mutation check (f01/tools/mutation_f01.py).

Hypothesis 6.170.28 and rfc8785 0.1.4 cannot be installed in the F01 workspace; when absent, the labelled
compatibility tools in f01/tools/compat are put on the path and their identities are recorded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ENGINES = Path(__file__).resolve().parents[2]
COMPAT = ENGINES / "f01" / "tools" / "compat"


def have(mod: str) -> bool:
    return subprocess.run([sys.executable, "-c", f"import {mod}"], capture_output=True).returncode == 0


def pythonpath(root: Path) -> str:
    parts = []
    if not have("hypothesis"):
        parts.append(str(COMPAT))
    if not have("rfc8785"):
        parts.append(str(COMPAT / "rfc8785_substitute"))
    parts += [str(root / "src"), str(root / "c02" / "src"), str(root / "c03" / "src")]
    return os.pathsep.join(parts)


def pytest_run(root: Path, target: str, extra_env: dict | None = None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        xml = Path(tmp) / "r.xml"
        env = dict(os.environ, PYTHONPATH=pythonpath(root), PYTHONDONTWRITEBYTECODE="1", **(extra_env or {}))
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}",
                            target], cwd=root, capture_output=True, env=env, timeout=3600)
        tree = ET.parse(xml).getroot()
        suite = tree if tree.tag == "testsuite" else tree.find("testsuite")
        failed, skipped = [], []
        for case in suite.iter("testcase"):
            name = f"{case.get('classname')}::{case.get('name')}"
            if case.find("failure") is not None or case.find("error") is not None:
                failed.append(name)
            elif case.find("skipped") is not None:
                skipped.append({"test": name, "reason": (case.find("skipped").get("message") or "")[:200]})
        return {"target": target, "exit": p.returncode, "tests": int(suite.get("tests")),
                "failures": int(suite.get("failures")) + int(suite.get("errors")), "skipped": len(skipped),
                "passed": int(suite.get("tests")) - int(suite.get("failures")) - int(suite.get("errors"))
                - int(suite.get("skipped")), "failed_tests": sorted(failed), "skipped_tests": skipped,
                "seconds": float(suite.get("time"))}


def git(root: Path, *args) -> str:
    p = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else f"UNAVAILABLE ({p.stderr.strip()[:80]})"


def env_record() -> dict:
    import importlib
    rec = {"python": platform.python_version(), "platform": platform.platform(),
           "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
           if shutil.which("node") else None}
    try:
        crypto = importlib.import_module("cryptography")
        from cryptography.hazmat.backends.openssl import backend
        rec["cryptography"] = crypto.__version__
        rec["openssl"] = backend.openssl_version_text()
    except Exception as e:  # noqa: BLE001
        rec["cryptography"] = f"UNAVAILABLE {e}"
    rec["hypothesis"] = "installed" if have("hypothesis") else "ABSENT -> f01/tools/compat/hypothesis (" + \
        "veritrace-f01-hypothesis-compat/1, no shrinking, seeded draws)"
    rec["rfc8785"] = "installed" if have("rfc8785") else (
        "ABSENT -> f01/tools/compat/rfc8785_substitute/rfc8785.py sha256 "
        + hashlib.sha256((COMPAT / "rfc8785_substitute" / "rfc8785.py").read_bytes()).hexdigest())
    rec["coverage"] = "installed" if have("coverage") else "ABSENT (coverage not measured)"
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline-dir", type=Path, required=True, help="checkout of the reference commit")
    ap.add_argument("--product-src", type=Path, help="product/src of a product checkout (Keccak differential)")
    ap.add_argument("--mutation", type=Path, help="mutation results JSON from mutation_f01.py")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    base_engines = a.baseline_dir / "prototypes" / "mathematical-engines"
    out = {"generator": "f01/tools/run_qualification.py", "environment": env_record(),
           "baseline": {"commit": git(a.baseline_dir, "rev-parse", "HEAD"), "suites": {}},
           "head": {"commit": git(ENGINES, "rev-parse", "HEAD"), "worktree_clean": git(ENGINES, "status", "--porcelain") == "",
                    "suites": {}}}
    for s in ("tests", "c02/tests", "c03/tests"):
        out["baseline"]["suites"][s] = pytest_run(base_engines, s)
        out["head"]["suites"][s] = pytest_run(ENGINES, s)
    extra = {"VERITRACE_PRODUCT_SRC": str(a.product_src)} if a.product_src else None
    out["f01"] = pytest_run(ENGINES, "f01/tests", extra)
    if a.mutation and a.mutation.exists():
        out["mutation"] = json.loads(a.mutation.read_text())
    a.out.write_text(json.dumps(out, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    print(json.dumps({k: (v["suites"] if isinstance(v, dict) and "suites" in v else None) for k, v in out.items()
                      if k in ("baseline", "head")}, indent=0)[:4000])
    print("F01:", {k: out["f01"][k] for k in ("tests", "passed", "failures", "skipped")})
    return 0


if __name__ == "__main__":
    sys.exit(main())
