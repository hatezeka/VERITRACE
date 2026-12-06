"""Clean-install check: fresh venv, hash-verified install from the locks, pip check, test suite.
Usage: python tools/clean_install_check.py --python python3.13 --venv /tmp/x [--skip-tests]"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]


def sh(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.returncode, (p.stdout + p.stderr)[-2000:]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--venv", required=True)
    ap.add_argument("--skip-tests", action="store_true")
    a = ap.parse_args()
    v = Path(a.venv)
    if v.exists():
        print(json.dumps({"error": "venv path exists; refusing to reuse"}))
        return 2
    steps = {}
    steps["venv"] = sh([a.python, "-m", "venv", str(v)])
    py = str(v / "bin" / "python")
    steps["install"] = sh([py, "-m", "pip", "install", "-q", "--require-hashes", "--only-binary", ":all:", "--no-deps",
                           "-r", str(PKG / "requirements.lock"), "-r", str(PKG / "requirements-dev.lock")])
    steps["pip-check"] = sh([py, "-m", "pip", "check"])
    steps["version"] = sh([py, "-c", "import sys,cryptography,rfc8785;print(sys.version.split()[0],cryptography.__version__)"])
    if not a.skip_tests:
        steps["tests"] = sh([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=PKG, env={"PYTHONPATH": str(PKG / "src"), "PATH": "/usr/bin:/bin"})
    res = {k: {"rc": rc, "tail": out.strip().splitlines()[-1] if out.strip() else ""} for k, (rc, out) in steps.items()}
    ok = all(r["rc"] == 0 for r in res.values())
    print(json.dumps({"ok": ok, "steps": res}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
