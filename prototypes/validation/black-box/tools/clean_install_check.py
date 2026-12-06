"""Clean installation check of the D02 framework itself (BB-16 applied to the evaluator).

Creates a fresh virtual environment in a temporary directory, installs ONLY the hash-pinned runtime
lock (pip --require-hashes --only-binary :all:), exposes the framework source through a .pth file,
then verifies: every evaluator module imports with runtime dependencies only (no undeclared
dependency), dev tools are absent, the CLI validates configuration and source pins, and a scenario
run reproduces the result digest produced by the invoking interpreter.

Requires access to the package index for the pinned wheels. Usage:
    python tools/clean_install_check.py [--scenario BB-04] [--out FILE]"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sh(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, check=False, **kw)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="BB-04")
    ap.add_argument("--out")
    args = ap.parse_args()
    checks, t0 = [], time.monotonic()
    lock = ROOT / "requirements.lock"
    with tempfile.TemporaryDirectory(prefix="d02-clean-") as td:
        venv = Path(td) / "venv"
        r = sh([sys.executable, "-m", "venv", str(venv)])
        checks.append({"name": "venv-created", "ok": r.returncode == 0})
        py = str(venv / "bin" / "python")
        r = sh([py, "-m", "pip", "install", "--no-cache-dir", "--require-hashes", "--only-binary", ":all:", "--no-deps",
                "-r", str(lock)])
        checks.append({"name": "runtime-lock-installed-with-hashes", "ok": r.returncode == 0,
                       "detail": r.stdout.strip().splitlines()[-1:] + r.stderr.strip().splitlines()[-3:]})
        purelib = sh([py, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"]).stdout.strip()
        Path(purelib, "veritrace_d02_src.pth").write_text(str(ROOT / "src") + "\n")
        r = sh([py, "-m", "pip", "check"])
        checks.append({"name": "pip-check-consistent", "ok": r.returncode == 0, "detail": r.stdout.strip()[:200]})
        freeze = sh([py, "-m", "pip", "freeze", "--all"]).stdout.split()
        declared = {line.split("==")[0].lower() for line in lock.read_text().splitlines()
                    if "==" in line and not line.startswith("#")}
        installed = {x.split("==")[0].lower() for x in freeze if "==" in x} - {"pip", "setuptools", "wheel"}
        checks.append({"name": "installed-equals-declared", "ok": installed == declared,
                       "detail": {"undeclared": sorted(installed - declared), "missing": sorted(declared - installed)}})
        mods = sorted("veritrace_d02." + ".".join(p.relative_to(ROOT / "src" / "veritrace_d02").with_suffix("").parts)
                      for p in (ROOT / "src" / "veritrace_d02").rglob("*.py") if p.name not in ("__main__.py",))
        mods = [m.replace(".__init__", "") for m in mods]
        code = "import importlib,sys\nbad=[]\nfor m in sys.argv[1:]:\n    try: importlib.import_module(m)\n" \
               "    except Exception as e: bad.append((m, type(e).__name__, str(e)))\nprint(bad)\nsys.exit(1 if bad else 0)"
        r = sh([py, "-I", "-c", code, *mods])
        checks.append({"name": "all-modules-import-with-runtime-deps-only", "ok": r.returncode == 0, "modules": len(mods),
                       "detail": r.stdout.strip()[:400]})
        r = sh([py, "-I", "-c", "import hypothesis"])
        checks.append({"name": "dev-dependencies-absent", "ok": r.returncode != 0})
        for cmd in (["validate-config"], ["verify-pins"], ["selftest"]):
            r = sh([py, "-I", "-m", "veritrace_d02", *cmd], timeout=600)
            checks.append({"name": f"cli-{cmd[0]}", "ok": r.returncode == 0, "detail": r.stderr.strip()[-200:]})
        outs = {}
        for label, interp in (("clean", py), ("invoking", sys.executable)):
            od = Path(td) / f"out-{label}"
            env = None if label == "clean" else {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
            argv = [interp] + (["-I"] if label == "clean" else []) + ["-m", "veritrace_d02", "run", "--scenario", args.scenario,
                                                                     "--variants", "1", "--out", str(od)]
            r = sh(argv, timeout=900, env=env)
            res = od / "results" / f"{args.scenario}.json"
            outs[label] = json.loads(res.read_text())["resultDigest"] if res.exists() else None
        checks.append({"name": f"{args.scenario}-result-digest-reproduced-in-clean-env", "ok": outs["clean"] is not None
                       and outs["clean"] == outs["invoking"], "detail": outs})
    rep = {"schema": "veritrace-d02-clean-install/1", "status": "PASS" if all(c["ok"] for c in checks) else "FAIL",
           "python": platform.python_version(), "lockSha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
           "platformTag": sysconfig.get_platform(), "seconds": round(time.monotonic() - t0, 1), "checks": checks}
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({"status": rep["status"], "checks": [(c["name"], c["ok"]) for c in checks]}, indent=1))
    return 0 if rep["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
