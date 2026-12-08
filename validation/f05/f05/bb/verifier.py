"""Run the candidate's independent verifier CLI as a separate, scrubbed process (black-box)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run(product_dir: Path, package: bytes, trust: dict, *, profile: str | None = None, offline=False,
        workdir: Path | None = None) -> dict:
    wd = Path(tempfile.mkdtemp(prefix="f05v-", dir=workdir))
    pk, tr, out = wd / "package.zip", wd / "trust.json", wd / "report.json"
    pk.write_bytes(package)
    tr.write_text(json.dumps(trust))
    argv = [sys.executable, "-s", "-m", "veritrace_verify", "verify", str(pk), "--trust", str(tr), "--format", "json",
            "--out", str(out)]
    if profile:
        argv += ["--profile", profile]
    if offline:
        argv.append("--offline")
    env = {"PYTHONPATH": str(product_dir / "src"), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}
    t0 = time.perf_counter()
    p = subprocess.run(argv, capture_output=True, env=env, cwd=wd, timeout=180)
    ms = (time.perf_counter() - t0) * 1e3
    rep = json.loads(out.read_text()) if out.exists() else {}
    checks = {c["id"]: {"outcome": c["outcome"], "reason": c.get("reason")} for c in rep.get("checks", [])}
    escaped = [str(x) for x in wd.parent.glob("escape*")]
    return {"exit": p.returncode, "disposition": rep.get("disposition"), "genuine_anchoring": rep.get("genuine_anchoring"),
            "checks": checks, "ms": round(ms, 1), "stderr": p.stderr.decode(errors="replace")[-400:],
            "escapedFiles": escaped}


def outcome(rep: dict, check_id: str) -> str | None:
    return (rep["checks"].get(check_id) or {}).get("outcome")
