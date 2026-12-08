#!/usr/bin/env python3
"""Run declared VERITRACE test entry points from immutable commits, offline.

For every suite in entry_points.json the runner:
  1. resolves the declared branch to a commit (or uses the pinned commit) and
     records the tree hash of the suite path;
  2. extracts exactly that path with `git archive` into a fresh directory
     outside the repository (no checkout, no worktree, no Git state change);
  3. runs the declared command with package indexes and proxies disabled;
  4. records exit status, duration, the last summary line and a SHA-256 of the
     full console log.

It never pushes, never writes to the repository and never contacts a network on
purpose. Suites whose declared prerequisites are missing are reported
PREREQUISITE_MISSING instead of being run with substitutes.

Usage:
    python3 -I run_entry_points.py --repo <clone> --manifest entry_points.json \
        --work /tmp/vt-entry --out results.json [--only ID ...]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import io
import time
from pathlib import Path

SUMMARY_RE = re.compile(r"(\d+ passed[^\n]*|\d+ failed[^\n]*|Ran \d+ tests? in [^\n]*|^OK[^\n]*$|^FAILED \([^\n]*\)$|Tests? +\d+[^\n]*)", re.M)


def git(repo: Path, *args: str, binary: bool = False):
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return out.stdout if binary else out.stdout.decode().strip()


def resolve(repo: Path, suite: dict) -> tuple[str, str]:
    commit = suite.get("commit")
    ref = suite.get("ref")
    if ref:
        resolved = git(repo, "rev-parse", f"refs/remotes/origin/{ref}")
        if commit and resolved != commit:
            raise RuntimeError(f"{ref} moved: pinned {commit}, now {resolved}")
        commit = resolved
    tree = git(repo, "rev-parse", f"{commit}:{suite['path']}")
    return commit, tree


def missing_prereqs(suite: dict) -> list[str]:
    missing = []
    for mod in suite.get("pythonModules", []):
        if importlib.util.find_spec(mod) is None:
            missing.append(f"python:{mod}")
    for exe in suite.get("executables", []):
        if shutil.which(exe) is None:
            missing.append(f"exe:{exe}")
    for d in suite.get("directories", []):
        if not Path(d).is_dir():
            missing.append(f"dir:{d}")
    return missing


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    work = Path(args.work).resolve()
    if str(work).startswith(str(repo)):
        print("work directory must be outside the repository", file=sys.stderr)
        return 64
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    results = []
    for suite in manifest["suites"]:
        if args.only and suite["id"] not in args.only:
            continue
        rec = {"id": suite["id"], "ref": suite.get("ref"), "path": suite["path"], "command": suite["command"]}
        try:
            commit, tree = resolve(repo, suite)
            rec.update(commit=commit, pathTree=tree)
        except Exception as exc:  # noqa: BLE001
            rec.update(status="UNRESOLVED", detail=str(exc))
            results.append(rec)
            continue
        versions = {}
        for mod in suite.get("pythonModules", []):
            dist = {"sklearn": "scikit-learn", "jwt": "PyJWT", "multipart": "python-multipart"}.get(mod, mod)
            try:
                from importlib.metadata import version
                versions[mod] = version(dist)
            except Exception:  # noqa: BLE001
                versions[mod] = None
        rec["hostVersions"] = versions
        miss = missing_prereqs(suite)
        if miss:
            rec.update(status="PREREQUISITE_MISSING", missing=miss, note=suite.get("prerequisiteNote", ""))
            results.append(rec)
            continue
        dest = work / suite["id"]
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        data = git(repo, "archive", "--format=tar", commit, suite["extract"] if "extract" in suite else suite["path"], binary=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(dest, filter="data")
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        env.update({
            "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "127.0.0.1,localhost", "PYTHONDONTWRITEBYTECODE": "1",
            "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "npm_config_offline": "true",
        })
        env.update({k: v.replace("{ROOT}", str(dest)) for k, v in suite.get("env", {}).items()})
        cwd = dest / suite.get("cwd", suite["path"])
        t0 = time.monotonic()
        try:
            proc = subprocess.run(suite["command"], shell=True, cwd=cwd, env=env, capture_output=True,
                                  timeout=suite.get("timeoutSeconds", 900))
            out = proc.stdout + proc.stderr
            code = proc.returncode
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"") + (exc.stderr or b"")
            code = "TIMEOUT"
        dur = round(time.monotonic() - t0, 2)
        text = out.decode(errors="replace")
        log = work / f"{suite['id']}.log"
        log.write_text(text, encoding="utf-8")
        summ = SUMMARY_RE.findall(text)
        rec.update(status="PASS" if code == 0 else "FAIL", exitCode=code, seconds=dur,
                   summary=summ[-1].strip() if summ else text.strip().splitlines()[-1][:300] if text.strip() else "",
                   logSha256=hashlib.sha256(out).hexdigest(), logBytes=len(out))
        results.append(rec)
        print(json.dumps({k: rec.get(k) for k in ("id", "status", "exitCode", "seconds", "summary")}), flush=True)
    py = sys.version.split()[0]
    Path(args.out).write_text(json.dumps({
        "record": "P10_ENTRY_POINT_EXECUTION", "python": py, "platform": sys.platform,
        "network": "package indexes and proxies disabled for every suite",
        "results": results,
        "counts": {s: sum(1 for r in results if r["status"] == s) for s in sorted({r["status"] for r in results})},
    }, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
