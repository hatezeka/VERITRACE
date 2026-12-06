"""Evidence manifest: identities, digests and environment, with deterministic fields separated from measurements."""
from __future__ import annotations

import datetime as dt
import importlib.metadata as md
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

from . import FRAMEWORK_ID, __version__
from .catalog import PKG_ROOT, pins, repo_root
from .digests import digest_obj, sha256_file

LOCKED = ["cryptography", "rfc8785", "cffi", "pycparser", "pytest", "hypothesis", "coverage"]
MEASUREMENT_FILES = {"performance.json", "report.md"}          # timing measurements
PER_RUN_SALTED_FILES = {"secrets-repo-scan.json", "secrets-own-output-scan.json"}  # per-run salted fingerprints
NON_DETERMINISTIC = MEASUREMENT_FILES | PER_RUN_SALTED_FILES


def _git(*a):
    r = subprocess.run(["git", "-C", str(repo_root()), *a], capture_output=True, timeout=30)
    return r.stdout.decode().strip()


def implementation_digest() -> dict:
    files = sorted([*(PKG_ROOT / "src").rglob("*.py"), *(PKG_ROOT / "configs").glob("*.json"), *(PKG_ROOT / "schemas").glob("*.json"),
                    PKG_ROOT / "requirements.lock", PKG_ROOT / "requirements-dev.lock"])
    per = {f.relative_to(PKG_ROOT).as_posix(): sha256_file(f) for f in files}
    targets = {k: v for k, v in per.items() if "/targets/" in k}
    return {"files": per, "implementationDigest": digest_obj(per), "fixtureTargetsDigest": digest_obj(targets)}


def environment() -> dict:
    deps = {}
    for n in LOCKED:
        try:
            deps[n] = md.version(n)
        except md.PackageNotFoundError:
            deps[n] = None
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        bundled = backend.openssl_version_text()
    except Exception:  # pragma: no cover
        bundled = None
    import ssl
    return {"python": sys.version.split()[0], "implementation": platform.python_implementation(),
            "platform": platform.platform(), "machine": platform.machine(), "cpuCount": os.cpu_count(),
            "dependencies": deps, "cryptographyBundledOpenSSL": bundled, "stdlibSslOpenSSL": ssl.OPENSSL_VERSION}


def write(out: Path, started: str, config: dict) -> dict:
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name not in ("manifest.json", "manifest.json.sha256"))
    outputs = {p.relative_to(out).as_posix(): sha256_file(p) for p in files}
    deterministic = {k: v for k, v in outputs.items() if Path(k).name not in NON_DETERMINISTIC}
    impl = implementation_digest()
    man = {
        "framework": FRAMEWORK_ID, "version": __version__,
        "evaluator": "D03 framework (cloud workspace session; not an independent evaluator)",
        "target": "Controlled synthetic fixture targets and local reference computations (no integrated product)",
        "sourceCommit": _git("rev-parse", "HEAD"), "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "workingTreeDirty": bool(_git("status", "--porcelain", "--", str(PKG_ROOT))),
        "baselineCommit": pins()["baselineCommit"], "canonicalSourcePins": pins()["pins"],
        "implementationDigest": impl["implementationDigest"], "fixtureTargetsDigest": impl["fixtureTargetsDigest"],
        "implementationFiles": impl["files"],
        "configDigest": digest_obj(config), "config": config,
        "outputs": outputs,
        "deterministicOutputsDigest": digest_obj(deterministic),
        "measurementFiles": sorted(k for k in outputs if Path(k).name in MEASUREMENT_FILES),
        "perRunSaltedFiles": sorted(k for k in outputs if Path(k).name in PER_RUN_SALTED_FILES),
        "environment": environment(),
        "timestamps": {"started": started, "finished": dt.datetime.now(dt.timezone.utc).isoformat()},
        "note": "Deterministic outputs exclude timing measurements and per-run salted fingerprints, which are listed separately. Same-workspace reruns are not independent-machine reproduction.",
    }
    text = json.dumps(man, indent=1, sort_keys=True)
    (out / "manifest.json").write_text(text)
    import hashlib
    (out / "manifest.json.sha256").write_text(hashlib.sha256(text.encode()).hexdigest() + "  manifest.json\n")
    return man


def verify(out: Path) -> dict:
    import hashlib
    text = (out / "manifest.json").read_text()
    want = (out / "manifest.json.sha256").read_text().split()[0]
    man = json.loads(text)
    bad = [k for k, v in man["outputs"].items() if not (out / k).is_file() or sha256_file(out / k) != v]
    extra = [p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()
             and p.name not in ("manifest.json", "manifest.json.sha256") and p.relative_to(out).as_posix() not in man["outputs"]]
    return {"manifestDigestOk": hashlib.sha256(text.encode()).hexdigest() == want, "mismatched": bad, "unlisted": extra,
            "ok": hashlib.sha256(text.encode()).hexdigest() == want and not bad and not extra}
