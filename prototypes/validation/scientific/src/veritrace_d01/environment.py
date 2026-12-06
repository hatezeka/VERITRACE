"""Runtime environment capture for manifests and benchmarks (no secrets, no host paths beyond the repo)."""
from __future__ import annotations

import os
import platform
import sys
from importlib import metadata

from .repo import current_branch, head_commit

TRACKED_DISTRIBUTIONS = ("cryptography", "cffi", "pytest", "hypothesis", "coverage")


def dependency_identities() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for name in TRACKED_DISTRIBUTIONS:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    try:
        from cryptography.hazmat.backends.openssl import backend  # noqa: PLC0415

        out["openssl"] = backend.openssl_version_text()
    except Exception:  # pragma: no cover - cryptography absent
        out["openssl"] = None
    return out


def cpu_model() -> str | None:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        return None
    return None


def memory_available_bytes() -> int | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        return None
    return None


def capture() -> dict:
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpuModel": cpu_model(),
        "logicalCpus": os.cpu_count(),
        "affinityCpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "memoryAvailableBytes": memory_available_bytes(),
        "dependencies": dependency_identities(),
        "gitHead": head_commit(),
        "gitBranch": current_branch(),
        "hashSeed": os.environ.get("PYTHONHASHSEED"),
    }
