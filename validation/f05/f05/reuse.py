"""Read-only reuse of the published D01, D02 and D03 validation frameworks at pinned commits.

The frameworks are extracted with ``git archive`` from the pinned commits (never checked out, never
modified) into a scratch directory, and their evaluator-side modules are imported from there. F05 reuses:

* D01 oracles: SHA-256, RFC 8785 JCS (written from the RFC text), RFC 9162 Merkle, Ed25519 + trust store,
  provenance graph algorithms;
* D02 generation (HMAC-keyed opaque identifiers, ``d02-gen-1``), sealing (salted commitments, reveal only
  after every execution) and holdout ledger;
* D03 nearest-rank percentile summaries, secret scanning and static assessors.
"""
from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

PINS = {
    "D01": {"branch": "claude/nice-dirac-5rvncf", "commit": "d9cf9f6", "path": "prototypes/validation/scientific",
            "src": "src"},
    "D02": {"branch": "claude/kind-franklin-cn3oby", "commit": "a5db5bd", "path": "prototypes/validation/black-box",
            "src": "src"},
    "D03": {"branch": "claude/peaceful-ptolemy-gzlkhz", "commit": "3339d8b",
            "path": "prototypes/validation/security-performance", "src": "src"},
}


def _git(repo: Path, *args: str, binary: bool = False):
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return out.stdout if binary else out.stdout.decode().strip()


def full_commit(repo: Path, short: str) -> str:
    return _git(repo, "rev-parse", "--verify", f"{short}^{{commit}}")


def extract(repo: Path, commit: str, path: str, dest: Path) -> dict:
    """Extract ``path`` at ``commit`` into ``dest`` (read-only copy) and return its identity."""
    full = full_commit(repo, commit)
    tree = _git(repo, "rev-parse", f"{full}:{path}")
    data = _git(repo, "archive", "--format=tar", full, path, binary=True)
    marker = dest / ".f05-extracted"
    if not (marker.exists() and marker.read_text() == f"{full} {tree}"):
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            for m in tf.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise RuntimeError(f"unsafe archive member {m.name}")
            tf.extractall(dest, filter="data")
        marker.write_text(f"{full} {tree}")
    return {"commit": full, "path": path, "tree": tree, "archiveSha256": hashlib.sha256(data).hexdigest()}


def load_frameworks(repo: Path, scratch: Path) -> dict:
    """Make D01/D02/D03 importable; return their pinned identities."""
    ids = {}
    for name, pin in PINS.items():
        dest = scratch / name.lower()
        ids[name] = {**extract(repo, pin["commit"], pin["path"], dest), "branch": pin["branch"]}
        src = str(dest / pin["path"] / pin["src"])
        if src not in sys.path:
            sys.path.insert(0, src)
    return ids
