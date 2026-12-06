"""Digest helpers. Canonical JSON for D03 outcome digests uses RFC 8785 (rfc8785)."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import rfc8785


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj: Any) -> bytes:
    return rfc8785.dumps(obj)


def digest_obj(obj: Any) -> str:
    return sha256_bytes(canonical(obj))


def tree_digest(root: Path, files: list[Path]) -> dict[str, str]:
    """Return {relative path: sha256} for the given files, sorted."""
    out: dict[str, str] = {}
    for f in sorted(files):
        out[f.relative_to(root).as_posix()] = sha256_file(f)
    return out
