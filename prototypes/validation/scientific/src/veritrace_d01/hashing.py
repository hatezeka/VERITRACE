"""Digest helpers. Manifest digests use a *D01 manifest form* (sorted keys, compact
separators, ASCII escapes). That form is deterministic for the harness's own records;
it is deliberately NOT called RFC 8785 (see oracles.jcs for the RFC 8785 oracle)."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def manifest_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def manifest_digest(obj: Any) -> str:
    return sha256_hex(manifest_bytes(obj))


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)
