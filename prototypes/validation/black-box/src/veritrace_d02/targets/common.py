"""Target-side helpers. Independent from evaluator oracles (no imports from veritrace_d02.oracles)."""
from __future__ import annotations

import base64
import hashlib
import json
import os


def b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_id(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


class Base:
    TARGET_ID = "fixture"

    def __init__(self, ctx):
        self.ctx = ctx
        self.setup()

    def setup(self) -> None:
        pass

    def handle(self, op: str, payload: dict, meta: dict) -> dict:
        fn = getattr(self, f"op_{op}", None)
        if fn is None:
            return {"result": "UNSUPPORTED_OPERATION"}
        return fn(payload, meta)


class FileState:
    """Durable JSON state in the evaluator-owned per-case directory (atomic replace)."""

    def __init__(self, state_dir: str, name: str = "state.json"):
        self.path = os.path.join(state_dir, name)

    def load(self, default):
        try:
            with open(self.path, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default

    def save(self, value) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(value, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
