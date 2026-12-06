"""Freeze-then-open discipline for held-out test partitions.

``freeze`` records the frozen configuration (model selection, taxonomy, label mapping, metric definitions)
and the digest of every source file *before* any test scoring. ``open_sealed`` refuses unless a freeze
record exists and the code digest is unchanged, and it logs every opening. A second opening is permitted
only as an explicitly labelled reproduction run, whose results must equal the first.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

SRC = Path(__file__).parent
# Files whose behaviour determines extraction or scoring. Reporting/CLI/benchmark code is excluded so that
# fixes there do not invalidate a freeze; any change to these files does.
FROZEN_FILES = ["__init__.py", "document.py", "indicators.py", "entities.py", "perceptron.py", "context.py",
                "relations.py", "pipeline.py", "intervals.py", "corpora.py", "metrics.py", "resources/icann_tlds.json"]


def code_digest() -> str:
    h = hashlib.sha256()
    for p in [SRC / f for f in FROZEN_FILES]:
        h.update(p.relative_to(SRC).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
    return h.hexdigest()


def freeze(run_dir: Path, name: str, payload: dict) -> dict:
    run_dir.mkdir(parents=True, exist_ok=True)
    rec = {"name": name, "frozenUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "codeDigest": code_digest(), "payload": payload}
    rec["payloadSha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    p = run_dir / f"FREEZE_{name}.json"
    if p.exists():
        old = json.loads(p.read_text())
        if old["payloadSha256"] != rec["payloadSha256"] or old["codeDigest"] != rec["codeDigest"]:
            raise RuntimeError(f"freeze record {p} exists with different content; refusing to overwrite")
        return old
    p.write_text(json.dumps(rec, indent=1, sort_keys=True))
    return rec


def open_sealed(run_dir: Path, name: str, reproduction: bool = False) -> dict:
    p = run_dir / f"FREEZE_{name}.json"
    if not p.exists():
        raise RuntimeError("no freeze record: sealed test cannot be opened")
    rec = json.loads(p.read_text())
    if rec["codeDigest"] != code_digest():
        raise RuntimeError("code changed after freeze: sealed test cannot be opened")
    log = run_dir / f"OPENINGS_{name}.json"
    events = json.loads(log.read_text()) if log.exists() else []
    if events and not reproduction:
        raise RuntimeError("sealed test already opened; only a labelled reproduction run is permitted")
    events.append({"openedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "kind": "REPRODUCTION" if events else "PRIMARY"})
    log.write_text(json.dumps(events, indent=1))
    return rec
