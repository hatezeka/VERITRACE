"""Budget-enforced, digest-verified acquisition of the qualified B02 sources.

Usage: python -m veritrace_b02.acquire --data-dir data [--record]

Downloads go to a temporary file, are hashed, checked against the pinned SHA-256 (when pinned) and only
then renamed into place. A ledger (data/ACQUISITION_LEDGER.json) records bytes, digests and timestamps so
the aggregate Package B budget remains auditable. Nothing downloaded is executed or deserialized here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

from .sources import ARTIFACTS, B01_CONSUMED_BYTES, DOWNLOAD_BUDGET_BYTES

MAX_SINGLE_ARTIFACT = 128 * 1024**2


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ledger_path(data_dir: Path) -> Path:
    return data_dir / "ACQUISITION_LEDGER.json"


def load_ledger(data_dir: Path) -> dict:
    p = _ledger_path(data_dir)
    if p.exists():
        return json.loads(p.read_text())
    return {"budgetBytes": DOWNLOAD_BUDGET_BYTES, "b01ConsumedBytes": B01_CONSUMED_BYTES, "entries": []}


def fetch(name: str, data_dir: Path, ledger: dict) -> dict:
    art = ARTIFACTS[name]
    dest = data_dir / "raw" / name
    if dest.exists():
        digest = sha256_file(dest)
        if art.sha256 and digest != art.sha256:
            raise RuntimeError(f"{name}: local digest {digest} != pinned {art.sha256}")
        return {"name": name, "sha256": digest, "bytes": dest.stat().st_size, "reused": True}
    consumed = B01_CONSUMED_BYTES + sum(e["bytes"] for e in ledger["entries"])
    remaining = DOWNLOAD_BUDGET_BYTES - consumed
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    h = hashlib.sha256()
    n = 0
    req = urllib.request.Request(art.url, headers={"User-Agent": "veritrace-b02-research/0.1"})
    with urllib.request.urlopen(req, timeout=120) as r, tmp.open("wb") as out:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > min(remaining, MAX_SINGLE_ARTIFACT):
                out.close()
                tmp.unlink()
                raise RuntimeError(f"{name}: download would exceed budget/limit after {n} bytes")
            h.update(chunk)
            out.write(chunk)
    digest = h.hexdigest()
    if art.sha256 and digest != art.sha256:
        tmp.unlink()
        raise RuntimeError(f"{name}: digest {digest} != pinned {art.sha256}")
    os.replace(tmp, dest)
    entry = {"name": name, "dataset": art.dataset, "url": art.url, "sha256": digest, "bytes": n,
             "retrievedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "reused": False}
    ledger["entries"].append(entry)
    return entry


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    ap.add_argument("names", nargs="*")
    a = ap.parse_args(argv)
    a.data_dir.mkdir(parents=True, exist_ok=True)
    ledger = load_ledger(a.data_dir)
    for name in a.names or list(ARTIFACTS):
        e = fetch(name, a.data_dir, ledger)
        print(json.dumps(e))
        _ledger_path(a.data_dir).write_text(json.dumps(ledger, indent=1))
    total = B01_CONSUMED_BYTES + sum(e["bytes"] for e in ledger["entries"])
    print(json.dumps({"aggregateConsumedBytes": total, "budgetBytes": DOWNLOAD_BUDGET_BYTES}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
