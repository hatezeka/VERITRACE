"""Third-party known-answer vectors, read from Package C's *published* tree at a pinned
commit and verified against the per-file SHA-256 values in its PROVENANCE.json.

D01 does not copy these files into its own tree; it reads git objects read-only.
"""
from __future__ import annotations

import base64
import json
from functools import lru_cache

from .. import repo
from ..hashing import sha256_hex

VECTOR_COMMIT = "abc5b7a4b4e5594502e04742524b4d075ae79ffb"
VECTOR_ROOT = "prototypes/mathematical-engines/vectors"


class VectorIntegrityError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def provenance() -> dict:
    return json.loads(repo.show_bytes(VECTOR_COMMIT, f"{VECTOR_ROOT}/PROVENANCE.json"))


def load(source: str, rel: str) -> bytes:
    """Load ``third_party/<source>/<rel>`` and verify its recorded SHA-256."""
    record = provenance()["sources"][f"third_party/{source}"]
    expected = record["files"].get(rel)
    if expected is None:
        raise VectorIntegrityError(f"{source}/{rel} not listed in provenance")
    data = repo.show_bytes(VECTOR_COMMIT, f"{VECTOR_ROOT}/third_party/{source}/{rel}")
    if sha256_hex(data) != expected:
        raise VectorIntegrityError(f"{source}/{rel}: digest mismatch")
    return data


def files(source: str) -> list[str]:
    return sorted(provenance()["sources"][f"third_party/{source}"]["files"])


def source_identity(source: str) -> dict:
    rec = provenance()["sources"][f"third_party/{source}"]
    return {"source": source, "upstream": rec.get("upstream"), "upstreamCommit": rec.get("commit"),
            "license": rec.get("license"), "fileCount": rec.get("fileCount"),
            "readVia": f"git object {VECTOR_COMMIT}:{VECTOR_ROOT}/third_party/{source}"}


def available() -> tuple[bool, str]:
    if not repo.commit_exists(VECTOR_COMMIT):
        return False, f"commit {VECTOR_COMMIT} not fetched; run: git fetch origin research/veritrace-mathematics"
    return True, "pinned"


def jcs_vectors() -> list[dict]:
    out = []
    for name in ("arrays", "french", "structures", "unicode", "values", "weird"):
        out.append({"id": f"cyberphone/{name}", "input": load("jcs-cyberphone", f"input/{name}.json"),
                    "expected": load("jcs-cyberphone", f"output/{name}.json")})
    return out


def merkle_vectors() -> list[dict]:
    def b(s):
        return base64.b64decode(s) if s else b""

    out = []
    for rel in files("merkle-transparency-dev"):
        if not rel.endswith(".json"):
            continue
        d = json.loads(load("merkle-transparency-dev", rel))
        rec = {"id": rel, "wantErr": d["wantErr"], "desc": d.get("desc")}
        if rel.startswith("inclusion/"):
            rec.update(kind="inclusion", leaf=b(d["leafHash"]), index=d["leafIdx"], size=d["treeSize"],
                       root=b(d["root"]), proof=[b(p) for p in (d["proof"] or [])])
        else:
            rec.update(kind="consistency", size1=d["size1"], size2=d["size2"], root1=b(d["root1"]),
                       root2=b(d["root2"]), proof=[b(p) for p in (d["proof"] or [])])
        out.append(rec)
    return out


def wycheproof_ed25519() -> dict:
    return json.loads(load("wycheproof-ed25519", "ed25519_test.json"))
