"""Record per-file SHA-256 provenance for imported third-party vectors.

Usage: python scripts/record_provenance.py   (writes vectors/PROVENANCE.json)
The test suite re-hashes every listed file and fails on any drift.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors"

SOURCES = {
    "third_party/jcs-cyberphone": {
        "upstream": "https://github.com/cyberphone/json-canonicalization",
        "commit": "32a48195b9b20fe67b1795e39e4509f14d860b45",
        "upstreamPaths": ["testdata/input", "testdata/output", "LICENSE"],
        "license": "Apache-2.0",
        "role": "Independent RFC 8785 conformance vectors by the RFC 8785 co-author's reference project",
    },
    "third_party/merkle-transparency-dev": {
        "upstream": "https://github.com/transparency-dev/merkle",
        "commit": "29b90f24a06d3f3fc564771b568414cb76227931",
        "upstreamPaths": ["testdata/inclusion", "testdata/consistency", "testonly/constants.go", "LICENSE"],
        "license": "Apache-2.0",
        "role": "Independent RFC 6962/9162 root, inclusion and consistency vectors incl. negative mutations",
    },
    "third_party/wycheproof-ed25519": {
        "upstream": "https://github.com/C2SP/wycheproof",
        "commit": "c0cfeee0654850a5f407628a00381e6e685227cd",
        "upstreamPaths": ["testvectors_v1/ed25519_test.json", "LICENSE"],
        "license": "Apache-2.0",
        "role": "Ed25519 verification vectors incl. RFC 8032 section 7.1 tests 1, 2, 3, 1024 (tcId 80-83) and malformed/malleable cases",
    },
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    out = {"retrievedVia": "git clone --depth 1 at the listed commit (2026-12-05 cloud session)", "sources": {}}
    for rel, meta in SOURCES.items():
        base = VECTORS / rel
        files = {str(p.relative_to(base)): sha256_file(p) for p in sorted(base.rglob("*")) if p.is_file()}
        out["sources"][rel] = {**meta, "fileCount": len(files), "files": files}
    (VECTORS / "PROVENANCE.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
