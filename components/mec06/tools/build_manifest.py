#!/usr/bin/env python3
"""Write components/mec06/COMPONENTS.json (versions and digests) and docs/evidence/MEC06/SHA256SUMS."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    src = HERE / "src" / "vt_mec06"
    doc = {
        "schema": "veritrace.mec06.components/v1",
        "component": "MEC06.COLLECTORS-VAULT.01",
        "version": "1.0.0",
        "licence": "LicenseRef-VERITRACE-Private (project-authored; vendored file is project-authored F04)",
        "base": {"mec05": "ce489385145c542d5632a876d0c9be9d9988379d", "f04": "8dd8114a4f86de2c3372a22775e127b529de1d2e"},
        "activation": "NONE in the product tree. Integration applies patches/ and places sql/ as the next migration "
                      "(tools/stage_integration.py).",
        "runtime_dependencies": ["Python standard library", "cryptography (Ed25519)", "product packages veritrace, "
                                 "veritrace_math (published MEC05 tree)", "starlette (HTTP routes only)"],
        "modules": {str(p.relative_to(HERE)): sha(p) for p in sorted(src.rglob("*.py"))},
        "vendored": {"src/vt_mec06/_vendor/vault_guard.py": {
            "origin": "F04 8dd8114a security/f04/src/vt_f04/vault_guard.py", "version": "1.0.0",
            "sha256": sha(src / "_vendor" / "vault_guard.py"), "byte_identical": True}},
        "schema_candidate": {"sql/MEC06_C01_collectors_vault.sql": sha(HERE / "sql" / "MEC06_C01_collectors_vault.sql")},
        "patches": {str(p.relative_to(HERE)): sha(p) for p in sorted((HERE / "patches").glob("*.patch"))},
        "tests": {str(p.relative_to(HERE)): sha(p) for p in sorted((HERE / "tests").glob("*.py"))},
        "tools": {str(p.relative_to(HERE)): sha(p) for p in sorted((HERE / "tools").glob("*.py"))},
        "bench": {str(p.relative_to(HERE)): sha(p) for p in sorted((HERE / "bench").glob("*.py"))},
    }
    (HERE / "COMPONENTS.json").write_text(json.dumps(doc, indent=1) + "\n")
    ev = REPO / "docs" / "evidence" / "MEC06"
    files = sorted(p for p in ev.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    files += [REPO / "docs" / "reports" / n for n in sorted(
        x.name for x in (REPO / "docs" / "reports").glob("MEC06_*"))]
    files += [HERE / "COMPONENTS.json"]
    lines = [f"{sha(p)}  {p.relative_to(REPO)}" for p in files]
    (ev / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print(f"modules={len(doc['modules'])} evidence_files={len(lines)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
