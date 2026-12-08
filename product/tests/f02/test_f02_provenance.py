"""Package B reference code is carried byte-for-byte (no silent modification of B01/B02/B03)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"


def test_reference_packages_are_byte_identical_to_research_branches():
    rec = json.loads((SRC / "veritrace_ai" / "REFERENCE_PROVENANCE.json").read_text())
    assert set(rec["packages"]) == {"veritrace_b01", "veritrace_b02", "veritrace_b03"}
    for pkg, meta in rec["packages"].items():
        on_disk = {p.relative_to(SRC / pkg).as_posix() for p in (SRC / pkg).rglob("*")
                   if p.is_file() and "__pycache__" not in p.parts}
        assert on_disk == set(meta["files"]), pkg
        for rel, h in meta["files"].items():
            data = (SRC / pkg / rel).read_bytes()
            assert hashlib.sha256(data).hexdigest() == h["sha256"], f"{pkg}/{rel}"
            assert hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == h["gitBlob"], f"{pkg}/{rel}"


def test_f02_package_does_not_import_skops_or_pickle():
    for p in (SRC / "veritrace_ai").rglob("*.py"):
        text = p.read_text()
        for bad in ("import skops", "import pickle", "import joblib", "from pickle", "from joblib"):
            assert bad not in text, f"{p.name}: {bad}"
