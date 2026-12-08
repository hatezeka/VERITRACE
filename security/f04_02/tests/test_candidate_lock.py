"""Hash-pinned product runtime lock candidate: structure, provenance and reproducibility (offline)."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

F0402 = Path(__file__).resolve().parents[1]
REPO = F0402.parents[1]
LOCK = F0402 / "locks" / "product-runtime.candidate.lock"
TEST_LOCK = F0402 / "locks" / "product-test.candidate.lock"
HEAD = re.compile(r"^([a-z0-9][a-z0-9._-]*)==(\S+)")


def entries(path: Path) -> dict[str, dict]:
    out, cur = {}, None
    for line in path.read_text().splitlines():
        m = HEAD.match(line)
        if m:
            cur = out.setdefault(m.group(1), {"version": m.group(2), "hashes": 0})
        elif cur is not None and line.strip().startswith("--hash=sha256:"):
            cur["hashes"] += 1
    return out


def test_every_runtime_entry_is_exact_and_sha256_pinned():
    e = entries(LOCK)
    assert e and all(v["hashes"] >= 1 for v in e.values())
    assert "pyjwt" not in e and "python-multipart" not in e
    assert not any(n in e for n in ("pytest", "pluggy", "iniconfig", "pygments", "packaging"))
    assert e["cryptography"]["version"] == "51.0.1"


def test_runtime_closure_matches_the_product_closure_minus_removed_and_test_packages():
    product_closure = {"anyio", "cryptography", "pydantic", "pydantic-core", "pyjwt", "pytest", "python-multipart",
                       "starlette", "uvicorn", "annotated-types", "cffi", "click", "h11", "iniconfig", "packaging",
                       "pluggy", "pygments", "typing-inspection", "idna", "pycparser", "typing-extensions"}
    removed = {"pyjwt", "python-multipart"}
    test_only = {"pytest", "iniconfig", "packaging", "pluggy", "pygments"}
    assert set(entries(LOCK)) == product_closure - removed - test_only
    assert set(entries(TEST_LOCK)) == test_only


def test_lock_is_reproducible_from_repository_sources(tmp_path):
    rt, ts = tmp_path / "rt.lock", tmp_path / "ts.lock"
    subprocess.run([sys.executable, str(F0402 / "tools" / "build_candidate_lock.py"), "--repo", str(REPO),
                    "--out-runtime", str(rt), "--out-test", str(ts)], check=True, capture_output=True)
    assert rt.read_bytes() == LOCK.read_bytes() and ts.read_bytes() == TEST_LOCK.read_bytes()
