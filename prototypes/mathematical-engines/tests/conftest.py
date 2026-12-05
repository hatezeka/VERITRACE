from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

PKG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_ROOT.parents[1]
VECTORS = PKG_ROOT / "vectors"
EVIDENCE_P0401 = REPO_ROOT / "docs" / "evidence" / "P04.01"
JCS_REPO_VECTORS = REPO_ROOT / "docs" / "integrations" / "runtime" / "P04_JCS_VECTORS.json"
ORACLES = Path(__file__).resolve().parent / "oracles"

# Deterministic property-based testing: fixed derivation, no shrink database.
settings.register_profile(
    "deterministic",
    derandomize=True,
    database=None,
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("deterministic")


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


NODE = shutil.which("node")


def run_node_oracle(mode: str, items: list) -> list:
    if NODE is None:
        pytest.skip("node not available for independent JCS oracle")
    proc = subprocess.run(
        [NODE, str(ORACLES / "jcs_oracle.mjs")],
        input=json.dumps({"mode": mode, "items": items}).encode("utf-8"),
        capture_output=True,
        check=True,
        timeout=300,
    )
    return json.loads(proc.stdout.decode("utf-8"))["out"]


@pytest.fixture(scope="session")
def p0401_fixtures():
    path = EVIDENCE_P0401 / "SYNTHETIC_FIXTURES.json"
    if not path.exists():
        pytest.skip("P04.01 evidence not present in this checkout")
    return load_json(path)
