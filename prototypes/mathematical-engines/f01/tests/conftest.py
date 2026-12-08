"""F01 test configuration. Property tests use stdlib `random` with fixed, recorded seeds (no Hypothesis)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

F01_ROOT = Path(__file__).resolve().parents[1]
ENGINES = F01_ROOT.parent
REPO_ROOT = ENGINES.parents[1]
for p in (F01_ROOT / "src", ENGINES / "src", ENGINES / "c02" / "src", ENGINES / "c03" / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
try:  # the pinned rfc8785==0.1.4 when installed; otherwise the labelled product substitute
    import rfc8785  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(F01_ROOT / "tools" / "compat" / "rfc8785_substitute"))

VECTORS = ENGINES / "vectors"
EVIDENCE_P0401 = REPO_ROOT / "docs" / "evidence" / "P04.01"
NODE = shutil.which("node")
SEED = int(os.environ.get("F01_SEED", "20261208"))
PRODUCT_SRC = os.environ.get("VERITRACE_PRODUCT_SRC")  # optional: a product checkout's product/src


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def node_eval(script: str, payload) -> object:
    if NODE is None:
        pytest.skip("node not available for the independent ECMAScript oracle")
    proc = subprocess.run([NODE, "-e", script], input=json.dumps(payload).encode(), capture_output=True,
                          check=True, timeout=600)
    return json.loads(proc.stdout.decode())
