import os
import tempfile
from pathlib import Path

import pytest

from veritrace_d03.bounded import Limits
from veritrace_d03.framework import RunContext


@pytest.fixture
def ctx(tmp_path):
    return RunContext(20261206, tmp_path, Limits())


@pytest.fixture(scope="session")
def run_dir():
    """One complete offline run shared by output-level tests (no advisory network)."""
    from veritrace_d03 import runner
    d = Path(tempfile.mkdtemp(prefix="d03-test-run-")) / "run"
    runner.run_all(d, {"bench": {"warmup": 2, "repetitions": 2}, "advisoryNetwork": False})
    return d
