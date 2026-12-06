import functools

import pytest

from veritrace_d02.runner import run_scenario
from veritrace_d02.scenarios import get

FAST = [f"BB-{i:02d}" for i in range(1, 19) if i not in (16, 18)]
SLOW = ["BB-16", "BB-18"]
TEST_SEED = "d02-test-seed-alpha"


@functools.lru_cache(maxsize=None)
def cached_run(sid: str, seed: str = TEST_SEED, variants: int = 1):
    return run_scenario(get(sid), seed=seed, variants=variants)


@pytest.fixture
def run():
    return cached_run
