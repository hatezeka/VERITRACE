"""Shared fixtures. Tests use only project-generated synthetic data and pinned Git objects."""
from __future__ import annotations

import pytest

from veritrace_d01 import config, repo
from veritrace_d01.adapters import Limits
from veritrace_d01.experiments import registry

ALL = registry.all_ids()


def cfg(exp_id: str, **params):
    raw = config.default_config(exp_id)
    raw["parameters"] = params
    return config.validate(raw)


@pytest.fixture
def small_limits():
    return Limits(timeout_s=60, memory_mb=1024, cpu_s=60)


def has_published_objects() -> bool:
    return repo.commit_exists("abc5b7a4b4e5594502e04742524b4d075ae79ffb")


needs_git = pytest.mark.skipif(not has_published_objects(), reason="published Package C objects not fetched")
