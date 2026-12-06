"""Lookup of experiment definitions by canonical identifier."""
from __future__ import annotations

import importlib

from ..canonical import EXPERIMENT_IDS

_CLASSES = {f"EXP-{i:02d}": (f"veritrace_d01.experiments.exp{i:02d}", f"Exp{i:02d}") for i in range(1, 13)}
_CACHE: dict = {}


def get(experiment_id: str):
    if experiment_id not in EXPERIMENT_IDS:
        raise KeyError(f"{experiment_id!r} is not a canonical experiment identifier")
    if experiment_id not in _CACHE:
        mod, cls = _CLASSES[experiment_id]
        _CACHE[experiment_id] = getattr(importlib.import_module(mod), cls)()
    return _CACHE[experiment_id]


def all_ids() -> tuple[str, ...]:
    return EXPERIMENT_IDS
