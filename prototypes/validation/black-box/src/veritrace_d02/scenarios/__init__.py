"""Registry of the eighteen canonical black-box scenarios."""
from __future__ import annotations

import importlib

from ..catalog import SCENARIO_IDS


def get(bb_id: str):
    mod = importlib.import_module(f".bb{bb_id[3:]}", __name__)
    return getattr(mod, f"BB{bb_id[3:]}")()


def all_scenarios():
    return [get(i) for i in SCENARIO_IDS]
