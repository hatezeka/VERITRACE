"""SC-01..SC-20 harness registry."""
from __future__ import annotations

import importlib

CONTROL_IDS = tuple(f"SC-{i:02d}" for i in range(1, 21))


def harness(cid: str):
    mod = importlib.import_module(f"veritrace_d03.controls.sc{cid[3:]}")
    return mod.Harness()
