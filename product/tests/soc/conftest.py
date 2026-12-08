"""Registers the SOC-CTI.01 fixtures defined in soc_fixtures.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from soc_fixtures import A, B, clock, plat, ready  # noqa: E402,F401
