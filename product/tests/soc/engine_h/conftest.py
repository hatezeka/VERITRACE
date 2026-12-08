"""Engine H upstream-test harness for SOC-CTI.01.

The upstream suite (research/veritrace-mathematics@abc5b7a, prototypes/mathematical-engines/c02/tests) uses
Hypothesis, which is not installable in this workspace (no package network). ``test_gaps_upstream.py`` is
lines 1-458 of the upstream ``test_gaps.py`` unchanged (blob ab... recorded in SOC_CTI_PROVENANCE.md); the
two Hypothesis properties are executed as seeded, exhaustive-enough ports in ``test_engine_h_properties.py``.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "src"))
