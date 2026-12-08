"""Engine H upstream-test harness for SOC-CTI.01.

The upstream suite (research/veritrace-mathematics@abc5b7a, prototypes/mathematical-engines/c02/tests) uses
Hypothesis, which is not installable in this workspace (no package network). ``test_gaps_upstream.py`` is
lines 1-458 of the upstream ``test_gaps.py`` unchanged (see docs/cloud/soc-cti/SOC_CTI_PROVENANCE.md); the
two Hypothesis properties are executed as seeded ports in ``test_engine_h_properties.py``.

Module names. The vendored upstream ``helpers.py`` is registered as ``helpers`` explicitly. MEC05 ships a
minimal stand-in ``tests/engines/c02/helpers.py`` that defines only ``h`` (verbatim from the same upstream
file) because MEC05 did not vendor Engine H; the upstream module is a strict superset with the identical ``h``,
so one interpreter-wide ``helpers`` serves both suites in an integrated tree. The independent sequence oracle
is registered as ``engine_h_sequence_oracle`` so it never collides with the product's ``tests/engines/oracles``.
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "src"))


def _register(name: str, path: Path) -> None:
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)


_register("helpers", HERE / "helpers.py")
_register("engine_h_sequence_oracle", HERE / "oracles" / "sequence_oracle.py")
