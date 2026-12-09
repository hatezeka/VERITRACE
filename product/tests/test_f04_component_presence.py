"""The published F04 components declared in ``vt_f04.COMPONENT_VERSIONS`` are present and byte-identical.

Regression for the integrated-candidate gap found by the F05 run ``B-integration-a8b2dae``: ``vt_f04/__init__.py``
declared ``vault_guard`` and ``inventory`` 1.0.0, but only ``ai_guard`` was in the tree, so the published F04
suite could not import ``vt_f04.vault_guard`` (SC-20 FAIL). The digests are the ones published in
``security/f04/COMPONENTS.json`` on ``feature/veritrace-security-hardening@8dd8114``.
"""

from __future__ import annotations

import hashlib
import importlib
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

PUBLISHED_F04_1_0_0 = {
    "ai_guard": "e4df33a9b47616db69f492ee4acdac3465109b7d3368ec4bd8ddd28fad531bc1",
    "vault_guard": "593ef6db89eb853eece973b3931284c6e38c9169a1ad810276d139485d6ad671",
    "inventory": "a46b43d50614bf9d1cdaabb4a15025aa444fe8bc7f00e4b1d92d3f8f679baa7b",
}


def test_every_declared_component_is_present():
    import vt_f04

    assert set(vt_f04.COMPONENT_VERSIONS) == set(PUBLISHED_F04_1_0_0)
    assert all(v == "1.0.0" for v in vt_f04.COMPONENT_VERSIONS.values())


@pytest.mark.parametrize("name", sorted(PUBLISHED_F04_1_0_0))
def test_component_imports_and_matches_published_digest(name):
    module = importlib.import_module(f"vt_f04.{name}")
    assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == PUBLISHED_F04_1_0_0[name]


def test_mec06_vendored_vault_guard_is_the_same_published_component():
    vendored = SRC / "vt_mec06" / "_vendor" / "vault_guard.py"
    assert hashlib.sha256(vendored.read_bytes()).hexdigest() == PUBLISHED_F04_1_0_0["vault_guard"]
