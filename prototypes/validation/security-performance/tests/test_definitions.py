"""All 20 harness definitions exist, map to the canonical catalog and keep formal status BLOCKED."""
import ast
import pathlib

import pytest

from veritrace_d03 import catalog
from veritrace_d03.controls import CONTROL_IDS, harness

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "veritrace_d03"


def test_twenty_controls_match_catalog():
    assert list(CONTROL_IDS) == [c["id"] for c in catalog.security_controls()] == [f"SC-{i:02d}" for i in range(1, 21)]


@pytest.mark.parametrize("cid", CONTROL_IDS)
def test_definition_is_canonical_and_complete(cid):
    h = harness(cid)
    d = h.definition()
    canon = catalog.control(cid)
    assert d["id"] == cid and d["title"] == canon["title"]
    assert d["catalogVerificationStatus"] == canon["verificationStatus"] == "NOT_VERIFIED"
    assert h.target_module.startswith("veritrace_d03.targets.")
    assert len(h.faulty_variants) >= 3
    assert h.product_prerequisites, "formal prerequisites must be listed"
    assert h.future_adapter


@pytest.mark.parametrize("cid", CONTROL_IDS)
def test_targets_do_not_import_evaluator(cid):
    """Separation: a target module may import only stdlib/locked libraries, never evaluator code."""
    mod = harness(cid).target_module.rsplit(".", 1)[1]
    tree = ast.parse((SRC / "targets" / f"{mod}.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and not (node.module or "").startswith("veritrace_d03"), f"{mod} imports {node.module}"
        if isinstance(node, ast.Import):
            assert not any(a.name.startswith("veritrace_d03") for a in node.names)


def test_pins_match_baseline():
    res = catalog.verify_all_pins()
    assert res and all(v["ok"] for v in res.values())


def test_pin_mismatch_raises(monkeypatch):
    pins = dict(catalog.pins())
    rel = next(iter(pins["pins"]))
    bad = {**pins, "pins": {**pins["pins"], rel: "0" * 64}}
    monkeypatch.setattr(catalog, "pins", lambda: bad)
    with pytest.raises(catalog.PinMismatch):
        catalog.read_pinned(rel)
