import json
import shutil

import pytest

from veritrace_d01 import canonical


def test_pins_match_and_catalog_is_exactly_twelve():
    pins = canonical.verify_pins()
    assert pins and all(v["match"] for v in pins.values()), {k: v for k, v in pins.items() if not v["match"]}
    cat = canonical.load_catalog()
    assert tuple(cat) == canonical.EXPERIMENT_IDS
    assert cat["EXP-09"].title == "CTI Quality and Correlation"
    assert cat["EXP-12"].title == "Performance and Resource Efficiency"
    assert all(e.record["status"] == "NOT_EXECUTED" for e in cat.values())
    assert cat["EXP-05"].hypothesis and cat["EXP-05"].acceptance and cat["EXP-05"].variables
    assert cat["EXP-05"].setup and cat["EXP-05"].validity


def test_changed_source_is_refused(tmp_path, monkeypatch, request):
    root = canonical.repo_root()
    (tmp_path / "AGENTS.md").write_text("x")
    for rel in canonical.CANONICAL_PINS:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, dst)
    cat = tmp_path / canonical.CATALOG_PATH
    data = json.loads(cat.read_text())
    data["experiments"][0]["status"] = "PASS"
    cat.write_text(json.dumps(data))
    monkeypatch.setenv("VERITRACE_REPO_ROOT", str(tmp_path))
    canonical.repo_root.cache_clear()
    request.addfinalizer(canonical.repo_root.cache_clear)
    with pytest.raises(canonical.CanonicalSourceChanged):
        canonical.require_pinned(canonical.CATALOG_PATH)
    (tmp_path / canonical.PROTOCOL_PATH).unlink()
    rec = canonical.verify_pins([canonical.PROTOCOL_PATH])[canonical.PROTOCOL_PATH]
    assert rec["actual"] is None and rec["match"] is False
