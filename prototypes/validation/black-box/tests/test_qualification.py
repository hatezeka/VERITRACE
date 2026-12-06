import subprocess

import pytest

from veritrace_d02 import catalog, qualification


def _have(commit):
    return subprocess.run(["git", "cat-file", "-e", commit], cwd=catalog.repo_root(), capture_output=True).returncode == 0


def test_source_pins_match():
    r = catalog.verify_pins()
    assert r["ok"] and r["count"] == 18


@pytest.mark.skipif(not _have(qualification.PUBLISHED["Package C"]["commit"]), reason="published objects absent")
def test_published_references_qualify():
    r = qualification.qualify()
    assert r["qualified"], r
    assert r["packages"]["Package B03.01"]["descendsFromVerifiedB03"]
    assert all(p["rerunHere"] is False for p in r["packages"].values())


def test_canonical_mapping_for_every_scenario():
    for sid in catalog.SCENARIO_IDS:
        m = catalog.canonical_mapping(sid)
        assert m["id"] == sid and m["finalIndependentPhase"] == "P38" and m["controls"]
    assert catalog.p38_roadmap()["status"] == "PLANNED"
