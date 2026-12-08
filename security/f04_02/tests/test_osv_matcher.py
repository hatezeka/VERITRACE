"""Offline OSV matcher: range semantics on SYNTHETIC, labelled OSV records (no real advisory is asserted).

The records below use the reserved prefix TEST-F0402- and invented package names where a real name is not
needed. They test the matcher, not the dependency set. Real results need a downloaded OSV export (see the
F04.02 handoff) and are NOT_VERIFIED in this workspace.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools" / "osv_offline_match.py"
spec = importlib.util.spec_from_file_location("osvm", TOOLS)
osvm = importlib.util.module_from_spec(spec)
sys.modules['osvm'] = osvm
spec.loader.exec_module(osvm)


def rec(id_, eco, name, ranges=None, versions=None, withdrawn=None):
    r = {"id": id_, "summary": "SYNTHETIC TEST RECORD", "modified": "2026-12-08T00:00:00Z",
         "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": ranges or [],
                       "versions": versions or []}]}
    if withdrawn:
        r["withdrawn"] = withdrawn
    return r


def eco_range(*events, typ="ECOSYSTEM"):
    return [{"type": typ, "events": list(events)}]


def test_pypi_pep440_ranges():
    aff = rec("T", "PyPI", "pkg", eco_range({"introduced": "0"}, {"fixed": "1.10.0"}))["affected"][0]
    assert osvm.affected("PyPI", "1.9.0", aff) and not osvm.affected("PyPI", "1.10.0", aff)
    assert osvm.affected("PyPI", "1.10.0rc1", aff)          # pre-release sorts before the release
    two = rec("T", "PyPI", "pkg", eco_range({"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"},
                                            {"fixed": "2.5"}))["affected"][0]
    assert [osvm.affected("PyPI", v, two) for v in ("0.5", "1.5", "2.2", "2.5", "3.0")] == [
        True, False, True, False, False]
    la = rec("T", "PyPI", "pkg", eco_range({"introduced": "5.2.0"}, {"last_affected": "5.6.3"}))["affected"][0]
    assert osvm.affected("PyPI", "5.6.3", la) and not osvm.affected("PyPI", "5.6.4", la)
    assert not osvm.affected("PyPI", "5.1.9", la)


def test_semver_and_nuget_ordering():
    npm = rec("T", "npm", "p", eco_range({"introduced": "15.0.0"}, {"fixed": "15.5.29"},
                                         typ="SEMVER"))["affected"][0]
    assert osvm.affected("npm", "15.5.28", npm) and not osvm.affected("npm", "15.5.29", npm)
    assert osvm.affected("npm", "15.5.29-canary.3", npm)
    nu = rec("T", "NuGet", "P", eco_range({"introduced": "8.0.0"}, {"fixed": "8.0.10"}))["affected"][0]
    assert osvm.affected("NuGet", "8.0.9", nu) and not osvm.affected("NuGet", "8.0.10", nu)
    assert not osvm.affected("NuGet", "8.0.10.0", nu) and osvm.affected("NuGet", "8.0.9.9", nu)
    lim = rec("T", "npm", "p", [{"type": "SEMVER", "events": [{"introduced": "0"}, {"limit": "2.0.0"}]}])
    assert osvm.affected("npm", "1.9.9", lim["affected"][0]) and not osvm.affected("npm", "2.0.0", lim["affected"][0])


def test_explicit_versions_and_withdrawn(tmp_path):
    d = tmp_path / "PyPI"
    d.mkdir()
    (d / "a.json").write_text(json.dumps(rec("TEST-F0402-1", "PyPI", "Some_Pkg", versions=["1.0.0"])))
    (d / "b.json").write_text(json.dumps(rec("TEST-F0402-2", "PyPI", "some-pkg",
                                             eco_range({"introduced": "0"}), withdrawn="2026-01-01T00:00:00Z")))
    idx = osvm.load_osv(tmp_path)
    ids = [{"ecosystem": "PyPI", "name": "some.pkg", "version": "1.0.0", "sources": ["x"]},
           {"ecosystem": "npm", "name": "left-pad", "version": "1.0.0", "sources": ["y"]}]
    res = osvm.match(ids, idx)
    assert [f["id"] for f in res["findings"]] == ["TEST-F0402-1"]       # withdrawn skipped, name normalised
    assert res["coverage"]["npm"]["status"].startswith("NOT_VERIFIED")  # missing dataset is never "clean"


def test_inventory_identity_extraction_counts():
    inv = json.loads((Path(__file__).resolve().parents[3] / "docs/security/F04/F04_DEPENDENCY_INVENTORY.json")
                     .read_text())
    ids = osvm.identities(inv)
    by = {}
    for i in ids:
        by[i["ecosystem"]] = by.get(i["ecosystem"], 0) + 1
    # F04 recorded unique identities: npm 562, NuGet 69, PyPI 85 (+ product closure versions not in other locks).
    assert by["npm"] == 562 and by["NuGet"] == 69 and by["PyPI"] >= 85
