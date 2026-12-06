"""B03.01 holdout ledger guard: one opening per freeze, at most one audited relaunch of an aborted attempt."""
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_eval2.py"


@pytest.fixture()
def mod():
    spec = importlib.util.spec_from_file_location("run_eval2_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _setup(mod, tmp_path, ledger, partial):
    fr = {"implementation": {"digest": mod.implementation_digest()["digest"]},
          "configDigest": mod.sha256_hex(mod.canonical_json(mod.frozen_config()))}
    freeze = tmp_path / "B03_01_FREEZE.json"
    freeze.write_text(json.dumps(fr))
    (tmp_path / "B03_01_HOLDOUT_LEDGER.json").write_text(json.dumps(ledger))
    out = tmp_path / "R.json"
    if partial is not None:
        out.write_text(json.dumps(partial))
    return fr["implementation"]["digest"], freeze, out


def _args(freeze, out, relaunch=""):
    return SimpleNamespace(split="e2holdout", freeze=str(freeze), out=str(out), systems="S1", repeat=0, relaunch_aborted=relaunch)


def test_second_opening_refused_without_relaunch(mod, tmp_path):
    d = mod.implementation_digest()["digest"]
    _, freeze, out = _setup(mod, tmp_path, [{"freezeDigest": d, "openedAtUtc": "t0", "systems": "S1"}], {"split": "e2holdout"})
    assert mod.cmd_run(_args(freeze, out)) == 4


def test_relaunch_refused_when_prior_completed(mod, tmp_path):
    d = mod.implementation_digest()["digest"]
    _, freeze, out = _setup(mod, tmp_path, [{"freezeDigest": d, "openedAtUtc": "t0", "systems": "S1"}], {"finishedUtc": "t1"})
    assert mod.cmd_run(_args(freeze, out, "reason")) == 5
    assert out.exists() and not (tmp_path / "R_ABORTED_ATTEMPT1.json").exists()


def test_only_one_relaunch(mod, tmp_path):
    d = mod.implementation_digest()["digest"]
    ledger = [{"freezeDigest": d, "openedAtUtc": "t0", "systems": "S1", "status": "ABORTED_OPERATIONAL"},
              {"freezeDigest": d, "openedAtUtc": "t1", "systems": "S1", "relaunchOf": "t0"}]
    _, freeze, out = _setup(mod, tmp_path, ledger, {"split": "e2holdout"})
    assert mod.cmd_run(_args(freeze, out, "again")) == 4
    assert json.loads((tmp_path / "B03_01_HOLDOUT_LEDGER.json").read_text()) == ledger


def test_config_mismatch_refused(mod, tmp_path):
    _, freeze, out = _setup(mod, tmp_path, [], None)
    fr = json.loads(freeze.read_text())
    fr["configDigest"] = "0" * 64
    freeze.write_text(json.dumps(fr))
    assert mod.cmd_run(_args(freeze, out)) == 3
