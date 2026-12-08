"""Harness self-tests (no product, no lab): vocabulary, holdout guards, scoring, freeze classification, forging."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
sys.path.insert(0, str(ROOT))

from f05 import freeze, reuse  # noqa: E402
from f05.bb import common  # noqa: E402
from f05.holdout import Holdout, HoldoutRefused  # noqa: E402
from f05.vocab import BLOCKED, FAIL, NOT_VERIFIED, PARTIAL, PASS, worst  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def frameworks(tmp_path_factory):
    return reuse.load_frameworks(REPO, tmp_path_factory.mktemp("fw"))


def test_worst_aggregation():
    assert worst([PASS, PASS]) == PASS
    assert worst([PASS, FAIL, BLOCKED]) == FAIL
    assert worst([PASS, BLOCKED]) == PARTIAL
    assert worst([BLOCKED]) == BLOCKED
    assert worst([]) == NOT_VERIFIED
    assert worst([NOT_VERIFIED, PASS]) == PARTIAL


@pytest.mark.parametrize("seed", ["d02-public-development-seed-1", "4417", "5903", "1103"])
def test_disclosed_seeds_are_refused(seed):
    with pytest.raises(HoldoutRefused):
        Holdout.refuse_if_disclosed(seed)


def test_private_dir_inside_repo_refused(tmp_path):
    with pytest.raises(HoldoutRefused):
        Holdout(REPO / "validation" / "f05" / "should-not-exist", REPO, "t", "c")


def test_fresh_seed_is_private_and_committed(tmp_path):
    h = Holdout(tmp_path / "p", REPO, "t1", "cand")
    rec = h.public_record()
    blob = json.dumps(rec)
    seed = json.loads((tmp_path / "p" / "t1.seed.json").read_text())["seed"]
    assert seed not in blob and rec["seedPublished"] is False
    assert (tmp_path / "p" / "t1.seed.json").stat().st_mode & 0o077 == 0
    assert Holdout(tmp_path / "q", REPO, "t2", "cand").seed_commitment != h.seed_commitment


class _G:
    n = 0

    def token(self):
        self.n += 1
        return f"tok{self.n}"


def _ctx():
    c = common.Ctx.__new__(common.Ctx)
    c.cases, c._expect, c.notes, c.expectation_chain = [], {}, {}, "00" * 32
    return c


def test_scoring_detects_deliberate_mismatch_and_seals():
    ctx, g = _ctx(), _G()
    ok = ctx.case("X", g, "ok", "E", {"a": 1, "b": {"in": [2, 3]}, "c": {"not": None}})
    ok.observed.update(a=1, b=3, c="x")
    bad = ctx.case("X", g, "bad", "E", {"a": 1})
    bad.observed.update(a=2)  # negative control: deliberately wrong observation must FAIL
    ctx.blocked("X", "blk", "reason")
    head = ctx.expectation_chain
    ctx.seal()
    with pytest.raises(Exception):
        ctx._sealed.get(ok.token)  # sealed before open
    res = {r["category"]: r["status"] for r in common.score_all(ctx)}
    assert res == {"ok": PASS, "bad": FAIL, "blk": BLOCKED}
    assert head != "00" * 32


def test_freeze_classifies_component_tree(tmp_path):
    (tmp_path / "product/src/veritrace/migrations").mkdir(parents=True)
    (tmp_path / "product/src/veritrace/migrations/0006_forensics_provenance_custody.sql").write_text("x")
    comps = {c["id"]: c["state"] for c in freeze.components(tmp_path)}
    assert comps["MEC05"] == "INTEGRATED" and comps["F04-INT-01"] == "NOT_INTEGRATED"
    assert comps["MEC04.03"] == "NOT_PUBLISHED"


def test_forge_reseal_produces_canonical_inventory():
    from f05.bb import forge
    from veritrace_d01.oracles import jcs
    import random

    class G:
        rng = random.Random(7)

        def blob(self, n):
            return self.rng.randbytes(n)

        def token(self):
            return "t" * 24
    k = forge.new_key(G(), "PACKAGE")
    inv = {"schema": "veritrace-lab.verification-package/v1", "components": [{"path": "a", "sha256": "0", "size": 0}]}
    m = forge.reseal({"veritrace-package.json": json.dumps(inv).encode(), "a": b"hello"}, k)
    assert jcs.canonicalize(m["veritrace-package.json"]) == m["veritrace-package.json"]
    assert json.loads(m["veritrace-package.json"])["components"][0]["sha256"] == hashlib.sha256(b"hello").hexdigest()
