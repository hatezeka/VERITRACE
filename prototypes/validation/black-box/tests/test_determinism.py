"""Deterministic replay, seed sensitivity and partial replay classification."""
from conftest import TEST_SEED, cached_run
from veritrace_d02.generation import Gen
from veritrace_d02.runner import run_scenario
from veritrace_d02.scenarios import all_scenarios, get
from veritrace_d02.scenarios.base import ScenarioContext


def _inputs(sc, seed):
    return [c.case.public() for c in sc.generate(Gen(seed, sc.ID), ScenarioContext(seed=seed, variants=1))]


def test_generation_deterministic_and_seed_sensitive():
    for sc in all_scenarios():
        a, b, c = _inputs(sc, "s-one"), _inputs(sc, "s-one"), _inputs(sc, "s-two")
        assert a == b, sc.ID
        assert a != c, sc.ID


def test_full_replay_reproduces_result_digest():
    for sid in ("BB-05", "BB-11", "BB-15"):
        first = cached_run(sid)
        again = run_scenario(get(sid), seed=TEST_SEED, variants=1)
        assert again["resultDigest"] == first["resultDigest"], sid


def test_partial_replay_never_yields_a_harness_verdict():
    r = cached_run("BB-08")
    tgt = r["targets"][1]["target"]["target_id"]
    case = r["targets"][1]["cases"][0]["case"]
    p = run_scenario(get("BB-08"), seed=TEST_SEED, variants=1, only_targets=[tgt], only_cases=[case])
    assert p["harnessStatus"] == "NOT_VERIFIED"
    assert p["targets"][0]["cases"][0]["outputDigest"] == r["targets"][1]["cases"][0]["outputDigest"]


def test_case_tokens_are_opaque():
    sc = get("BB-14")
    cases = sc.generate(Gen("x", sc.ID), ScenarioContext(seed="x", variants=2))
    toks = [c.case.token for c in cases]
    assert len(set(toks)) == len(toks)
    for c in cases:
        assert c.reference["category"] not in c.case.token
