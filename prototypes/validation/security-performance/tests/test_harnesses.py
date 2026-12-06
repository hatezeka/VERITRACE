"""Every harness: reference conforms, oracle self-checks pass, every faulty variant is DETECTED."""
import pytest

from veritrace_d03 import schema
from veritrace_d03.controls import CONTROL_IDS, harness


@pytest.mark.parametrize("cid", CONTROL_IDS)
def test_harness_run(cid, run_dir):
    import json
    r = json.loads((run_dir / "controls" / f"{cid}.json").read_text())
    assert schema.validate(r, schema.load("control-result")) == []
    assert r["harnessOutcome"] == "PASS", r
    assert r["referenceTarget"]["conformingCases"] == r["referenceTarget"]["caseCount"]
    assert all(n["outcome"] == "DETECTED" and n["execution"] == "COMPLETED" for n in r["negativeControls"])
    assert {n["variant"] for n in r["negativeControls"]} == set(harness(cid).faulty_variants)
    assert r["formalStatus"] == "BLOCKED"
    assert r["evidenceClass"] == "CONTROLLED_SYNTHETIC_TARGET"


def test_crashed_variant_is_error_not_detected(ctx, monkeypatch):
    """A negative variant whose process crashes must be ERROR (not counted as detection)."""
    from veritrace_d03.bounded import ExecResult
    from veritrace_d03.vocab import ExecStatus
    h = harness("SC-12")
    orig = h._execute_variant

    def fake(variant, cases, c):
        if variant == "no_dedup":
            return ExecResult(ExecStatus.CRASHED, None, 0.01, 1, "boom")
        return orig(variant, cases, c)
    monkeypatch.setattr(h, "_execute_variant", fake)
    r = h.run(ctx)
    neg = {n["variant"]: n for n in r["negativeControls"]}
    assert neg["no_dedup"]["outcome"] == "ERROR"
    assert r["harnessOutcome"] != "PASS"


def test_surviving_variant_fails_harness(ctx, monkeypatch):
    """If a faulty variant behaves like the reference, the harness reports SURVIVED and does not PASS."""
    h = harness("SC-10")
    orig = h._execute_variant
    monkeypatch.setattr(h, "_execute_variant", lambda v, cases, c: orig("reference" if v == "no_limit" else v, cases, c))
    r = h.run(ctx)
    assert {n["variant"]: n["outcome"] for n in r["negativeControls"]}["no_limit"] == "SURVIVED"
    assert r["harnessOutcome"] == "FAIL" and r["negativeControlStatus"] == "FAIL"


def test_unavailable_target_is_not_pass(ctx, monkeypatch):
    """A target module that cannot be imported yields a non-PASS outcome, never a silent PASS."""
    h = harness("SC-09")
    monkeypatch.setattr(h, "target_module", "veritrace_d03.targets.does_not_exist")
    r = h.run(ctx)
    assert r["harnessOutcome"] != "PASS"
    assert r["referenceTarget"]["execution"] != "COMPLETED" or r["referenceTarget"]["conformingCases"] == 0


def test_outcome_digest_reproducible(tmp_path):
    from veritrace_d03.bounded import Limits
    from veritrace_d03.framework import RunContext
    a = harness("SC-11").run(RunContext(7, tmp_path / "a", Limits()))
    b = harness("SC-11").run(RunContext(7, tmp_path / "b", Limits()))
    assert a["outcomeDigest"] == b["outcomeDigest"]
