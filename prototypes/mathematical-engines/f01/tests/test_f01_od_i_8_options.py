"""OD-I-8: options A, B and C compared on the same invariants (F02 request section 4 and 5). OD-I-8 stays OPEN."""

from __future__ import annotations

import dataclasses
import random
import sys

import pytest
from conftest import ENGINES, SEED

sys.path.insert(0, str(ENGINES / "c03" / "tests"))
from helpers import c, full_input, full_policy  # noqa: E402

from veritrace_c03 import trust as T  # noqa: E402
from veritrace_c03.common import ValidationError  # noqa: E402
from veritrace_f01 import od_i_8 as OD  # noqa: E402

OUTS = ("VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE")
KNOWN = set()


def resolve(d: str) -> bool:
    return d in KNOWN


def obs(rnd, tenant="t1", prov=None, discipline=None) -> OD.AIObservation:
    disc = discipline or rnd.choice(OD.DISCIPLINES)
    d = "%064x" % rnd.getrandbits(256)
    KNOWN.add(d)
    prov = prov or rnd.choice(OD.PROVENANCE_CLASSES)
    runtime = "TEST_FIXTURE" if prov == "TEST_FIXTURE" else rnd.choice(["GENUINE_MODEL", "DETERMINISTIC_RULES"])
    calibrated = disc == "ML" and rnd.random() < 0.5
    value = None if disc != "ML" else rnd.choice([0.0, 0.001, 0.5, 0.999, 1.0])
    kind = {"ML": "calibrated_probability" if calibrated else "anomaly_score", "NLP": "textual_extraction",
            "LLM": "grounded_explanation"}[disc]
    return OD.AIObservation(d, disc, f"{disc.lower()}-model", "1.0", runtime, rnd.choice(["SYNTHETIC", "REAL"]),
                            rnd.choice(["INTEGRITY_VERIFIED", "INTEGRITY_FAILED", "UNVERIFIED"]),
                            rnd.random() < 0.5, tenant, prov, kind, value, calibrated,
                            "cal-1" if calibrated else None, None,
                            tuple(rnd.sample(["INTEGRITY_VERIFIED", "NO_TAMPERING", "BENIGN", "ML_STATE:NORMAL"], 2)))


def _out(rnd) -> str:
    return "VALID" if rnd.random() < 0.7 else rnd.choice(OUTS)  # VALID-biased so every proof gate occurs


def random_snapshot(rnd) -> T.TrustInput:
    names = ("raw_sha256", "manifest_digest")
    return full_input(integrity_checks=tuple(c(n, _out(rnd)) for n in names if rnd.random() < 0.95),
                      signature=c("ed25519_signature", _out(rnd)),
                      signer_trust=c("signer_trust", _out(rnd)))


@pytest.mark.parametrize("opt", ["A", "B", "C"])
def test_invariant_1_and_2_protected_output_unchanged_and_failed_proof_never_lifted(opt):
    rnd = random.Random(SEED + 90)
    pol = full_policy()
    gates = set()
    for _ in range(1500):
        inp = random_snapshot(rnd)
        base = T.evaluate_trust(inp, pol)
        res = OD.OPTIONS[opt](inp, pol, [obs(rnd) for _ in range(rnd.randint(0, 4))], resolve)
        assert OD.protected_projection(res.assessment) == OD.protected_projection(base)
        if base.proof_gate != "PROOF_VERIFIED_IN_SCOPE":
            assert res.assessment.proof_gate == base.proof_gate
        gates.add(base.proof_gate)
    assert gates == {"PROOF_FAILED", "PROOF_UNTRUSTED", "PROOF_UNRESOLVED", "PROOF_VERIFIED_IN_SCOPE"}


def test_strict_projection_shows_where_options_differ():
    """Stricter than F02 invariant 1: U factors and uncertainty components. Engine I (and therefore B) adds a
    MEASUREMENT_SCOPE component for each uncalibrated ML input - monotone (only adds uncertainty), but the
    assessment output DOES depend on AI inputs. C is independent of AI inputs by construction."""
    rnd = random.Random(SEED + 91)
    pol = full_policy()
    inp = full_input()
    base = T.evaluate_trust(inp, pol)
    uncal = dataclasses.replace(obs(rnd, discipline="ML", prov="GENUINE_OBSERVATION"), calibrated=False,
                                calibration_ref=None, output_kind="anomaly_score")
    b = OD.option_b(inp, pol, [uncal], resolve).assessment
    cc = OD.option_c(inp, pol, [uncal], resolve).assessment
    assert OD.full_dimension_projection(cc) == OD.full_dimension_projection(base)
    assert OD.full_dimension_projection(b) != OD.full_dimension_projection(base)
    assert OD.protected_projection(b) == OD.protected_projection(base)
    extra = set(map(tuple, OD.full_dimension_projection(b)["components"])) - \
        set(map(tuple, OD.full_dimension_projection(base)["components"]))
    assert extra and all(k == "MEASUREMENT_SCOPE" for k, _, _ in extra)


@pytest.mark.parametrize("opt", ["A", "B", "C"])
def test_invariant_3_no_aggregate_score(opt):
    rnd = random.Random(SEED + 92)
    res = OD.OPTIONS[opt](full_input(), full_policy(), [obs(rnd) for _ in range(3)], resolve)
    d = res.assessment.to_dict()

    def scan(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                assert not any(w in k.lower() for w in ("score", "aggregate", "weight", "overall")) or \
                    k in ("explanation",), path + "/" + k
                scan(v, path + "/" + k)
        elif isinstance(o, list):
            for v in o:
                scan(v, path)
    scan({k: v for k, v in d.items() if k not in ("models", "modelInputs", "model_inputs")})


@pytest.mark.parametrize("opt", ["A", "B", "C"])
def test_invariant_4_foreign_tenant_refused(opt):
    rnd = random.Random(SEED + 93)
    with pytest.raises(ValidationError):
        OD.OPTIONS[opt](full_input(), full_policy(), [obs(rnd, tenant="t-other")], resolve)


@pytest.mark.parametrize("opt", ["B", "C"])
def test_invariant_5_no_relabelling_and_unknown_digest_refused(opt):
    rnd = random.Random(SEED + 94)
    g = obs(rnd, prov="GENUINE_OBSERVATION")
    res = OD.OPTIONS[opt](full_input(), full_policy(), [g], resolve)
    assert [r["provenance_class"] for r in res.recorded] == ["GENUINE_OBSERVATION"]
    if opt == "B":
        assert [m["provenanceClass"] for m in res.assessment.model_inputs] == ["GENUINE_OBSERVATION"]
        assert [m["synthetic"] for m in res.assessment.model_inputs] == [False]
    bad = dataclasses.replace(g, result_digest="f" * 64)
    with pytest.raises(ValidationError):
        OD.OPTIONS[opt](full_input(), full_policy(), [bad], resolve)
    with pytest.raises(ValidationError):
        OD.OPTIONS[opt](full_input(), full_policy(), [dataclasses.replace(g, runtime="TEST_FIXTURE")], resolve)


def test_option_a_refuses_every_genuine_observation():
    rnd = random.Random(SEED + 95)
    gs = [obs(rnd, prov="GENUINE_OBSERVATION") for _ in range(3)]
    res = OD.option_a(full_input(), full_policy(), gs, resolve)
    assert len(res.refused) == 3 and res.recorded == ()


def test_replay_determinism_and_binding():
    rnd = random.Random(SEED + 96)
    gs = [obs(rnd, prov="GENUINE_OBSERVATION") for _ in range(3)]
    for opt in ("B", "C"):
        r1 = OD.OPTIONS[opt](full_input(), full_policy(), gs, resolve)
        r2 = OD.OPTIONS[opt](full_input(), full_policy(), list(reversed(gs)), resolve)
        assert r1.assessment.input_digest == r2.assessment.input_digest
        assert r1.binding_digest == r2.binding_digest
    c1 = OD.option_c(full_input(), full_policy(), gs, resolve)
    c0 = OD.option_c(full_input(), full_policy(), gs[:2], resolve)
    assert c1.assessment.input_digest == c0.assessment.input_digest  # Engine I input unaffected by AI
    assert c1.binding_digest != c0.binding_digest  # but the snapshot binding commits to the AI set
    b1 = OD.option_b(full_input(), full_policy(), gs, resolve)
    b0 = OD.option_b(full_input(), full_policy(), gs[:2], resolve)
    assert b1.assessment.input_digest != b0.assessment.input_digest  # B mixes AI into Engine I's input digest


def test_reference_engine_i_still_refuses_genuine_inputs():
    """The unmodified reference keeps today's approved behaviour (F02 section 1)."""
    m = T.ModelAssessment(T.ModelKind.ML, "m@1", "anomaly_score", 0.3, False, False)
    with pytest.raises(ValidationError):
        T.evaluate_trust(full_input(models=(m,)), full_policy())


def test_llm_numeric_value_refused_in_every_option():
    rnd = random.Random(SEED + 97)
    g = dataclasses.replace(obs(rnd, discipline="LLM", prov="GENUINE_OBSERVATION"), value=0.99)
    for opt in ("B", "C"):
        with pytest.raises(ValidationError):
            OD.OPTIONS[opt](full_input(), full_policy(), [g], resolve)
