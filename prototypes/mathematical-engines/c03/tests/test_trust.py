"""Engine I: decision tables, independent oracles, properties, boundaries and invalid inputs."""

from __future__ import annotations

import dataclasses
import json
import math

import pytest
from helpers import c, full_input, full_policy, policy
from hypothesis import given
from hypothesis import strategies as st
from oracles import trust_oracle as O

from veritrace_c02.common import Interval
from veritrace_c02.gaps import (EpochRecord, MissingEvidenceDetector, Observation, Scope, SequenceSemantics,
                                StreamKey, StreamProfile, TrustedCheckpoint)
from veritrace_c03 import trust
from veritrace_c03.common import R, ValidationError, check
from veritrace_c03.trust import Dim, State

NAMES = ("raw_sha256", "manifest_digest", "merkle_inclusion", "hash_chain")
OUTCOMES = ("VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE")


# ------------------------------------------------------------------ integrity


@given(st.sets(st.sampled_from(NAMES)),
       st.lists(st.tuples(st.sampled_from(NAMES + ("extra_check",)), st.sampled_from(OUTCOMES)), max_size=8))
def test_integrity_matches_independent_decision_table(required, supplied):
    p = policy(required=tuple(required))
    rec = trust.evaluate_integrity(tuple(c(n, o) for n, o in supplied), p)
    by: dict[str, list[str]] = {}
    for n, o in supplied:
        by.setdefault(n, []).append(o)
    assert rec.state.value == O.integrity_state(set(required), by)
    assert rec.rules[0] in trust.RULES


def test_integrity_table_rows():
    p = policy()
    ev = trust.evaluate_integrity
    assert ev((c("raw_sha256", "VALID"), c("manifest_digest", "VALID")), p).state is State.VERIFIED
    assert ev((c("raw_sha256", "VALID"),), p).state is State.MISSING
    r = ev((c("raw_sha256", "INVALID"), c("manifest_digest", "MISSING")), p)
    assert r.state is State.FAILED and r.rules == ("I-3", "I-1") and r.missing == ("manifest_digest",)
    r = ev((c("raw_sha256", "INVALID"),), p)
    assert r.state is State.FAILED and r.rules == ("I-3", "I-1") and r.missing == ("manifest_digest",)
    assert ev((c("raw_sha256", "UNTRUSTED"), c("manifest_digest", "VALID")), p).state is State.UNTRUSTED
    assert ev((c("raw_sha256", "VALID"), c("raw_sha256", "INDETERMINATE"), c("manifest_digest", "VALID")),
              p).state is State.CONFLICTING
    assert ev((c("raw_sha256", "UNAVAILABLE"), c("manifest_digest", "VALID")), p).state is State.UNAVAILABLE
    assert ev((c("raw_sha256", "INDETERMINATE"), c("manifest_digest", "UNAVAILABLE")), p).state is State.INDETERMINATE
    r = ev((c("raw_sha256", "NOT_APPLICABLE"), c("manifest_digest", "VALID")), p)
    assert r.state is State.INDETERMINATE and "I-2" in r.rules
    assert ev((), policy(required=())).state is State.INDETERMINATE


def test_non_required_invalid_check_still_fails_integrity():
    r = trust.evaluate_integrity((c("raw_sha256", "VALID"), c("manifest_digest", "VALID"),
                                  c("hash_chain", "INVALID")), policy())
    assert r.state is State.FAILED and r.failed == ("hash_chain",)


def test_non_required_non_invalid_checks_are_recorded_but_do_not_decide():
    r = trust.evaluate_integrity((c("raw_sha256", "VALID"), c("manifest_digest", "VALID"),
                                  c("hash_chain", "UNAVAILABLE")), policy())
    assert r.state is State.VERIFIED and "hash_chain:UNAVAILABLE:EXTERNAL_UNAVAILABLE" in r.evidence_refs


# --------------------------------------------------------------- authenticity

SIG = (None, "VALID", "INVALID", "MISSING", "UNAVAILABLE", "INDETERMINATE", "UNTRUSTED", "NOT_APPLICABLE")
TRUST = (None, ("VALID", "MATCH"), ("UNTRUSTED", "UNTRUSTED_KEY"), ("UNTRUSTED", "KEY_REVOKED"),
         ("INDETERMINATE", "CONFLICTING_EVIDENCE"), ("INDETERMINATE", "TRUST_TIME_AMBIGUOUS"),
         ("INDETERMINATE", "TRUST_NOT_CONFIGURED"), ("INVALID", "CONTENT_MISMATCH"), ("MISSING", "MISSING_REFERENCE"))


@pytest.mark.parametrize("sig", SIG)
@pytest.mark.parametrize("tr", TRUST)
def test_authenticity_matches_independent_table(sig, tr):
    s = None if sig is None else c("ed25519_signature", sig)
    t = None if tr is None else (c("signer_trust", "VALID") if tr[0] == "VALID"
                                 else check("signer_trust", trust.Outcome(tr[0]), tr[1]))
    rec = trust.evaluate_authenticity(s, t, policy())
    assert rec.state.value == O.authenticity_state(sig, tr)


def test_authenticity_not_applicable_by_policy():
    rec = trust.evaluate_authenticity(None, None, policy(auth=False))
    assert rec.state is State.NOT_APPLICABLE and rec.rules == ("A-0",)


def test_valid_signature_alone_is_not_authenticity():
    rec = trust.evaluate_authenticity(c("ed25519_signature", "VALID"), None, policy())
    assert rec.state is State.INDETERMINATE and rec.rules == ("A-4",) and rec.missing == ("signer_trust",)


# ----------------------------------------------------------------- proof gate


@given(st.sampled_from(OUTCOMES + ("ABSENT",)), st.sampled_from(SIG), st.sampled_from(TRUST))
def test_proof_gate_matches_oracle(raw, sig, tr):
    checks = (c("manifest_digest", "VALID"),) + (() if raw == "ABSENT" else (c("raw_sha256", raw),))
    s = None if sig is None else c("ed25519_signature", sig)
    t = None if tr is None else (c("signer_trust", "VALID") if tr[0] == "VALID"
                                 else check("signer_trust", trust.Outcome(tr[0]), tr[1]))
    a = trust.evaluate_trust(full_input(integrity_checks=checks, signature=s, signer_trust=t), full_policy())
    assert a.proof_gate == O.proof_gate(a.dimensions[Dim.I].state.value, a.dimensions[Dim.A].state.value)
    if a.proof_gate == "PROOF_FAILED":
        assert a.interpretation == "BLOCKED_BY_DETERMINISTIC_FAILURE"
    elif a.proof_gate == "PROOF_UNTRUSTED":
        assert a.interpretation == "BLOCKED_UNTRUSTED"
    elif a.proof_gate == "PROOF_UNRESOLVED":
        assert a.interpretation == "UNRESOLVED"


# ------------------------------------------------------------------ completeness

GAP_STATES = ("PENDING", "CONFIRMED_OBSERVABLE", "UNKNOWN", "CLOSED_SCOPE", "REOPENED", "DELAYED_RESOLVED")


@given(st.booleans(), st.booleans(), st.one_of(st.none(), st.integers(0, 20)), st.one_of(st.none(), st.integers(0, 40)),
       st.booleans(),
       st.lists(st.tuples(st.integers(0, 50), st.integers(0, 5), st.sampled_from(GAP_STATES)), max_size=4))
def test_completeness_matches_oracle(observable, authenticated, lo, hi, trusted, raw_gaps):
    if lo is not None and hi is not None and hi < lo - 1:
        hi = lo - 1
    gaps = tuple((a, a + w, s) for a, w, s in raw_gaps)
    ev = trust.CompletenessEvidence("scope", observable, authenticated, lo, hi, trusted, gaps)
    assert trust.evaluate_completeness(ev).state.value == O.completeness_state(
        observable, authenticated, lo, hi, trusted, list(gaps))


def test_completeness_rows():
    E = trust.CompletenessEvidence
    assert trust.evaluate_completeness(None).state is State.UNKNOWN
    assert trust.evaluate_completeness(E("s", False, True, 0, 9, True)).rules == ("C-1",)
    assert trust.evaluate_completeness(E("s", True, False, 0, 9, True)).rules == ("C-2",)
    r = trust.evaluate_completeness(E("s", True, True, 0, 9, True, ((3, 4, "CONFIRMED_OBSERVABLE"),)))
    assert r.state is State.MISSING and r.missing == ("3-4",)
    assert trust.evaluate_completeness(E("s", True, True, 0, 9, False)).rules == ("C-6",)
    assert trust.evaluate_completeness(E("s", True, True, 0, None, True)).rules == ("C-6",)
    r = trust.evaluate_completeness(E("s", True, True, 0, 9, True, ((20, 25, "CONFIRMED_OBSERVABLE"),)))
    assert r.state is State.VERIFIED  # gap outside the expected range


def _detector(missing: set[int], n: int = 10):
    scope = Scope("t1", "src", "stream", "e1")
    prof = StreamProfile(StreamKey("t1", "src", "stream"), SequenceSemantics.CONTIGUOUS, "pv")
    d = MissingEvidenceDetector(max_open_gaps_per_epoch=100)
    d.register_profile(prof)
    d.register_epoch(EpochRecord(scope, True, 0, "auth"))
    for k in range(n):
        if k not in missing:
            d.observe(Observation(scope, k, f"ev-{k}", bytes([k]) * 32, k, f"o-{k}"))
    return d, scope, prof


def test_completeness_from_detector_full_range():
    d, scope, prof = _detector(set())
    cp = TrustedCheckpoint(scope, 9, "cp", True, 100)
    d.apply_checkpoint(cp)
    ev = trust.completeness_from_detector(d, scope, prof, cp)
    assert (ev.expected_lo, ev.expected_hi, ev.boundary_trusted) == (0, 9, True)
    assert trust.evaluate_completeness(ev).state is State.VERIFIED


def test_completeness_from_detector_gap_and_boundaries():
    d, scope, prof = _detector({5})
    assert trust.evaluate_completeness(trust.completeness_from_detector(d, scope, prof, None)).state \
        is State.INDETERMINATE
    untrusted = TrustedCheckpoint(scope, 9, "cp", False, 100)
    ev = trust.completeness_from_detector(d, scope, prof, untrusted)
    assert ev.boundary_trusted is False and ev.expected_hi is None
    assert any(g[0] == 5 for g in ev.gaps)
    assert trust.evaluate_completeness(trust.completeness_from_detector(d, scope, None, None)).state is State.UNKNOWN
    other = StreamProfile(StreamKey("t1", "src", "other"), SequenceSemantics.CONTIGUOUS, "pv")
    with pytest.raises(ValidationError):
        trust.completeness_from_detector(d, scope, other, None)


# ------------------------------------------------------------------ reliability


@given(st.integers(1, 400), st.data(), st.floats(0.1, 4.0))
def test_wilson_interval_equals_quadratic_roots(n, data, z):
    k = data.draw(st.integers(0, n))
    lo, hi = trust.wilson_interval(k, n, z)
    olo, ohi = O.wilson_roots(k, n, z)
    assert math.isclose(lo, olo, abs_tol=1e-9) and math.isclose(hi, ohi, abs_tol=1e-9)
    assert 0.0 <= lo <= k / n <= hi <= 1.0


@pytest.mark.parametrize("n", [1, 7, 203, 10_000])
def test_regression_wilson_exact_boundaries(n):
    # Regression (C03 defect D-I-2): k = 0 produced a lower bound of ~3e-21 instead of 0.
    assert trust.wilson_interval(0, n, 0.109375)[0] == 0.0
    assert trust.wilson_interval(n, n, 0.109375)[1] == 1.0


@pytest.mark.parametrize("state", ["PENDING", "REOPENED", "UNKNOWN", "CLOSED_SCOPE", "CONFIRMED_OBSERVABLE"])
def test_regression_single_gap_state_does_not_crash(state):
    # Regression (C03 defect D-I-1): gap evidence with only one state raised TypeError (list + tuple).
    ev = trust.CompletenessEvidence("s", True, True, 0, None, False, ((0, 0, state),))
    expected = {"PENDING": State.INDETERMINATE, "REOPENED": State.INDETERMINATE, "UNKNOWN": State.UNKNOWN,
                "CLOSED_SCOPE": State.UNKNOWN, "CONFIRMED_OBSERVABLE": State.MISSING}[state]
    assert trust.evaluate_completeness(ev).state is expected


def _adj(i, correct, *, group=None, cohort="c", src="s", at=100):
    return trust.Adjudication(src, f"it-{i}", cohort, correct, at, "analyst", group)


def test_reliability_dedupes_dependency_groups():
    recs = tuple(_adj(i, True, group=f"g{i % 4}") for i in range(40))
    r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs), policy(min_sample=4, z=1.96), 200)
    assert r.state is State.ASSESSED and r.factors["groups"] == 4 and r.estimate == 1.0
    r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs), policy(min_sample=5, z=1.96), 200)
    assert r.state is State.UNKNOWN and r.estimate is None and r.interval is None and r.rules == ("R-1",)


def test_reliability_cohort_source_and_window_filters():
    recs = (tuple(_adj(i, True) for i in range(10)) + tuple(_adj(100 + i, False, cohort="other") for i in range(10))
            + tuple(_adj(200 + i, False, src="x") for i in range(10)) + tuple(_adj(300 + i, False, at=500)
                                                                               for i in range(5))
            + tuple(_adj(400 + i, False, at=10) for i in range(5)))
    r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs),
                                   policy(min_sample=5, z=1.96, max_age=150), 200)
    assert r.factors["excluded"] == {"otherSourceOrCohort": 20, "outsideWindow": 10}
    assert r.factors["groups"] == 10 and r.estimate == 1.0 and r.scope == "source=s cohort=c"


def test_reliability_conflicted_groups_excluded_and_reported():
    recs = (_adj(1, True, group="g"), _adj(2, False, group="g")) + tuple(_adj(10 + i, True) for i in range(3))
    r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs), policy(min_sample=30, z=1.96), 200)
    assert r.state is State.CONFLICTING and r.conflicting == ("g",) and r.estimate is None
    r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs), policy(min_sample=3, z=1.96), 200)
    assert r.state is State.ASSESSED and r.factors["groups"] == 3 and r.conflicting == ("g",)


def test_reliability_requires_explicit_experimental_parameters():
    recs = tuple(_adj(i, True) for i in range(100))
    for p in (policy(), policy(min_sample=10), policy(z=1.96)):
        r = trust.evaluate_reliability(trust.ReliabilityEvidence("s", "c", recs), p, 200)
        assert r.state is State.UNKNOWN and r.estimate is None
    assert trust.evaluate_reliability(None, policy(), 0).rules == ("R-0",)
    empty = trust.ReliabilityEvidence("s", "c", ())
    assert trust.evaluate_reliability(empty, policy(min_sample=1, z=1.0), 0).rules == ("R-0",)


# ---------------------------------------------------------------------- quality


def test_quality_rules():
    Q = trust.QualityEvidence
    ev = trust.evaluate_quality
    p = policy(q_age=10)
    assert ev(None, p, 0).state is State.UNKNOWN
    assert ev(Q(schema_valid=False), p, 0).state is State.FAILED
    assert ev(Q(), p, 0).rules == ("Q-3",)
    r = ev(Q(True, 95, "EVIDENCE_SUPPORTED", (trust.Corroboration("a", "SUPPORTS"),)), p, 100)
    assert r.state is State.ASSESSED and r.factors["freshness"] == "FRESH" and r.factors["limitations"] == []
    assert ev(Q(True, 50), p, 100).factors["freshness"] == "STALE"
    assert ev(Q(True, 150), p, 100).factors["freshness"] == "FUTURE_OBSERVATION"
    assert ev(Q(True, 50), policy(), 100).factors["freshness"] == "NOT_EVALUATED"
    assert ev(Q(True, provenance_support="CONFLICTED"), p, 0).state is State.CONFLICTING
    contra = (trust.Corroboration("a", "SUPPORTS"), trust.Corroboration("b", "CONTRADICTS"))
    assert ev(Q(True, corroborations=contra), p, 0).state is State.CONFLICTING


def test_quality_corroboration_is_dependency_deduplicated():
    same = tuple(trust.Corroboration(f"s{i}", "SUPPORTS", "feed-1") for i in range(5))
    r = trust.evaluate_quality(trust.QualityEvidence(True, corroborations=same), policy(), 0)
    assert r.factors["independentSupporting"] == 1


def test_producer_confidence_is_preserved_but_never_used():
    a = trust.evaluate_quality(trust.QualityEvidence(True, 0, None, (), 0.0), policy(q_age=5), 0)
    b = trust.evaluate_quality(trust.QualityEvidence(True, 0, None, (), 1.0), policy(q_age=5), 0)
    assert a.state is b.state and a.factors["producerConfidenceUsed"] is False
    assert {k: v for k, v in a.factors.items() if k != "producerConfidence"} == \
           {k: v for k, v in b.factors.items() if k != "producerConfidence"}


# ----------------------------------------------------------------- model inputs

MODEL = st.builds(
    trust.ModelAssessment, st.sampled_from([trust.ModelKind.ML, trust.ModelKind.NLP]), st.just("m-1"),
    st.sampled_from(["calibrated_probability", "anomaly_probability"]), st.floats(0, 1), st.booleans(),
    st.just(True), st.lists(st.sampled_from(["INTEGRITY_VERIFIED", "SIGNER_TRUSTED", "COMPLETE"]),
                            max_size=3).map(tuple))
LLM = st.builds(trust.ModelAssessment, st.just(trust.ModelKind.LLM), st.just("llm-1"), st.just("narrative"),
                st.none(), st.just(False), st.just(True),
                st.just(("INTEGRITY_VERIFIED", "NO_TAMPERING")), st.text(max_size=20))


@given(st.sampled_from(OUTCOMES), st.sampled_from(SIG[1:]), st.lists(st.one_of(MODEL, LLM), max_size=4))
def test_models_never_change_proof_dimensions(raw, sig, models):
    base = full_input(integrity_checks=(c("raw_sha256", raw), c("manifest_digest", "VALID")),
                      signature=c("ed25519_signature", sig))
    a = trust.evaluate_trust(base, full_policy())
    b = trust.evaluate_trust(dataclasses.replace(base, models=tuple(models)), full_policy())
    for d in (Dim.I, Dim.A, Dim.C, Dim.R, Dim.Q):
        assert a.dimensions[d] == b.dimensions[d]
    assert (a.proof_gate, a.interpretation) == (b.proof_gate, b.interpretation)
    assert len(b.ignored_assertions) == sum(len(m.asserted_claims) for m in models)
    assert all(m["authority"].startswith("none") for m in b.model_inputs)


def test_ml_nlp_llm_are_distinct_and_validated():
    assert {k.value for k in trust.ModelKind} == {"ML", "NLP", "LLM"}
    with pytest.raises(ValidationError):
        trust.ModelAssessment(trust.ModelKind.LLM, "llm", "confidence", 0.9, False, True)
    with pytest.raises(ValidationError):
        trust.ModelAssessment(trust.ModelKind.ML, "m", "calibrated_probability", 1.2, True, True)
    with pytest.raises(ValidationError):
        trust.ModelAssessment(trust.ModelKind.ML, "m", "score", math.nan, True, True)
    with pytest.raises(ValidationError):
        trust.ModelAssessment("ML", "m", "score", 1.0, True, True)
    real = trust.ModelAssessment(trust.ModelKind.ML, "m", "score", 3.0, False, False)
    with pytest.raises(ValidationError, match="synthetic"):
        trust.evaluate_trust(full_input(models=(real,)), full_policy())


def test_uncalibrated_ml_adds_measurement_scope_uncertainty_only():
    m = trust.ModelAssessment(trust.ModelKind.ML, "m", "score", 3.0, False, True)
    a = trust.evaluate_trust(full_input(models=(m,)), full_policy())
    assert any(u.kind == "MEASUREMENT_SCOPE" and u.dimension == "model" for u in a.uncertainty)
    assert a.interpretation == "VERIFIED_IN_DECLARED_SCOPE"


# ---------------------------------------------------- determinism and explanation


def test_assessment_is_deterministic_and_input_digest_is_order_independent():
    a = trust.evaluate_trust(full_input(), full_policy())
    b = trust.evaluate_trust(full_input(), full_policy())
    assert a.to_dict() == b.to_dict()
    rev = full_input(integrity_checks=(c("manifest_digest", "VALID"), c("raw_sha256", "VALID")))
    assert trust.evaluate_trust(rev, full_policy()).input_digest == a.input_digest
    other = full_input(as_of=1001)
    assert trust.evaluate_trust(other, full_policy()).input_digest != a.input_digest
    assert trust.evaluate_trust(full_input(), full_policy(min_sample=31)).input_digest != a.input_digest


def test_explanation_is_built_only_from_evaluated_rules():
    for inp in (full_input(), full_input(integrity_checks=(c("raw_sha256", "INVALID"),)),
                full_input(completeness=None, reliability=None, quality=None, signer_trust=None)):
        a = trust.evaluate_trust(inp, full_policy())
        for e in a.explanation:
            for r in e["rules"]:
                assert trust.RULES[r["id"]] == r["text"]
        dims = {e["dimension"]: e for e in a.explanation}
        for d in Dim:
            assert dims[d.value]["state"] == a.dimensions[d].state.value
            assert [r["id"] for r in dims[d.value]["rules"]] == list(a.dimensions[d].rules)
        assert dims["proofGate"]["state"] == a.proof_gate


def test_no_scalar_score_and_json_serializable():
    d = trust.evaluate_trust(full_input(), full_policy()).to_dict()
    json.dumps(d)

    def keys(x):
        if isinstance(x, dict):
            for k, v in x.items():
                yield k
                yield from keys(v)
        elif isinstance(x, list):
            for v in x:
                yield from keys(v)
    assert not [k for k in keys(d) if "score" in k.lower() or k.lower() in ("aggregate", "overall", "total")]
    assert set(d["T"]) == {x.value for x in Dim}
    assert d["policy"]["experimental"]["reliabilityMinSample"] == 30


def test_rule_table_ids_are_unique_and_namespaced():
    ids = [k for k, _ in trust.iter_rules()]
    assert len(ids) == len(set(ids)) and all(i.split("-")[0] in {"I", "A", "C", "R", "Q", "U", "X", "P"} for i in ids)


# -------------------------------------------------------------- invalid input


@pytest.mark.parametrize("kw", [
    dict(required_dimensions=frozenset({Dim.U})),
    dict(required_dimensions=frozenset({Dim.A}), authenticity_applicable=False),
    dict(required_dimensions={Dim.I}),
    dict(reliability_min_sample=0), dict(reliability_min_sample=True), dict(reliability_z=-1.0),
    dict(reliability_z=math.inf), dict(reliability_z=0), dict(reliability_max_age=-1), dict(quality_max_age=1.5),
    dict(required_integrity_checks={"raw_sha256"}), dict(required_integrity_checks=frozenset({""})),
    dict(authenticity_applicable=1),
])
def test_policy_rejects_out_of_domain(kw):
    args = dict(policy_id="p", version="1", required_integrity_checks=frozenset({"raw_sha256"}),
                signing_purpose="sign", required_dimensions=frozenset())
    args.update(kw)
    with pytest.raises(ValidationError):
        trust.TrustPolicy(**args)


@pytest.mark.parametrize("build", [
    lambda: trust.CompletenessEvidence("s", True, True, 5, 2, True),
    lambda: trust.CompletenessEvidence("s", True, True, -1, 2, True),
    lambda: trust.CompletenessEvidence("s", 1, True, 0, 2, True),
    lambda: trust.CompletenessEvidence("s", True, True, 0, 2, True, ((1, 2, "MAYBE"),)),
    lambda: trust.CompletenessEvidence("s", True, True, 0, 2, True, ((3, 2, "PENDING"),)),
    lambda: trust.Adjudication("s", "i", "c", 1, 0, "a"),
    lambda: trust.Adjudication("s", "i", "c", True, 0.5, "a"),
    lambda: trust.ReliabilityEvidence("s", "c", [1]),
    lambda: trust.Corroboration("s", "MAYBE"),
    lambda: trust.QualityEvidence(schema_valid="yes"),
    lambda: trust.QualityEvidence(producer_confidence=1.5),
    lambda: trust.QualityEvidence(producer_confidence=math.nan),
    lambda: trust.QualityEvidence(provenance_support="TRUSTED"),
    lambda: trust.QualityEvidence(corroborations=("x",)),
    lambda: trust.QualityEvidence(observed_at=True),
    lambda: full_input(as_of=1.5),
    lambda: full_input(as_of=True),
    lambda: full_input(integrity_checks=("raw_sha256",)),
    lambda: full_input(signature="VALID"),
    lambda: full_input(models=("m",)),
    lambda: full_input(event_interval=(0, 1)),
    lambda: full_input(tenant=""),
])
def test_inputs_reject_out_of_domain(build):
    with pytest.raises(ValidationError):
        build()


def test_evaluate_trust_requires_typed_inputs():
    with pytest.raises(ValidationError):
        trust.evaluate_trust({"integrity": "VALID"}, full_policy())
    with pytest.raises(ValidationError):
        trust.evaluate_trust(full_input(), {"policy": 1})


def test_check_type_enforces_match_iff_valid():
    with pytest.raises(ValidationError):
        trust.Check("x", trust.Outcome.VALID, R.CONTENT_MISMATCH.value)
    with pytest.raises(ValidationError):
        trust.Check("x", trust.Outcome.INVALID, R.MATCH.value)
    with pytest.raises(ValidationError):
        trust.Check("x", "VALID", R.MATCH.value)


def test_event_interval_adds_measurement_scope_component():
    a = trust.evaluate_trust(full_input(event_interval=Interval(0, 30)), full_policy())
    comp = [u for u in a.uncertainty if u.dimension == "clock"]
    assert comp and comp[0].magnitude == 30.0
