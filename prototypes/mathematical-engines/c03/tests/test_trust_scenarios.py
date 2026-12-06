"""The twelve CLAUDE.C03 section 9 trust scenarios (synthetic inputs; computed results only)."""

from __future__ import annotations

import dataclasses
import math

import pytest
from helpers import c, full_input, full_policy

from veritrace_c03 import risk, trust
from veritrace_c03.common import Outcome, R, ValidationError, check
from veritrace_c03.trust import Dim, State

RISK_POLICY = risk.RiskPolicy("risk-synthetic", ("low", "medium", "high"), ("minor", "major", "critical"),
                              {("low", "minor"): "LOW", ("high", "critical"): "HIGH", ("low", "critical"): "MEDIUM",
                               ("high", "minor"): "MEDIUM"})


def run(**kw):
    return trust.evaluate_trust(full_input(**kw), full_policy())


def test_01_fully_supported_evidence():
    a = run()
    assert a.vector() == (State.VERIFIED, State.VERIFIED, State.VERIFIED, State.ASSESSED, State.ASSESSED,
                          State.ASSESSED)
    assert (a.proof_gate, a.interpretation, a.unresolved_required) == ("PROOF_VERIFIED_IN_SCOPE",
                                                                       "VERIFIED_IN_DECLARED_SCOPE", ())
    r = a.dimensions[Dim.R]
    assert r.estimate == 32 / 40 and r.interval[0] < 0.8 < r.interval[1]


def test_02_modified_evidence_is_noncompensatory():
    a = run(integrity_checks=(c("raw_sha256", "INVALID"), c("manifest_digest", "VALID")))
    assert a.dimensions[Dim.I].state is State.FAILED and a.dimensions[Dim.I].failed == ("raw_sha256",)
    assert (a.proof_gate, a.interpretation) == ("PROOF_FAILED", "BLOCKED_BY_DETERMINISTIC_FAILURE")
    # Strong reliability, quality and authenticity remain visible and do not compensate.
    assert a.dimensions[Dim.R].state is State.ASSESSED and a.dimensions[Dim.A].state is State.VERIFIED


def test_03_invalid_signature():
    a = run(signature=check("ed25519_signature", Outcome.INVALID, R.INVALID_SIGNATURE))
    assert a.dimensions[Dim.A].state is State.FAILED and a.proof_gate == "PROOF_FAILED"
    assert a.dimensions[Dim.I].state is State.VERIFIED


def test_04_untrusted_key():
    a = run(signer_trust=check("signer_trust", Outcome.UNTRUSTED, R.UNTRUSTED_KEY))
    assert a.dimensions[Dim.A].state is State.UNTRUSTED and a.dimensions[Dim.A].verified == ("signature",)
    assert (a.proof_gate, a.interpretation) == ("PROOF_UNTRUSTED", "BLOCKED_UNTRUSTED")


def test_05_incomplete_provenance():
    pol = full_policy(required=("raw_sha256", "manifest_digest", "provenance_lineage"))
    inp = full_input(integrity_checks=(c("raw_sha256", "VALID"), c("manifest_digest", "VALID"),
                                       check("provenance_lineage", Outcome.MISSING, R.MISSING_EVIDENCE)),
                     quality=trust.QualityEvidence(True, 990, "MISSING_SUPPORT"))
    a = trust.evaluate_trust(inp, pol)
    assert a.dimensions[Dim.I].state is State.MISSING and a.dimensions[Dim.I].missing == ("provenance_lineage",)
    assert "PROVENANCE_MISSING_SUPPORT" in a.dimensions[Dim.Q].factors["limitations"]
    assert (a.proof_gate, a.interpretation) == ("PROOF_UNRESOLVED", "UNRESOLVED")
    need = {e["dimension"]: e for e in a.explanation}["integrity"]["requiredAdditionalEvidence"]
    assert need == ["supply the required check result"]


def test_06_missing_expected_evidence():
    comp = trust.CompletenessEvidence("scope-1", True, True, 0, 9, True, ((4, 5, "CONFIRMED_OBSERVABLE"),))
    a = run(completeness=comp)
    assert a.dimensions[Dim.C].state is State.MISSING and a.dimensions[Dim.C].missing == ("4-5",)
    # Integrity of the supplied item is unaffected; the declared scope is not complete.
    assert a.proof_gate == "PROOF_VERIFIED_IN_SCOPE"
    assert a.interpretation == "UNRESOLVED" and a.unresolved_required == ("completeness",)


def test_07_conflicting_source_assessments():
    q = trust.QualityEvidence(True, 990, "EVIDENCE_SUPPORTED", (trust.Corroboration("src-a", "SUPPORTS"),
                                                                 trust.Corroboration("src-b", "CONTRADICTS")))
    a = run(quality=q)
    assert a.dimensions[Dim.Q].state is State.CONFLICTING
    assert a.dimensions[Dim.U].state is State.CONFLICTING
    assert any(u.kind == "DISAGREEMENT" and u.dimension == "quality" for u in a.uncertainty)
    # Disagreeing repeated observations of one integrity check are CONFLICTING, never averaged.
    b = run(integrity_checks=(c("raw_sha256", "VALID"), c("raw_sha256", "UNAVAILABLE"), c("manifest_digest", "VALID")))
    assert b.dimensions[Dim.I].state is State.CONFLICTING and b.proof_gate == "PROOF_UNRESOLVED"


def test_08_unavailable_blockchain_commitment():
    pol = full_policy(required=("raw_sha256", "manifest_digest", "registry_contract"))
    inp = full_input(integrity_checks=(c("raw_sha256", "VALID"), c("manifest_digest", "VALID"),
                                       check("registry_contract", Outcome.UNAVAILABLE, R.EXTERNAL_UNAVAILABLE)))
    a = trust.evaluate_trust(inp, pol)
    assert a.dimensions[Dim.I].state is State.UNAVAILABLE and a.dimensions[Dim.I].failed == ()
    assert "not evidence of tampering" in a.dimensions[Dim.I].reasons[0]
    assert a.proof_gate == "PROOF_UNRESOLVED"


def test_09_high_risk_with_valid_integrity():
    a = run()
    r = risk.assess_risk(risk.RiskInput("threat-1", "asset-1", 1000, "high", None, "critical",
                                        trust_reference=a.input_digest), RISK_POLICY)
    assert (r.state, r.level) == ("ASSESSED", "HIGH")
    assert run().to_dict() == a.to_dict()  # the risk evaluation did not touch the trust record
    assert a.interpretation == "VERIFIED_IN_DECLARED_SCOPE"


def test_10_low_risk_with_invalid_integrity():
    a = run(integrity_checks=(c("raw_sha256", "INVALID"), c("manifest_digest", "VALID")))
    r = risk.assess_risk(risk.RiskInput("threat-1", "asset-1", 1000, "low", None, "minor"), RISK_POLICY)
    assert (r.state, r.level) == ("ASSESSED", "LOW")
    assert a.proof_gate == "PROOF_FAILED"  # low risk cannot rescue a deterministic failure


def test_11_missing_dimensions():
    a = run(signature=None, signer_trust=None, completeness=None, reliability=None, quality=None)
    states = dict(zip(Dim, a.vector()))
    assert states[Dim.A] is State.MISSING and states[Dim.C] is State.UNKNOWN
    assert states[Dim.R] is State.UNKNOWN and states[Dim.Q] is State.UNKNOWN and states[Dim.U] is State.UNKNOWN
    assert a.dimensions[Dim.R].estimate is None and a.dimensions[Dim.R].interval is None
    assert a.unresolved_required == ("authenticity", "completeness", "quality", "reliability")
    kinds = {(u.kind, u.dimension) for u in a.uncertainty}
    assert {("LACK_OF_DATA", "reliability"), ("LACK_OF_DATA", "completeness")} <= kinds


@pytest.mark.parametrize("build", [
    lambda: trust.QualityEvidence(producer_confidence=1.0000001),
    lambda: trust.QualityEvidence(producer_confidence=-0.0001),
    lambda: trust.ModelAssessment(trust.ModelKind.ML, "m", "anomaly_probability", math.inf, True, True),
    lambda: trust.ModelAssessment(trust.ModelKind.NLP, "m", "calibrated_probability", -1.0, True, True),
    lambda: trust.ModelAssessment(trust.ModelKind.ML, "m", "score", True, True, True),
    lambda: full_policy(z=math.nan),
    lambda: full_policy(z=-1.96),
    lambda: full_policy(min_sample=-3),
    lambda: risk.RiskInput("t", "a", 0, likelihood_probability=1.5),
    lambda: risk.RiskInput("t", "a", 0, likelihood_probability=math.nan),
])
def test_12_out_of_domain_numeric_inputs(build):
    with pytest.raises(ValidationError):
        build()


def test_assessments_are_immutable():
    a = run()
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.proof_gate = "PROOF_VERIFIED_IN_SCOPE"
