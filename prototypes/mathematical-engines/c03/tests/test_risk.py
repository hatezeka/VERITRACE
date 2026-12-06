"""RISK is a separate record with no authority over trust (CAP-21-02)."""

from __future__ import annotations

import ast
import math

import pytest

from veritrace_c03 import risk
from veritrace_c03.common import ValidationError

SC = (("low", "medium", "high"), ("minor", "major", "critical"))
MATRIX = {(lk, sv): f"{lk}-{sv}".upper() for lk in SC[0] for sv in SC[1]}


def pol(**kw):
    args = dict(policy_id="r", likelihood_scale=SC[0], severity_scale=SC[1], matrix=MATRIX)
    args.update(kw)
    return risk.RiskPolicy(**args)


def test_risk_module_never_imports_or_reads_trust():
    src = (risk.__file__)
    tree = ast.parse(open(src, encoding="utf-8").read())
    imported = {getattr(n, "module", None) or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any("trust" in m or "verifier" in m for m in imported)


def test_matrix_assessment_and_components_only():
    a = risk.assess_risk(risk.RiskInput("t", "a", 0, "high", None, "critical"), pol())
    assert (a.state, a.level, a.label) == ("ASSESSED", "HIGH-CRITICAL", "RISK")
    sparse = pol(matrix={("low", "minor"): "L"})
    b = risk.assess_risk(risk.RiskInput("t", "a", 0, "high", None, "critical"), sparse)
    assert (b.state, b.level) == ("COMPONENTS_ONLY", None)


def test_probability_is_not_combined_without_calibration():
    a = risk.assess_risk(risk.RiskInput("t", "a", 0, None, 0.9, "critical"), pol())
    assert a.state == "COMPONENTS_ONLY" and a.level is None and a.likelihood == 0.9
    assert any(r.startswith("JOINT_SCALE_NOT_CALIBRATED") for r in a.reasons)


def test_calibrated_bins_map_probability():
    p = pol(probability_bins=((0.2, "low"), (0.7, "medium"), (1.0, "high")), calibration_ref="synthetic-cal")
    assert risk.assess_risk(risk.RiskInput("t", "a", 0, None, 0.2, "minor"), p).level == "LOW-MINOR"
    assert risk.assess_risk(risk.RiskInput("t", "a", 0, None, 0.2000001, "minor"), p).level == "MEDIUM-MINOR"
    assert risk.assess_risk(risk.RiskInput("t", "a", 0, None, 1.0, "minor"), p).level == "HIGH-MINOR"


def test_missing_components_unknown():
    assert risk.assess_risk(risk.RiskInput("t", "a", 0, "high"), pol()).state == "UNKNOWN"
    assert risk.assess_risk(risk.RiskInput("t", "a", 0, None, None, "major"), pol()).state == "UNKNOWN"


@pytest.mark.parametrize("build", [
    lambda: pol(likelihood_scale=()),
    lambda: pol(likelihood_scale=("a", "a")),
    lambda: pol(matrix={("x", "minor"): "L"}),
    lambda: pol(probability_bins=((1.0, "low"),)),
    lambda: pol(probability_bins=((0.5, "low"), (0.4, "high"), (1.0, "high")), calibration_ref="c"),
    lambda: pol(probability_bins=((0.5, "low"),), calibration_ref="c"),
    lambda: pol(probability_bins=((0.5, "nope"), (1.0, "low")), calibration_ref="c"),
    lambda: risk.RiskInput("t", "a", 0, "high", 0.5, "major"),
    lambda: risk.RiskInput("t", "a", 0, None, math.inf, "major"),
    lambda: risk.RiskInput("", "a", 0),
    lambda: risk.assess_risk(risk.RiskInput("t", "a", 0, "extreme", None, "major"), pol()),
    lambda: risk.assess_risk(risk.RiskInput("t", "a", 0, "high", None, "fatal"), pol()),
])
def test_invalid_risk_inputs(build):
    with pytest.raises(ValidationError):
        build()
