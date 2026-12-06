"""Operational RISK record, separate from the trust vector (CAP-21-02).

Canonical basis: TRUST_ENGINE_PRODUCT_SPECIFICATION.md ("A combined risk assessment, labeled RISK,
uses separate threat, asset, likelihood and severity context. It has no authority over trust
outcomes."), TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md ("Avoid combining a probability with an ordinal
factor unless calibrated and justified"), CAP-21-02 ("Ordinal impact and probability remain distinct
unless a calibrated policy validates a joint scale").

This module never reads or writes a trust assessment. It may carry an opaque reference (the trust
input digest) for traceability only. The scales and the risk matrix are caller-supplied EXPERIMENTAL
policy inputs: nothing here is a frozen production threshold.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from .common import ValidationError, require_id, require_int, require_probability, require_text


@dataclass(frozen=True)
class RiskPolicy:
    policy_id: str
    likelihood_scale: tuple[str, ...]  # ordered low -> high
    severity_scale: tuple[str, ...]
    matrix: Mapping[tuple[str, str], str]  # (likelihood, severity) -> level; explicit input
    probability_bins: tuple[tuple[float, str], ...] = ()  # (upper bound inclusive, likelihood level)
    calibration_ref: str | None = None  # required for probability_bins

    def __post_init__(self) -> None:
        require_id(self.policy_id, "policy_id")
        for name in ("likelihood_scale", "severity_scale"):
            scale = getattr(self, name)
            if not isinstance(scale, tuple) or not scale or len(set(scale)) != len(scale):
                raise ValidationError(f"{name} must be a non-empty tuple of distinct levels")
        for (lk, sv), lvl in self.matrix.items():
            if lk not in self.likelihood_scale or sv not in self.severity_scale:
                raise ValidationError("matrix keys must use the declared scales")
            require_id(lvl, "risk level")
        if self.probability_bins:
            if self.calibration_ref is None:
                raise ValidationError("probability bins require a calibration reference")
            require_text(self.calibration_ref, "calibration_ref")
            prev = -1.0
            for ub, lvl in self.probability_bins:
                require_probability(ub, "bin upper bound")
                if ub <= prev or lvl not in self.likelihood_scale:
                    raise ValidationError("bins must be strictly increasing and use the likelihood scale")
                prev = ub
            if prev != 1.0:
                raise ValidationError("the last bin must end at 1.0")


@dataclass(frozen=True)
class RiskInput:
    threat_ref: str
    asset_ref: str
    as_of: int
    likelihood_level: str | None = None
    likelihood_probability: float | None = None
    severity_level: str | None = None
    rationale: str = ""
    trust_reference: str | None = None  # opaque link only; never interpreted

    def __post_init__(self) -> None:
        require_id(self.threat_ref, "threat_ref")
        require_id(self.asset_ref, "asset_ref")
        require_int(self.as_of, "as_of")
        if self.likelihood_level is not None and self.likelihood_probability is not None:
            raise ValidationError("supply an ordinal likelihood or a probability, not both")
        if self.likelihood_probability is not None:
            require_probability(self.likelihood_probability, "likelihood_probability")


@dataclass(frozen=True)
class RiskAssessment:
    threat_ref: str
    asset_ref: str
    as_of: int
    state: str  # ASSESSED | COMPONENTS_ONLY | UNKNOWN
    level: str | None
    likelihood: str | float | None
    severity: str | None
    reasons: tuple[str, ...]
    policy_id: str
    trust_reference: str | None = None
    label: str = field(default="RISK")

    NOTE = "Operational risk record. It has no authority over any trust dimension or proof gate."


def assess_risk(inp: RiskInput, policy: RiskPolicy) -> RiskAssessment:
    reasons: list[str] = []
    lk: str | float | None = inp.likelihood_level
    if inp.likelihood_level is not None and inp.likelihood_level not in policy.likelihood_scale:
        raise ValidationError("likelihood level is outside the declared scale")
    if inp.severity_level is not None and inp.severity_level not in policy.severity_scale:
        raise ValidationError("severity level is outside the declared scale")
    level_lk = inp.likelihood_level
    if inp.likelihood_probability is not None:
        lk = inp.likelihood_probability
        if policy.probability_bins:
            level_lk = next(lvl for ub, lvl in policy.probability_bins if inp.likelihood_probability <= ub)
            reasons.append(f"probability mapped to ordinal under calibration {policy.calibration_ref}")
        else:
            reasons.append("JOINT_SCALE_NOT_CALIBRATED: probability is not combined with an ordinal severity")
    if lk is None or inp.severity_level is None:
        reasons.append("likelihood or severity missing")
        return RiskAssessment(inp.threat_ref, inp.asset_ref, inp.as_of, "UNKNOWN", None, lk, inp.severity_level,
                              tuple(reasons), policy.policy_id, inp.trust_reference)
    if level_lk is None:
        return RiskAssessment(inp.threat_ref, inp.asset_ref, inp.as_of, "COMPONENTS_ONLY", None, lk,
                              inp.severity_level, tuple(reasons), policy.policy_id, inp.trust_reference)
    level = policy.matrix.get((level_lk, inp.severity_level))
    if level is None:
        reasons.append("risk matrix has no cell for this combination")
        return RiskAssessment(inp.threat_ref, inp.asset_ref, inp.as_of, "COMPONENTS_ONLY", None, lk,
                              inp.severity_level, tuple(reasons), policy.policy_id, inp.trust_reference)
    reasons.append(f"matrix cell ({level_lk}, {inp.severity_level})")
    return RiskAssessment(inp.threat_ref, inp.asset_ref, inp.as_of, "ASSESSED", level, lk, inp.severity_level,
                          tuple(reasons), policy.policy_id, inp.trust_reference)
