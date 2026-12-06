"""Engine I — Multidimensional Cyber Trust Intelligence (IN-01, P32 reference prototype).

Canonical basis:
  * TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md: T(e) = (integrity, authenticity, completeness,
    reliability, quality, uncertainty); every dimension is a typed record (state, estimate where
    meaningful, interval where justified, evidence IDs, time, scope, method/version); noncompensatory
    rules for cryptographic failures; unavailable proof is not failure evidence; preserve contradictory
    evidence and abstain; weighted aggregation is DEFERRED; reliability only with labelled external
    evidence, reported by cohort, no extrapolation; sampling uncertainty separate from disagreement.
  * TRUST_ENGINE_PRODUCT_SPECIFICATION.md: T(e,p); the dimension table; decision procedure steps 1-5;
    state vocabulary VERIFIED, FAILED, UNKNOWN, INDETERMINATE, CONFLICTING, UNTRUSTED, MISSING,
    UNAVAILABLE, NOT_APPLICABLE; RISK is separate (see `risk.py`).
  * INNOVATION_FUNCTIONAL_CONTRACTS.md IN-01: "Return the vector and separate proof gate, conflict and
    risk records"; heuristic scores and LLM explanations cannot modify claims of integrity.
  * CAP-21-01: "No universal aggregate score; statistical or model outputs cannot decide proof."

Prototype interpretations (recorded in the C03 handoff, NOT approved contracts):
  * OD-I-1  State `ASSESSED` for scoped reliability/quality assessments and the uncertainty record. The
            canonical text describes such assessments but names no state for them.
  * OD-I-2  Precedence among non-success integrity outcomes: INVALID > UNTRUSTED > CONFLICTING >
            INDETERMINATE > UNAVAILABLE > MISSING. All per-check outcomes stay visible.
  * OD-I-3  Reliability estimator: Wilson score interval over dependency-deduplicated adjudicated groups;
            `min_sample`, `z` and `max_age` are EXPERIMENTAL policy inputs with no default.
  * OD-I-4  Quality factor rules (schema, freshness, provenance support, corroboration) and their limits.
  * OD-I-5  Completeness without a trusted end boundary is INDETERMINATE (tail cannot be excluded).
  * OD-I-6  Proof-gate and interpretation names (PROOF_* / *_IN_DECLARED_SCOPE).

No AI model is built or called. ML / NLP / LLM outputs are accepted only as typed, clearly labelled
inputs; they are recorded and can never change I, A, C or R.
"""

from __future__ import annotations

import enum
import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from veritrace_c02.common import Interval
from veritrace_c02.gaps import (GapState, MissingEvidenceDetector, Scope, SequenceSemantics, StreamProfile,
                                TrustedCheckpoint)

from .common import (Check, Outcome, R, ValidationError, require_id, require_int, require_positive_number,
                     require_probability, require_text, snapshot_digest)

METHOD_VERSION = "veritrace-c03-trust/0.1-prototype"


class Dim(str, enum.Enum):
    I = "integrity"
    A = "authenticity"
    C = "completeness"
    R = "reliability"
    Q = "quality"
    U = "uncertainty"


class State(str, enum.Enum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNTRUSTED = "UNTRUSTED"
    UNKNOWN = "UNKNOWN"
    INDETERMINATE = "INDETERMINATE"
    CONFLICTING = "CONFLICTING"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ASSESSED = "ASSESSED"  # prototype (OD-I-1)


# Rule table. Explanations are composed only from these entries, keyed by the rules that fired.
RULES: Mapping[str, str] = {
    "I-0": "policy requires no integrity check: required evidence with no applicable check is INDETERMINATE",
    "I-1": "a required integrity check was not supplied: MISSING",
    "I-2": "a policy-required check reported NOT_APPLICABLE: policy/check conflict, INDETERMINATE",
    "I-3": "a supplied integrity check is INVALID: FAILED; no other factor can compensate",
    "I-4": "an integrity check verified only against an untrusted reference: UNTRUSTED",
    "I-5": "repeated observations of one check disagree: CONFLICTING",
    "I-6": "a required integrity check is INDETERMINATE (unsupported, malformed or contract unresolved)",
    "I-7": "a required integrity dependency is UNAVAILABLE; this is not evidence of tampering",
    "I-8": "every required integrity check is VALID: VERIFIED for the declared scope only",
    "A-0": "policy marks authenticity not applicable",
    "A-1": "no signature result supplied: MISSING",
    "A-2": "signature does not verify: FAILED",
    "A-3": "signature result is not determinate (malformed, missing or unavailable input)",
    "A-4": "signature verifies but signer trust was not evaluated: INDETERMINATE (unknown trust history)",
    "A-5": "signature verifies under a key with no trusted binding for this use: UNTRUSTED",
    "A-6": "independent trust statements disagree about the key: CONFLICTING",
    "A-7": "signer trust is not determinate (time ambiguity, missing reference or unresolved policy)",
    "A-8": "signature verifies and an independently configured binding covers tenant, purpose and time: VERIFIED",
    "C-0": "no completeness evidence supplied: UNKNOWN",
    "C-1": "stream has no observable sequence contract: completeness not observable, UNKNOWN",
    "C-2": "epoch start is not authenticated: INDETERMINATE",
    "C-3": "a confirmed-observable gap lies in the expected range: MISSING",
    "C-4": "an UNKNOWN or closed-scope range lies in the expected range: UNKNOWN",
    "C-5": "a gap is PENDING or REOPENED: INDETERMINATE until resolved or confirmed",
    "C-6": "no trusted end boundary: tail truncation cannot be excluded, INDETERMINATE",
    "C-7": "no open gap over the authenticated range up to a trusted boundary: VERIFIED over that range only",
    "R-0": "no adjudicated history for this source and cohort: UNKNOWN (no reliability percentage)",
    "R-1": "adjudicated groups below the policy minimum sample: UNKNOWN (count reported, no estimate)",
    "R-2": "adjudications disagree and the remaining sample is below the minimum: CONFLICTING",
    "R-3": "estimate with Wilson interval over dependency-deduplicated groups in this cohort: ASSESSED",
    "Q-0": "no quality evidence supplied: UNKNOWN",
    "Q-1": "schema validation failed: FAILED",
    "Q-2": "independent contradiction or conflicted provenance: CONFLICTING",
    "Q-3": "every quality factor is unknown: UNKNOWN",
    "Q-4": "quality factors assessed with their stated limitations: ASSESSED",
    "U-1": "uncertainty includes disagreement: CONFLICTING",
    "U-2": "uncertainty includes lack of data: UNKNOWN",
    "U-3": "uncertainty limited to sampling or measurement scope: ASSESSED",
    "X-1": "a model or narrative assertion about proof state was recorded and ignored",
    "P-1": "integrity or authenticity FAILED: proof gate PROOF_FAILED",
    "P-2": "integrity or authenticity UNTRUSTED: proof gate PROOF_UNTRUSTED",
    "P-3": "integrity VERIFIED and authenticity VERIFIED or not applicable: PROOF_VERIFIED_IN_SCOPE",
    "P-4": "proof gate PROOF_UNRESOLVED",
}

# What additional evidence would change a non-success state (from the rule that fired).
_NEEDS: Mapping[str, str] = {
    "I-1": "supply the required check result", "I-2": "resolve the policy/check applicability conflict",
    "I-5": "adjudicate the conflicting observations", "I-6": "supply a supported representation or contract resolution",
    "I-7": "retry the unavailable dependency within policy", "I-4": "supply an independently trusted reference",
    "A-1": "supply the detached signature", "A-3": "supply a well-formed signature and key",
    "A-4": "supply an independently configured key trust store", "A-5": "obtain an authorized binding for this key",
    "A-6": "resolve the conflicting key trust statements", "A-7": "supply a trusted signing time or resolve trust policy",
    "C-0": "supply sequence-completeness evidence", "C-1": "completeness requires an authenticated sequence contract",
    "C-2": "authenticate the epoch start", "C-3": "recover or explain the confirmed missing range",
    "C-4": "restore collector health/clock qualification or accept the closed scope",
    "C-5": "wait for the grace decision or late arrival", "C-6": "supply a trusted checkpoint boundary",
    "R-0": "supply adjudicated history for this cohort", "R-1": "accumulate adjudicated outcomes",
    "R-2": "adjudicate disagreeing outcomes", "Q-0": "supply schema, freshness, provenance or corroboration inputs",
    "Q-2": "adjudicate the contradiction", "Q-3": "supply at least one quality factor",
}

_INTEGRITY_ORDER = (Outcome.INVALID, Outcome.UNTRUSTED, "CONFLICTING", Outcome.INDETERMINATE,
                    Outcome.UNAVAILABLE, Outcome.MISSING)


# ------------------------------------------------------------------ policy and inputs


@dataclass(frozen=True)
class TrustPolicy:
    """Approved policy p in T(e,p). Numeric parameters are EXPERIMENTAL inputs with no frozen default."""

    policy_id: str
    version: str
    required_integrity_checks: frozenset[str]
    signing_purpose: str
    required_dimensions: frozenset[Dim]
    authenticity_applicable: bool = True
    reliability_min_sample: int | None = None
    reliability_z: float | None = None
    reliability_max_age: int | None = None
    quality_max_age: int | None = None

    def __post_init__(self) -> None:
        require_id(self.policy_id, "policy_id")
        require_id(self.version, "version")
        require_id(self.signing_purpose, "signing_purpose")
        if not isinstance(self.required_integrity_checks, frozenset):
            raise ValidationError("required_integrity_checks must be a frozenset")
        for c in self.required_integrity_checks:
            require_id(c, "required check")
        if not isinstance(self.required_dimensions, frozenset) or \
                any(not isinstance(d, Dim) for d in self.required_dimensions) or Dim.U in self.required_dimensions:
            raise ValidationError("required_dimensions must be a frozenset of Dim excluding U")
        if not isinstance(self.authenticity_applicable, bool):
            raise ValidationError("authenticity_applicable must be bool")
        if Dim.A in self.required_dimensions and not self.authenticity_applicable:
            raise ValidationError("authenticity cannot be both required and not applicable")
        if self.reliability_min_sample is not None:
            require_int(self.reliability_min_sample, "reliability_min_sample", minimum=1)
        if self.reliability_z is not None:
            require_positive_number(self.reliability_z, "reliability_z")
        for n in ("reliability_max_age", "quality_max_age"):
            if getattr(self, n) is not None:
                require_int(getattr(self, n), n, minimum=0)

    def projection(self) -> dict:
        return {"policy": self.policy_id, "version": self.version,
                "requiredIntegrity": sorted(self.required_integrity_checks), "purpose": self.signing_purpose,
                "requiredDimensions": sorted(d.value for d in self.required_dimensions),
                "authenticityApplicable": self.authenticity_applicable,
                "experimental": {"reliabilityMinSample": self.reliability_min_sample,
                                 "reliabilityZ": self.reliability_z, "reliabilityMaxAge": self.reliability_max_age,
                                 "qualityMaxAge": self.quality_max_age}}


@dataclass(frozen=True)
class CompletenessEvidence:
    """Observable sequence completeness for one scope (from Engine H; see `completeness_from_detector`)."""

    scope_ref: str
    observable: bool
    epoch_authenticated: bool
    expected_lo: int | None
    expected_hi: int | None
    boundary_trusted: bool
    gaps: tuple[tuple[int, int, str], ...] = ()

    def __post_init__(self) -> None:
        require_id(self.scope_ref, "scope_ref")
        for n in ("observable", "epoch_authenticated", "boundary_trusted"):
            if not isinstance(getattr(self, n), bool):
                raise ValidationError(f"{n} must be bool")
        for n in ("expected_lo", "expected_hi"):
            if getattr(self, n) is not None:
                require_int(getattr(self, n), n, minimum=0)
        if self.expected_lo is not None and self.expected_hi is not None and self.expected_hi < self.expected_lo - 1:
            raise ValidationError("expected_hi must be >= expected_lo - 1")
        states = {s.value for s in GapState}
        for g in self.gaps:
            if len(g) != 3 or g[2] not in states:
                raise ValidationError("gaps must be (lo, hi, GapState value)")
            require_int(g[0], "gap lo", minimum=0)
            require_int(g[1], "gap hi", minimum=g[0])


@dataclass(frozen=True)
class Adjudication:
    """One adjudicated past assertion of a source (externally labelled ground truth)."""

    source_id: str
    item_id: str
    cohort: str
    correct: bool
    adjudicated_at: int
    adjudicator: str
    dependency_group: str | None = None

    def __post_init__(self) -> None:
        for n in ("source_id", "item_id", "cohort", "adjudicator"):
            require_id(getattr(self, n), n)
        if not isinstance(self.correct, bool):
            raise ValidationError("correct must be bool")
        require_int(self.adjudicated_at, "adjudicated_at")
        if self.dependency_group is not None:
            require_id(self.dependency_group, "dependency_group")


@dataclass(frozen=True)
class ReliabilityEvidence:
    source_id: str
    cohort: str
    records: tuple[Adjudication, ...]

    def __post_init__(self) -> None:
        require_id(self.source_id, "source_id")
        require_id(self.cohort, "cohort")
        if not isinstance(self.records, tuple) or any(not isinstance(r, Adjudication) for r in self.records):
            raise ValidationError("records must be a tuple of Adjudication")


@dataclass(frozen=True)
class Corroboration:
    source_id: str
    stance: str  # SUPPORTS | CONTRADICTS
    dependency_group: str | None = None

    def __post_init__(self) -> None:
        require_id(self.source_id, "source_id")
        if self.stance not in ("SUPPORTS", "CONTRADICTS"):
            raise ValidationError("stance must be SUPPORTS or CONTRADICTS")
        if self.dependency_group is not None:
            require_id(self.dependency_group, "dependency_group")


_SUPPORT_STATUSES = frozenset({"DECLARED", "EVIDENCE_SUPPORTED", "INDEPENDENTLY_VERIFIED", "CONFLICTED",
                               "UNRESOLVED", "MISSING_SUPPORT", "EXTERNAL_PENDING", "NOT_VISIBLE"})


@dataclass(frozen=True)
class QualityEvidence:
    schema_valid: bool | None = None
    observed_at: int | None = None
    provenance_support: str | None = None  # Engine G support_status value
    corroborations: tuple[Corroboration, ...] = ()
    producer_confidence: float | None = None  # preserved separately, never used in a rule

    def __post_init__(self) -> None:
        if self.schema_valid is not None and not isinstance(self.schema_valid, bool):
            raise ValidationError("schema_valid must be bool or None")
        if self.observed_at is not None:
            require_int(self.observed_at, "observed_at")
        if self.provenance_support is not None and self.provenance_support not in _SUPPORT_STATUSES:
            raise ValidationError("provenance_support must be an Engine G support status")
        if any(not isinstance(c, Corroboration) for c in self.corroborations):
            raise ValidationError("corroborations must be Corroboration")
        if self.producer_confidence is not None:
            require_probability(self.producer_confidence, "producer_confidence")


class ModelKind(str, enum.Enum):
    """ML, NLP and LLM are distinct input classes (AGENTS.md; TRUST_ENGINE step 3)."""

    ML = "ML"
    NLP = "NLP"
    LLM = "LLM"


_PROBABILITY_OUTPUTS = frozenset({"calibrated_probability", "anomaly_probability"})


@dataclass(frozen=True)
class ModelAssessment:
    """A typed, versioned model output supplied as INPUT. `synthetic` must be True in this package."""

    kind: ModelKind
    model_ref: str
    output_kind: str
    value: float | None
    calibrated: bool
    synthetic: bool
    asserted_claims: tuple[str, ...] = ()
    text: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, ModelKind):
            raise ValidationError("kind must be a ModelKind")
        require_id(self.model_ref, "model_ref")
        require_id(self.output_kind, "output_kind")
        for n in ("calibrated", "synthetic"):
            if not isinstance(getattr(self, n), bool):
                raise ValidationError(f"{n} must be bool")
        if self.value is not None:
            if self.output_kind in _PROBABILITY_OUTPUTS:
                require_probability(self.value, "model value")
            elif isinstance(self.value, bool) or not isinstance(self.value, (int, float)) \
                    or not math.isfinite(self.value):
                raise ValidationError("model value must be a finite number")
        if self.kind is ModelKind.LLM and self.value is not None:
            raise ValidationError("an LLM input is text only; numeric LLM confidence is not accepted")


@dataclass(frozen=True)
class TrustInput:
    """Immutable input snapshot for one scoped evidence revision."""

    tenant: str
    evidence_ref: str
    evidence_version: str
    as_of: int
    integrity_checks: tuple[Check, ...] = ()
    signature: Check | None = None
    signer_trust: Check | None = None
    completeness: CompletenessEvidence | None = None
    reliability: ReliabilityEvidence | None = None
    quality: QualityEvidence | None = None
    models: tuple[ModelAssessment, ...] = ()
    event_interval: Interval | None = None

    def __post_init__(self) -> None:
        require_id(self.tenant, "tenant")
        require_id(self.evidence_ref, "evidence_ref")
        require_id(self.evidence_version, "evidence_version")
        require_int(self.as_of, "as_of")
        if any(not isinstance(c, Check) for c in self.integrity_checks):
            raise ValidationError("integrity_checks must be Check values")
        for n in ("signature", "signer_trust"):
            v = getattr(self, n)
            if v is not None and not isinstance(v, Check):
                raise ValidationError(f"{n} must be a Check")
        if any(not isinstance(m, ModelAssessment) for m in self.models):
            raise ValidationError("models must be ModelAssessment values")
        if self.event_interval is not None and not isinstance(self.event_interval, Interval):
            raise ValidationError("event_interval must be an Interval")

    def projection(self) -> dict:
        def c(x: Check | None) -> Any:
            return None if x is None else [x.check, x.outcome.value, x.reason]
        return {
            "tenant": self.tenant, "evidence": self.evidence_ref, "version": self.evidence_version, "asOf": self.as_of,
            "integrity": sorted(c(x) for x in self.integrity_checks), "signature": c(self.signature),
            "signerTrust": c(self.signer_trust),
            "completeness": None if self.completeness is None else vars(self.completeness),
            "reliability": None if self.reliability is None else
            [self.reliability.source_id, self.reliability.cohort, sorted(map(repr, self.reliability.records))],
            "quality": None if self.quality is None else repr(self.quality),
            "models": sorted(repr(m) for m in self.models),
            "eventInterval": None if self.event_interval is None else self.event_interval.to_list(),
        }


# ------------------------------------------------------------------------ results


@dataclass(frozen=True)
class DimensionRecord:
    dimension: Dim
    state: State
    rules: tuple[str, ...]
    reasons: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    verified: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()
    conflicting: tuple[str, ...] = ()
    indeterminate: tuple[str, ...] = ()
    estimate: float | None = None
    interval: tuple[float, float] | None = None
    factors: Mapping[str, Any] = field(default_factory=dict)
    scope: str = ""

    def to_dict(self) -> dict:
        return {"state": self.state.value, "rules": list(self.rules), "reasons": list(self.reasons),
                "evidenceRefs": list(self.evidence_refs), "verified": list(self.verified),
                "failed": list(self.failed), "missing": list(self.missing), "unavailable": list(self.unavailable),
                "conflicting": list(self.conflicting), "indeterminate": list(self.indeterminate),
                "estimate": self.estimate, "interval": list(self.interval) if self.interval else None,
                "factors": dict(self.factors), "scope": self.scope}


@dataclass(frozen=True)
class UncertaintyComponent:
    kind: str  # SAMPLING | LACK_OF_DATA | DISAGREEMENT | MEASUREMENT_SCOPE
    dimension: str
    detail: str
    magnitude: float | None = None


@dataclass(frozen=True)
class TrustAssessment:
    tenant: str
    evidence_ref: str
    evidence_version: str
    as_of: int
    policy: Mapping[str, Any]
    input_digest: str
    dimensions: Mapping[Dim, DimensionRecord]
    uncertainty: tuple[UncertaintyComponent, ...]
    proof_gate: str
    interpretation: str
    unresolved_required: tuple[str, ...]
    model_inputs: tuple[Mapping[str, Any], ...]
    ignored_assertions: tuple[str, ...]
    explanation: tuple[Mapping[str, Any], ...]
    method: str = METHOD_VERSION

    SCOPE_NOTE = ("Each dimension states only what its evaluated rules establish. A valid hash does not establish "
                  "factual truth; a valid signature does not establish identity without a trusted key binding; "
                  "no scalar score is computed. Operational risk is a separate record (risk.py).")

    def vector(self) -> tuple[State, ...]:
        return tuple(self.dimensions[d].state for d in Dim)

    def to_dict(self) -> dict:
        return {"tenant": self.tenant, "evidence": self.evidence_ref, "version": self.evidence_version,
                "asOf": self.as_of, "policy": dict(self.policy), "inputDigest": self.input_digest,
                "T": {d.value: self.dimensions[d].to_dict() for d in Dim},
                "uncertaintyComponents": [vars(u) for u in self.uncertainty], "proofGate": self.proof_gate,
                "interpretation": self.interpretation, "unresolvedRequired": list(self.unresolved_required),
                "modelInputs": [dict(m) for m in self.model_inputs],
                "ignoredAssertions": list(self.ignored_assertions), "explanation": [dict(e) for e in self.explanation],
                "method": self.method, "scope": self.SCOPE_NOTE}


# --------------------------------------------------------------------- dimensions


def _label(c: Check) -> str:
    return f"{c.check}:{c.outcome.value}:{c.reason}"


def _merge_check(results: Sequence[Check]) -> Outcome | str:
    outcomes = {c.outcome for c in results}
    if Outcome.INVALID in outcomes:
        return Outcome.INVALID
    if Outcome.UNTRUSTED in outcomes:
        return Outcome.UNTRUSTED
    if len(outcomes) > 1:
        return "CONFLICTING"
    return outcomes.pop()


def evaluate_integrity(checks: Sequence[Check], policy: TrustPolicy) -> DimensionRecord:
    by_name: dict[str, list[Check]] = {}
    for c in checks:
        by_name.setdefault(c.check, []).append(c)
    refs = tuple(sorted(_label(c) for c in checks))
    if not policy.required_integrity_checks:
        return DimensionRecord(Dim.I, State.INDETERMINATE, ("I-0",), (RULES["I-0"],), refs)
    status: dict[str, Outcome | str] = {}
    for name in sorted(policy.required_integrity_checks):
        res = by_name.get(name)
        if not res:
            status[name] = Outcome.MISSING
        elif all(c.outcome is Outcome.NOT_APPLICABLE for c in res):
            status[name] = "POLICY_CONFLICT"
        else:
            status[name] = _merge_check([c for c in res if c.outcome is not Outcome.NOT_APPLICABLE])
    # Any INVALID among supplied checks, required or not, is a deterministic failure (noncompensatory).
    extra_invalid = sorted(n for n, res in by_name.items()
                           if n not in policy.required_integrity_checks and any(c.outcome is Outcome.INVALID for c in res))
    for n in extra_invalid:
        status[n] = Outcome.INVALID

    def names(o: Outcome | str) -> tuple[str, ...]:
        return tuple(sorted(n for n, s in status.items() if s == o))

    verified = names(Outcome.VALID)
    failed = names(Outcome.INVALID)
    missing = names(Outcome.MISSING)
    unavailable = names(Outcome.UNAVAILABLE)
    conflicting = names("CONFLICTING")
    indeterminate = tuple(sorted(names(Outcome.INDETERMINATE) + names("POLICY_CONFLICT")))
    untrusted = names(Outcome.UNTRUSTED)
    common = dict(verified=verified, failed=failed, missing=missing, unavailable=unavailable,
                  conflicting=conflicting, indeterminate=indeterminate, factors={"untrusted": list(untrusted)})
    rules: list[str] = []
    if missing:
        rules.append("I-1")
    if names("POLICY_CONFLICT"):
        rules.append("I-2")
    if failed:
        state, lead = State.FAILED, "I-3"
    elif untrusted:
        state, lead = State.UNTRUSTED, "I-4"
    elif conflicting:
        state, lead = State.CONFLICTING, "I-5"
    elif indeterminate:
        state, lead = State.INDETERMINATE, "I-6"
    elif unavailable:
        state, lead = State.UNAVAILABLE, "I-7"
    elif missing:
        state, lead = State.MISSING, "I-1"
    else:
        state, lead = State.VERIFIED, "I-8"
    rules = [lead] + [r for r in rules if r != lead]
    return DimensionRecord(Dim.I, state, tuple(rules), tuple(RULES[r] for r in rules), refs, **common)


def evaluate_authenticity(sig: Check | None, trust: Check | None, policy: TrustPolicy) -> DimensionRecord:
    refs = tuple(_label(c) for c in (sig, trust) if c is not None)
    if not policy.authenticity_applicable:
        return DimensionRecord(Dim.A, State.NOT_APPLICABLE, ("A-0",), (RULES["A-0"],), refs)

    def rec(state: State, rule: str, **kw: Any) -> DimensionRecord:
        return DimensionRecord(Dim.A, state, (rule,), (RULES[rule],), refs, **kw)

    if sig is None:
        return rec(State.MISSING, "A-1", missing=("signature",))
    if sig.outcome is Outcome.INVALID:
        return rec(State.FAILED, "A-2", failed=("signature",))
    if sig.outcome is not Outcome.VALID:
        mapped = {Outcome.MISSING: State.MISSING, Outcome.UNAVAILABLE: State.UNAVAILABLE}.get(sig.outcome,
                                                                                              State.INDETERMINATE)
        return rec(mapped, "A-3", indeterminate=("signature",))
    if trust is None:
        return rec(State.INDETERMINATE, "A-4", verified=("signature",), missing=("signer_trust",))
    if trust.outcome is Outcome.UNTRUSTED:
        return rec(State.UNTRUSTED, "A-5", verified=("signature",), failed=("signer_trust",),
                   factors={"trustReason": trust.reason})
    if trust.outcome is Outcome.INVALID:
        return rec(State.FAILED, "A-2", verified=("signature",), failed=("signer_trust",))
    if trust.reason == R.CONFLICTING_EVIDENCE.value:
        return rec(State.CONFLICTING, "A-6", verified=("signature",), conflicting=("signer_trust",))
    if trust.outcome is not Outcome.VALID:
        return rec(State.INDETERMINATE, "A-7", verified=("signature",), indeterminate=("signer_trust",),
                   factors={"trustReason": trust.reason})
    return rec(State.VERIFIED, "A-8", verified=("signature", "signer_trust"))


def evaluate_completeness(ev: CompletenessEvidence | None) -> DimensionRecord:
    if ev is None:
        return DimensionRecord(Dim.C, State.UNKNOWN, ("C-0",), (RULES["C-0"],), (), missing=("completeness",))
    refs = (ev.scope_ref,)
    scope = f"{ev.scope_ref}[{ev.expected_lo}..{ev.expected_hi}]"

    def rec(state: State, rule: str, **kw: Any) -> DimensionRecord:
        return DimensionRecord(Dim.C, state, (rule,), (RULES[rule],), refs, scope=scope, **kw)

    if not ev.observable:
        return rec(State.UNKNOWN, "C-1", factors={"uninstrumented": True})
    if not ev.epoch_authenticated or ev.expected_lo is None:
        return rec(State.INDETERMINATE, "C-2")
    hi = ev.expected_hi if ev.expected_hi is not None else max([g[1] for g in ev.gaps] + [ev.expected_lo - 1])
    relevant = [g for g in ev.gaps if g[1] >= ev.expected_lo and g[0] <= hi]
    by_state: dict[str, list[str]] = {}
    for lo, h, s in relevant:
        by_state.setdefault(s, []).append(f"{lo}-{h}")
    confirmed = tuple(by_state.get("CONFIRMED_OBSERVABLE", []))
    unknown = tuple(by_state.get("UNKNOWN", []) + by_state.get("CLOSED_SCOPE", []))
    pending = tuple(by_state.get("PENDING", []) + by_state.get("REOPENED", []))
    factors = {"confirmedMissing": list(confirmed), "unknownRanges": list(unknown), "pendingRanges": list(pending)}
    if confirmed:
        return rec(State.MISSING, "C-3", missing=confirmed, factors=factors)
    if unknown:
        return rec(State.UNKNOWN, "C-4", unavailable=unknown, factors=factors)
    if pending:
        return rec(State.INDETERMINATE, "C-5", indeterminate=pending, factors=factors)
    if ev.expected_hi is None or not ev.boundary_trusted:
        return rec(State.INDETERMINATE, "C-6", missing=("trusted_boundary",), factors=factors)
    return rec(State.VERIFIED, "C-7", verified=(scope,), factors=factors)


def wilson_interval(k: int, n: int, z: float) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials (n >= 1)."""
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    # Exact endpoints at the boundaries (floating-point cancellation otherwise leaves ~1e-21 at k = 0).
    lo = 0.0 if k == 0 else max(0.0, centre - half)
    hi = 1.0 if k == n else min(1.0, centre + half)
    return lo, hi


def evaluate_reliability(ev: ReliabilityEvidence | None, policy: TrustPolicy, as_of: int) -> DimensionRecord:
    if ev is None:
        return DimensionRecord(Dim.R, State.UNKNOWN, ("R-0",), (RULES["R-0"],), (), missing=("adjudicated_history",))
    usable, excluded = [], {"otherSourceOrCohort": 0, "outsideWindow": 0}
    for r in ev.records:
        if r.source_id != ev.source_id or r.cohort != ev.cohort:
            excluded["otherSourceOrCohort"] += 1
        elif r.adjudicated_at > as_of or (policy.reliability_max_age is not None
                                          and r.adjudicated_at < as_of - policy.reliability_max_age):
            excluded["outsideWindow"] += 1
        else:
            usable.append(r)
    groups: dict[str, set[bool]] = {}
    for r in usable:
        groups.setdefault(r.dependency_group or f"item:{r.item_id}", set()).add(r.correct)
    conflicted = tuple(sorted(g for g, v in groups.items() if len(v) > 1))
    clean = {g: next(iter(v)) for g, v in groups.items() if len(v) == 1}
    n, k = len(clean), sum(clean.values())
    scope = f"source={ev.source_id} cohort={ev.cohort}"
    factors = {"groups": n, "correct": k, "conflictedGroups": len(conflicted), "records": len(ev.records),
               "excluded": excluded, "minSample": policy.reliability_min_sample}
    refs = (ev.source_id,)
    if not groups:
        return DimensionRecord(Dim.R, State.UNKNOWN, ("R-0",), (RULES["R-0"],), refs, factors=factors, scope=scope,
                               missing=("adjudicated_history",))
    if policy.reliability_min_sample is None or policy.reliability_z is None or n < policy.reliability_min_sample:
        if conflicted:
            return DimensionRecord(Dim.R, State.CONFLICTING, ("R-2",), (RULES["R-2"],), refs, factors=factors,
                                   scope=scope, conflicting=conflicted)
        return DimensionRecord(Dim.R, State.UNKNOWN, ("R-1",), (RULES["R-1"],), refs, factors=factors, scope=scope,
                               missing=("adjudicated_sample",))
    lo, hi = wilson_interval(k, n, policy.reliability_z)
    return DimensionRecord(Dim.R, State.ASSESSED, ("R-3",), (RULES["R-3"],), refs, estimate=k / n,
                           interval=(lo, hi), factors=factors, scope=scope, conflicting=conflicted)


def evaluate_quality(ev: QualityEvidence | None, policy: TrustPolicy, as_of: int) -> DimensionRecord:
    if ev is None:
        return DimensionRecord(Dim.Q, State.UNKNOWN, ("Q-0",), (RULES["Q-0"],), (), missing=("quality_inputs",))
    schema = "UNKNOWN" if ev.schema_valid is None else ("VALID" if ev.schema_valid else "INVALID")
    if ev.observed_at is None:
        fresh = "UNKNOWN"
    elif ev.observed_at > as_of:
        fresh = "FUTURE_OBSERVATION"
    elif policy.quality_max_age is None:
        fresh = "NOT_EVALUATED"
    else:
        fresh = "STALE" if as_of - ev.observed_at > policy.quality_max_age else "FRESH"
    stance: dict[str, set[str]] = {}
    for c in ev.corroborations:
        stance.setdefault(c.dependency_group or f"source:{c.source_id}", set()).add(c.stance)
    supporting = sum(1 for v in stance.values() if v == {"SUPPORTS"})
    contradicting = sum(1 for v in stance.values() if "CONTRADICTS" in v)
    prov = ev.provenance_support or "UNKNOWN"
    limitations = []
    if fresh in ("STALE", "FUTURE_OBSERVATION", "UNKNOWN"):
        limitations.append(fresh)
    if schema == "UNKNOWN":
        limitations.append("SCHEMA_UNKNOWN")
    if prov in ("DECLARED", "UNKNOWN", "UNRESOLVED", "MISSING_SUPPORT", "EXTERNAL_PENDING", "NOT_VISIBLE"):
        limitations.append(f"PROVENANCE_{prov}")
    if supporting == 0:
        limitations.append("UNCORROBORATED")
    factors = {"schema": schema, "freshness": fresh, "provenance": prov, "independentSupporting": supporting,
               "independentContradicting": contradicting, "limitations": limitations,
               "producerConfidence": ev.producer_confidence, "producerConfidenceUsed": False}
    if schema == "INVALID":
        return DimensionRecord(Dim.Q, State.FAILED, ("Q-1",), (RULES["Q-1"],), (), failed=("schema",), factors=factors)
    if contradicting or prov == "CONFLICTED":
        return DimensionRecord(Dim.Q, State.CONFLICTING, ("Q-2",), (RULES["Q-2"],), (),
                               conflicting=("corroboration",) if contradicting else ("provenance",), factors=factors)
    if schema == "UNKNOWN" and fresh in ("UNKNOWN", "NOT_EVALUATED") and prov == "UNKNOWN" and not stance:
        return DimensionRecord(Dim.Q, State.UNKNOWN, ("Q-3",), (RULES["Q-3"],), (), factors=factors)
    return DimensionRecord(Dim.Q, State.ASSESSED, ("Q-4",), (RULES["Q-4"],), (), factors=factors)


def _uncertainty(dims: Mapping[Dim, DimensionRecord], inp: TrustInput) -> tuple[UncertaintyComponent, ...]:
    out: list[UncertaintyComponent] = []
    for d, r in dims.items():
        if r.state in (State.MISSING, State.UNKNOWN, State.UNAVAILABLE, State.INDETERMINATE):
            out.append(UncertaintyComponent("LACK_OF_DATA", d.value, f"{r.state.value}: {r.rules[0]}"))
        if r.state is State.CONFLICTING or (r.conflicting and d in (Dim.R, Dim.Q)):
            out.append(UncertaintyComponent("DISAGREEMENT", d.value, ",".join(r.conflicting) or r.rules[0]))
    for c in inp.integrity_checks:
        if c.reason == R.CONTRACT_UNRESOLVED.value:
            out.append(UncertaintyComponent("LACK_OF_DATA", Dim.I.value, f"contract unresolved: {c.check}"))
    rr = dims[Dim.R]
    if rr.interval is not None:
        out.append(UncertaintyComponent("SAMPLING", Dim.R.value, "Wilson interval width",
                                        rr.interval[1] - rr.interval[0]))
    if inp.event_interval is not None:
        out.append(UncertaintyComponent("MEASUREMENT_SCOPE", "clock", "event time interval width",
                                        float(inp.event_interval.hi - inp.event_interval.lo)))
    for m in inp.models:
        if m.kind is ModelKind.ML and not m.calibrated:
            out.append(UncertaintyComponent("MEASUREMENT_SCOPE", "model", f"uncalibrated {m.output_kind} {m.model_ref}"))
    return tuple(sorted(set(out), key=lambda u: (u.kind, u.dimension, u.detail)))


def _uncertainty_record(comps: Sequence[UncertaintyComponent]) -> DimensionRecord:
    kinds = {c.kind for c in comps}
    if "DISAGREEMENT" in kinds:
        rule, state = "U-1", State.CONFLICTING
    elif "LACK_OF_DATA" in kinds:
        rule, state = "U-2", State.UNKNOWN
    else:
        rule, state = "U-3", State.ASSESSED
    return DimensionRecord(Dim.U, state, (rule,), (RULES[rule],), (),
                           factors={"components": len(comps), "kinds": sorted(kinds)})


# ------------------------------------------------------------------------ assessment


def _model_record(m: ModelAssessment) -> dict:
    return {"kind": m.kind.value, "model": m.model_ref, "output": m.output_kind, "value": m.value,
            "calibrated": m.calibrated, "synthetic": m.synthetic, "text": m.text,
            "authority": "none: recorded input; cannot modify integrity, authenticity, completeness or reliability"}


def evaluate_trust(inp: TrustInput, policy: TrustPolicy) -> TrustAssessment:
    """Compute T(e,p). Deterministic: identical inputs and policy give an identical assessment."""
    if not isinstance(inp, TrustInput) or not isinstance(policy, TrustPolicy):
        raise ValidationError("evaluate_trust requires TrustInput and TrustPolicy")
    for m in inp.models:
        if not m.synthetic:
            raise ValidationError("this prototype accepts only clearly identified synthetic model outputs")
    dims: dict[Dim, DimensionRecord] = {
        Dim.I: evaluate_integrity(inp.integrity_checks, policy),
        Dim.A: evaluate_authenticity(inp.signature, inp.signer_trust, policy),
        Dim.C: evaluate_completeness(inp.completeness),
        Dim.R: evaluate_reliability(inp.reliability, policy, inp.as_of),
        Dim.Q: evaluate_quality(inp.quality, policy, inp.as_of),
    }
    comps = _uncertainty(dims, inp)
    dims[Dim.U] = _uncertainty_record(comps)
    ignored = tuple(sorted(f"{m.kind.value}:{m.model_ref}:{c}" for m in inp.models for c in m.asserted_claims))

    i, a = dims[Dim.I].state, dims[Dim.A].state
    if State.FAILED in (i, a):
        gate, prule = "PROOF_FAILED", "P-1"
    elif State.UNTRUSTED in (i, a):
        gate, prule = "PROOF_UNTRUSTED", "P-2"
    elif i is State.VERIFIED and a in (State.VERIFIED, State.NOT_APPLICABLE):
        gate, prule = "PROOF_VERIFIED_IN_SCOPE", "P-3"
    else:
        gate, prule = "PROOF_UNRESOLVED", "P-4"
    acceptable = {Dim.I: {State.VERIFIED}, Dim.A: {State.VERIFIED, State.NOT_APPLICABLE},
                  Dim.C: {State.VERIFIED}, Dim.R: {State.ASSESSED}, Dim.Q: {State.ASSESSED}}
    unresolved = tuple(sorted(d.value for d in policy.required_dimensions if dims[d].state not in acceptable[d]))
    if gate == "PROOF_FAILED":
        interp = "BLOCKED_BY_DETERMINISTIC_FAILURE"
    elif gate == "PROOF_UNTRUSTED":
        interp = "BLOCKED_UNTRUSTED"
    elif unresolved or gate != "PROOF_VERIFIED_IN_SCOPE":
        interp = "UNRESOLVED"
    else:
        interp = "VERIFIED_IN_DECLARED_SCOPE"

    explanation: list[dict] = []
    for d in Dim:
        r = dims[d]
        explanation.append({"dimension": d.value, "state": r.state.value,
                            "rules": [{"id": x, "text": RULES[x]} for x in r.rules],
                            "verified": list(r.verified), "failed": list(r.failed), "missing": list(r.missing),
                            "unavailable": list(r.unavailable), "conflicting": list(r.conflicting),
                            "indeterminate": list(r.indeterminate),
                            "requiredAdditionalEvidence": sorted({_NEEDS[x] for x in r.rules if x in _NEEDS})})
    explanation.append({"dimension": "proofGate", "state": gate, "rules": [{"id": prule, "text": RULES[prule]}]})
    if ignored:
        explanation.append({"dimension": "models", "state": "IGNORED_ASSERTIONS",
                            "rules": [{"id": "X-1", "text": RULES["X-1"]}], "items": list(ignored)})
    return TrustAssessment(
        inp.tenant, inp.evidence_ref, inp.evidence_version, inp.as_of, policy.projection(),
        snapshot_digest({"input": inp.projection(), "policy": policy.projection()}), dims, comps, gate, interp,
        unresolved, tuple(_model_record(m) for m in inp.models), ignored, tuple(explanation))


# --------------------------------------------------------------------- adapters


def completeness_from_detector(detector: MissingEvidenceDetector, scope: Scope, profile: StreamProfile | None,
                               checkpoint: TrustedCheckpoint | None) -> CompletenessEvidence:
    """Build completeness evidence from Engine H (called, not changed).

    `profile` is the stream profile the caller registered with the detector. Coarse capacity
    records are included as UNKNOWN ranges (Engine H excludes them from `missing_intervals`
    because they are not exact intervals).
    """
    if profile is not None and profile.key != scope.key:
        raise ValidationError("profile does not belong to this scope")
    observable = profile is not None and profile.semantics is SequenceSemantics.CONTIGUOUS
    record = detector.epoch_record(scope)
    authenticated = bool(record is not None and record.authenticated and record.start_sequence is not None)
    gaps = [(lo, hi, s.value) for lo, hi, s in detector.missing_intervals(scope)]
    gaps += [(g.lo, g.hi, GapState.UNKNOWN.value) for g in detector.gaps(scope, include_terminal=False) if g.coarse]
    trusted = checkpoint is not None and checkpoint.trusted is True and checkpoint.scope == scope
    return CompletenessEvidence(str(scope), observable, authenticated,
                                record.start_sequence if authenticated else None,
                                checkpoint.last_sequence if trusted else None, trusted, tuple(sorted(gaps)))


def iter_rules() -> Iterable[tuple[str, str]]:
    return sorted(RULES.items())
