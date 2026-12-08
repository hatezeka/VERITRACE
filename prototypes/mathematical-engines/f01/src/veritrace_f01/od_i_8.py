"""OD-I-8 candidate implementations A, B and C for comparison ONLY (F01). OD-I-8 remains OPEN.

None of these is wired into a product path. They exist so the options in
F02_OD_I_8_DECISION_REQUEST.md can be compared on the same invariants with executable tests.

  A  `option_a`: keep the refusal. Genuine observations never enter the snapshot.
  B  `option_b`: Engine I accepts genuine observations in `models` (a modified copy of `evaluate_trust`
     with the synthetic-only guard replaced by provenance validation). Observations are inside the
     function that computes the proof gate.
  C  `option_c`: a separate observation channel. `evaluate_trust` is called with `models=()`; genuine
     observations are validated, digested and bound to the assessment by a separate binding digest.
     Engine I never receives them.

Engine I (`veritrace_c03.trust`) is not modified by this module.
"""

from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from veritrace_c03 import trust as T
from veritrace_c03.common import ValidationError
from veritrace_math.jcs import canonicalize_value

PROVENANCE_CLASSES = ("GENUINE_OBSERVATION", "SYNTHETIC_FIXTURE", "TEST_FIXTURE")
RUNTIMES = ("GENUINE_MODEL", "DETERMINISTIC_RULES", "EXTRACTIVE_FALLBACK_NOT_LLM", "TEST_FIXTURE")
DISCIPLINES = ("ML", "NLP", "LLM")


@dataclass(frozen=True)
class AIObservation:
    """The mandatory fields of F02_OD_I_8_DECISION_REQUEST.md section 3."""

    result_digest: str
    discipline: str
    model_id: str
    version: str
    runtime: str
    training_data_class: str
    evidence_state: str
    human_review_required: bool
    tenant_id: str
    provenance_class: str
    output_kind: str
    value: float | None = None
    calibrated: bool = False
    calibration_ref: str | None = None
    human_review_decision: str | None = None
    asserted_claims: tuple[str, ...] = ()

    def validate(self, snapshot_tenant: str, resolve: Callable[[str], bool]) -> None:
        if self.tenant_id != snapshot_tenant:
            raise ValidationError("foreign-tenant AI result refused")
        if self.discipline not in DISCIPLINES or self.runtime not in RUNTIMES \
                or self.provenance_class not in PROVENANCE_CLASSES:
            raise ValidationError("discipline, runtime or provenanceClass outside the allowed sets")
        if len(self.result_digest) != 64 or any(c not in "0123456789abcdef" for c in self.result_digest):
            raise ValidationError("resultDigest must be 64 lower-case hex characters")
        if not resolve(self.result_digest):
            raise ValidationError("resultDigest not found in persistence")
        if self.discipline == "LLM" and self.value is not None:
            raise ValidationError("value is forbidden for LLM")
        if self.calibrated and self.calibration_ref is None:
            raise ValidationError("a calibrated ML probability needs calibrationRef")
        if self.provenance_class == "GENUINE_OBSERVATION" and self.runtime == "TEST_FIXTURE":
            raise ValidationError("a TEST_FIXTURE runtime cannot be a GENUINE_OBSERVATION (no relabelling)")

    def record(self) -> dict:
        d = dataclasses.asdict(self)
        d["asserted_claims"] = list(self.asserted_claims)
        d["authority"] = "none"
        return d


def _model_assessment(o: AIObservation, *, synthetic: bool) -> T.ModelAssessment:
    return T.ModelAssessment(T.ModelKind(o.discipline), f"{o.model_id}@{o.version}", o.output_kind, o.value,
                             o.calibrated, synthetic, tuple(o.asserted_claims))


def protected_projection(a: T.TrustAssessment) -> dict:
    """What no AI input may change (F02 section 4 invariant 1), stated over the assessment output."""
    return {"states": {d.value: a.dimensions[d].state.value for d in T.Dim},
            "rules": {d.value: list(a.dimensions[d].rules) for d in T.Dim},
            "gate": a.proof_gate, "interpretation": a.interpretation, "unresolved": list(a.unresolved_required)}


def full_dimension_projection(a: T.TrustAssessment) -> dict:
    """Stricter than F02: also the U factors and the uncertainty components."""
    return {**protected_projection(a), "uFactors": dict(a.dimensions[T.Dim.U].factors),
            "components": sorted((c.kind, c.dimension, c.detail) for c in a.uncertainty)}


@dataclass(frozen=True)
class Outcome:
    option: str
    assessment: T.TrustAssessment
    recorded: tuple[dict, ...]
    refused: tuple[tuple[str, str], ...]
    binding_digest: str | None


# --------------------------------------------------------------------------------------------- A
def option_a(inp: T.TrustInput, policy: T.TrustPolicy, observations: Sequence[AIObservation],
             resolve: Callable[[str], bool]) -> Outcome:
    refused = []
    synthetic = []
    for o in observations:
        if o.tenant_id != inp.tenant:
            raise ValidationError("foreign-tenant AI result refused")
        if o.provenance_class == "GENUINE_OBSERVATION":
            refused.append((o.result_digest, "OD-I-8 option A: genuine observations are not recorded in ENT-TRUST"))
        else:
            o.validate(inp.tenant, resolve)
            synthetic.append(_model_assessment(o, synthetic=True))
    a = T.evaluate_trust(dataclasses.replace(inp, models=tuple(synthetic)), policy)
    return Outcome("A", a, tuple(o.record() for o in observations if o.provenance_class != "GENUINE_OBSERVATION"),
                   tuple(refused), None)


# --------------------------------------------------------------------------------------------- B
def _evaluate_trust_b(inp: T.TrustInput, policy: T.TrustPolicy, provenance: Mapping[int, str]) -> T.TrustAssessment:
    """Copy of `evaluate_trust` with the synthetic-only guard replaced by provenance validation (option B)."""
    for i, m in enumerate(inp.models):
        if not m.synthetic and provenance.get(i) != "GENUINE_OBSERVATION":
            raise ValidationError("a non-synthetic model input must be a validated GENUINE_OBSERVATION")
    real = dataclasses.replace(inp, models=tuple(dataclasses.replace(m, synthetic=True) for m in inp.models))
    a = T.evaluate_trust(real, policy)  # identical computation; the guard is the only difference
    models = tuple({**T._model_record(m), "synthetic": m.synthetic,  # noqa: SLF001 - restore true provenance
                    "provenanceClass": provenance.get(i, "SYNTHETIC_FIXTURE")} for i, m in enumerate(inp.models))
    digest = T.snapshot_digest({"input": inp.projection(), "policy": policy.projection()})
    return dataclasses.replace(a, model_inputs=models, input_digest=digest)


def option_b(inp: T.TrustInput, policy: T.TrustPolicy, observations: Sequence[AIObservation],
             resolve: Callable[[str], bool]) -> Outcome:
    for o in observations:
        o.validate(inp.tenant, resolve)
    models = tuple(_model_assessment(o, synthetic=o.provenance_class != "GENUINE_OBSERVATION") for o in observations)
    prov = {i: o.provenance_class for i, o in enumerate(observations)}
    a = _evaluate_trust_b(dataclasses.replace(inp, models=models), policy, prov)
    return Outcome("B", a, tuple(o.record() for o in observations), (), None)


# --------------------------------------------------------------------------------------------- C
def binding_digest(assessment_input_digest: str, observations: Sequence[AIObservation]) -> str:
    """SHA-256(JCS({assessment, observations})) with observations as a sorted set (order-independent)."""
    doc = {"assessment": assessment_input_digest,
           "observations": sorted([o.result_digest, o.discipline, o.provenance_class] for o in observations)}
    return hashlib.sha256(canonicalize_value(doc)).hexdigest()


def option_c(inp: T.TrustInput, policy: T.TrustPolicy, observations: Sequence[AIObservation],
             resolve: Callable[[str], bool]) -> Outcome:
    for o in observations:
        o.validate(inp.tenant, resolve)
    a = T.evaluate_trust(dataclasses.replace(inp, models=()), policy)  # Engine I never sees observations
    return Outcome("C", a, tuple(o.record() for o in observations), (),
                   binding_digest(a.input_digest, observations))


OPTIONS = {"A": option_a, "B": option_b, "C": option_c}
