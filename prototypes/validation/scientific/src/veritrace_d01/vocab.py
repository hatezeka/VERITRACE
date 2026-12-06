"""Status and evidence vocabularies.

Statuses follow the D01 directive and the vocabulary already used in the repository
(PASS/FAIL/PARTIAL/BLOCKED/NOT_EXECUTED/NOT_VERIFIED). Check outcomes follow the
Package C canonical outcome vocabulary (VALID, INVALID, UNTRUSTED, MISSING,
UNAVAILABLE, INDETERMINATE, NOT_APPLICABLE).
"""
from __future__ import annotations

from enum import StrEnum


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    NOT_EXECUTED = "NOT_EXECUTED"
    NOT_VERIFIED = "NOT_VERIFIED"


class EvidenceLevel(StrEnum):
    """What a result is evidence *of*. Ordered from weakest to strongest claim."""

    HISTORICAL_PUBLISHED = "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE"
    SYNTHETIC_HARNESS_VALIDATION = "SYNTHETIC_HARNESS_VALIDATION"
    REFERENCE_ENGINE_CHECK = "NEWLY_EXECUTED_REFERENCE_ENGINE_CHECK"
    INTEGRATED_PRODUCT = "ACTUAL_INTEGRATED_PRODUCT_EXPERIMENT"
    INDEPENDENT_EVALUATOR = "INDEPENDENT_EVALUATOR_EXECUTION"
    BLOCKED = "BLOCKED_EXPERIMENT"
    UNEXECUTED = "UNEXECUTED_EXPERIMENT"


# Evidence levels that this harness is able to produce in the current environment.
# INTEGRATED_PRODUCT and INDEPENDENT_EVALUATOR may only be produced by a genuine
# product adapter, respectively by an evaluator run with a verified sealed holdout.
HARNESS_PRODUCIBLE = frozenset(
    {
        EvidenceLevel.SYNTHETIC_HARNESS_VALIDATION,
        EvidenceLevel.REFERENCE_ENGINE_CHECK,
        EvidenceLevel.BLOCKED,
        EvidenceLevel.UNEXECUTED,
    }
)


class Outcome(StrEnum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNTRUSTED = "UNTRUSTED"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


SUCCESS_OUTCOMES = frozenset({Outcome.VALID})


class Availability(StrEnum):
    AVAILABLE = "AVAILABLE"
    BLOCKED = "BLOCKED"
    NOT_EXECUTED = "NOT_EXECUTED"


class TargetKind(StrEnum):
    HARNESS_REFERENCE = "HARNESS_REFERENCE_SUT"  # D01's own implementation, used only to validate the harness
    HARNESS_FAULT = "HARNESS_DELIBERATE_FAULT"  # deliberately wrong implementation (negative control)
    PYTHON_REFERENCE_ENGINE = "PYTHON_REFERENCE_ENGINE"  # published research engines (Package B/C)
    OFFLINE_EXECUTABLE = "OFFLINE_EXECUTABLE"
    BROWSER_VERIFIER = "BROWSER_VERIFIER"
    BACKEND_API = "APPROVED_BACKEND_API"
    INTEGRATED_APPLICATION = "INTEGRATED_APPLICATION"
    EXTERNAL_REGISTRY = "GENUINE_COMPELLIO_REGISTRY"
    EXTERNAL_BCBCTI = "GENUINE_BCBCTI"
    LOCAL_MODEL = "LOCAL_MODEL_INFERENCE"


PRODUCT_TARGETS = frozenset(
    {TargetKind.BACKEND_API, TargetKind.INTEGRATED_APPLICATION, TargetKind.EXTERNAL_REGISTRY, TargetKind.EXTERNAL_BCBCTI}
)


def evidence_level_for(kind: TargetKind, *, independent_evaluator: bool = False) -> EvidenceLevel:
    """Map a target kind to the strongest evidence level its execution may claim."""
    if independent_evaluator:
        return EvidenceLevel.INDEPENDENT_EVALUATOR
    if kind in PRODUCT_TARGETS:
        return EvidenceLevel.INTEGRATED_PRODUCT
    if kind in (TargetKind.PYTHON_REFERENCE_ENGINE, TargetKind.OFFLINE_EXECUTABLE, TargetKind.LOCAL_MODEL,
                TargetKind.BROWSER_VERIFIER):
        return EvidenceLevel.REFERENCE_ENGINE_CHECK
    return EvidenceLevel.SYNTHETIC_HARNESS_VALIDATION
