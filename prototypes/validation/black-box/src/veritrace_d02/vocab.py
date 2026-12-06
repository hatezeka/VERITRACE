"""Status, verdict, evidence and target vocabularies for the D02 black-box harness.

Canonical sources:
- Scenario/acceptance statuses PASS, FAIL, PARTIAL, BLOCKED, NOT_EXECUTED, NOT_VERIFIED follow the
  vocabulary already used across the repository (phase reports, D01).
- INVALID_EVALUATION and TARGET_UNAVAILABLE are named by the CLAUDE.D02 directive (section 31).
- Verification check outcomes follow docs/product/INDEPENDENT_VERIFIER_SPECIFICATION.md
  (VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE, NOT_APPLICABLE).
- Interface result classes follow docs/product/INTERNAL_INTERFACE_SPECIFICATION.md "Common contract".

Anything else defined here is explicitly PROTOTYPE-ONLY (see ``PROTOTYPE_ONLY``).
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
    INVALID_EVALUATION = "INVALID_EVALUATION"
    TARGET_UNAVAILABLE = "TARGET_UNAVAILABLE"


class CaseVerdict(StrEnum):
    """Per-case verdict. PROTOTYPE-ONLY vocabulary (D02 harness internal)."""

    CASE_PASS = "CASE_PASS"
    CASE_FAIL = "CASE_FAIL"  # observable contract violated
    CASE_TIMEOUT = "CASE_TIMEOUT"  # request exceeded the evaluator deadline; counted, never ignored
    CASE_TARGET_ERROR = "CASE_TARGET_ERROR"  # crash, exception, protocol violation; never a valid rejection
    CASE_RESOURCE_LIMIT = "CASE_RESOURCE_LIMIT"  # response/memory/CPU bound exceeded
    CASE_UNSUPPORTED = "CASE_UNSUPPORTED"  # required capability reported missing; stays in denominator
    CASE_EVALUATOR_ERROR = "CASE_EVALUATOR_ERROR"  # evaluator defect, distinguished from target defect
    CASE_DIAGNOSTIC = "CASE_DIAGNOSTIC"  # unresolved contract (e.g. OD-JCS-1): recorded, excluded from scoring
    CASE_NOT_EXECUTED = "CASE_NOT_EXECUTED"  # explicitly not executed (with reason); stays in inventory


FAILING_VERDICTS = frozenset({
    CaseVerdict.CASE_FAIL, CaseVerdict.CASE_TIMEOUT, CaseVerdict.CASE_TARGET_ERROR,
    CaseVerdict.CASE_RESOURCE_LIMIT, CaseVerdict.CASE_UNSUPPORTED,
})
# Verdicts that count in the scored denominator. DIAGNOSTIC and NOT_EXECUTED are reported separately.
SCORED_VERDICTS = FAILING_VERDICTS | {CaseVerdict.CASE_PASS, CaseVerdict.CASE_EVALUATOR_ERROR}


class EvidenceLevel(StrEnum):
    HARNESS_SELF_TEST = "HARNESS_SELF_TEST"
    CONTROLLED_FIXTURE_VALIDATION = "CONTROLLED_FIXTURE_VALIDATION"
    REFERENCE_ENGINE_EXECUTION = "REFERENCE_IMPLEMENTATION_EXECUTION"
    HISTORICAL_PROTOTYPE_EVIDENCE = "HISTORICAL_PROTOTYPE_EVIDENCE"
    INTEGRATED_PRODUCT_EVALUATION = "ACTUAL_INTEGRATED_PRODUCT_EVALUATION"
    INDEPENDENT_EVALUATOR_EXECUTION = "INDEPENDENT_EVALUATOR_EXECUTION"


class TargetKind(StrEnum):
    CONTROLLED_CORRECT = "CONTROLLED_SYNTHETIC_TARGET_CORRECT"
    CONTROLLED_FAULT = "CONTROLLED_SYNTHETIC_TARGET_DELIBERATE_FAULT"
    HARNESS_SELFTEST = "HARNESS_SELFTEST_TARGET"
    REFERENCE_ENGINE = "AUTHORIZED_OFFLINE_REFERENCE_ENGINE"
    EXTERNAL_COMMAND = "APPROVED_LOCAL_EXTERNAL_COMMAND"
    LOCAL_API = "APPROVED_LOCAL_API"
    INTEGRATED_DEPLOYMENT = "INTEGRATED_VERITRACE_DEPLOYMENT"
    GENUINE_REGISTRY = "GENUINE_COMPELLIO_REGISTRY"
    GENUINE_BCBCTI = "GENUINE_BCBCTI"


PRODUCT_TARGET_KINDS = frozenset({
    TargetKind.LOCAL_API, TargetKind.INTEGRATED_DEPLOYMENT, TargetKind.GENUINE_REGISTRY, TargetKind.GENUINE_BCBCTI,
})


def evidence_level_for(kind: TargetKind) -> EvidenceLevel:
    """Strongest evidence level a target kind may claim. Independent-evaluator level is never
    assigned by this harness: it requires a frozen candidate and an evaluator-private holdout
    created outside the development session (see holdout.py)."""
    if kind in PRODUCT_TARGET_KINDS:
        return EvidenceLevel.INTEGRATED_PRODUCT_EVALUATION
    if kind is TargetKind.REFERENCE_ENGINE:
        return EvidenceLevel.REFERENCE_ENGINE_EXECUTION
    if kind is TargetKind.HARNESS_SELFTEST:
        return EvidenceLevel.HARNESS_SELF_TEST
    return EvidenceLevel.CONTROLLED_FIXTURE_VALIDATION


class CheckOutcome(StrEnum):
    """INDEPENDENT_VERIFIER_SPECIFICATION.md machine-readable check outcomes."""

    VALID = "VALID"
    INVALID = "INVALID"
    UNTRUSTED = "UNTRUSTED"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


# INTERNAL_INTERFACE_SPECIFICATION.md common result classes (internal semantic types).
RESULT_CLASSES = frozenset({
    "INVALID_INPUT", "DENIED", "NOT_VISIBLE", "NOT_FOUND", "CONFLICT", "DUPLICATE", "THROTTLED", "MISSING",
    "UNKNOWN", "UNAVAILABLE", "RETRYABLE", "PENDING_EXTERNAL_CONTRACT", "AMBIGUOUS", "INDETERMINATE",
    "INVALID_PROOF", "UNTRUSTED", "UNSUPPORTED_VERSION",
})

PROTOTYPE_ONLY = {
    "CaseVerdict": "D02 per-case verdicts are harness-internal and not canonical product vocabulary.",
    "UNSUPPORTED_OPERATION": "Fixture response for an operation outside a scenario contract (D02 prototype).",
    "ACCEPTED/REGISTERED": "Fixture success labels; wire encoding is refined in P09/P10.",
    "DISPOSITIONS": "VERIFIED/FAILED_INVALID/FAILED_UNTRUSTED/UNRESOLVED follow Package C/A prototypes, not an approved contract.",
}
