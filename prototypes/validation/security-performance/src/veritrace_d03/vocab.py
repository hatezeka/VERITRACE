"""Controlled vocabulary for D03 outcomes and evidence classes."""
from __future__ import annotations

from enum import Enum


class Status(str, Enum):
    """Acceptance and formal statuses (directive vocabulary)."""

    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    NOT_VERIFIED = "NOT_VERIFIED"


class EvidenceClass(str, Enum):
    """Every result is labelled with exactly one evidence class."""

    FRAMEWORK_SELF_TEST = "FRAMEWORK_SELF_TEST"
    CONTROLLED_SYNTHETIC_TARGET = "CONTROLLED_SYNTHETIC_TARGET"
    LOCAL_REFERENCE_COMPUTATION = "LOCAL_REFERENCE_COMPUTATION"
    HISTORICAL_PUBLISHED_EVIDENCE = "HISTORICAL_PUBLISHED_EVIDENCE"
    GENUINE_INTEGRATED_PRODUCT = "GENUINE_INTEGRATED_PRODUCT"
    INDEPENDENT_EVALUATOR = "INDEPENDENT_EVALUATOR"
    BLOCKED_OR_UNEXECUTED = "BLOCKED_OR_UNEXECUTED"


# Evidence classes that can ever satisfy a formal control / release-gate item.
FORMAL_ELIGIBLE_CLASSES = frozenset(
    {EvidenceClass.GENUINE_INTEGRATED_PRODUCT, EvidenceClass.INDEPENDENT_EVALUATOR}
)


class NegativeOutcome(str, Enum):
    DETECTED = "DETECTED"
    SURVIVED = "SURVIVED"
    ERROR = "ERROR"


class ExecStatus(str, Enum):
    """Per-execution status from the bounded worker."""

    COMPLETED = "COMPLETED"
    TIMEOUT = "TIMEOUT"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    CRASHED = "CRASHED"
    OUTPUT_LIMIT = "OUTPUT_LIMIT"
    PROTOCOL_ERROR = "PROTOCOL_ERROR"


HARNESS_DISCLAIMER = (
    "Harness PASS means the D03 validator behaved correctly against controlled "
    "laboratory fixtures. It is not a production security-control PASS."
)
FIXTURE_LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
