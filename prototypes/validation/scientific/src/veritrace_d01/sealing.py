"""Evaluation sealing and holdout protection.

What this module can establish:
* a salted SHA-256 commitment to the expected answers, made before the system under test
  runs, and verified after reveal;
* that the cases delivered to an adapter carry only ``caseId`` and ``input`` and no field
  name reserved for answers;
* that a dataset digest has not already been opened (register of published openings).

What it cannot establish (and reports say so): that the evaluator was independent, that
the salt was kept secret, or that inputs were not seen elsewhere. A public hash, a Git
branch or a local execution flag alone does not establish independent evaluation.
"""
from __future__ import annotations

import hmac
import os
from dataclasses import dataclass, field

from .hashing import manifest_bytes, sha256_hex

ANSWER_FIELD_NAMES = frozenset({"expected", "expectedOutcome", "label", "labels", "answer", "answers", "truth",
                                "groundTruth", "gold", "oracle", "verdict", "expectedVerdict", "relevant"})

# Previously opened evaluation sets published by Packages B01-B03. None may be reused as a
# new independent holdout (D01 directive §22). Values copied from the published records.
OPENED_HOLDOUTS: dict[str, dict] = {
    "02ffc51303d02c3fd2155edb08fcbe4aaebcc9d67ab60e1133f27575e2f96bd7": {
        "package": "B01", "commit": "800250447c86967e711d4b4567a7fdda19d49846", "what": "HDFS_v1 sealed test split"},
    "a8541819892d86f23451533a74ad88060cf0e7c50ed8981d8962e7b416d4287b": {
        "package": "B01", "commit": "800250447c86967e711d4b4567a7fdda19d49846", "what": "BGL sealed test split"},
    "547b6c97c77bfe0edf974ee3ab60a2614f51327416a74bd995c14f131620ef1d": {
        "package": "B02", "commit": "0326e45d7c8f8890481ac0e22102191027b1074c", "what": "CyNER test (rights unresolved)"},
    "f39d5c5f8ab2ef7f61b1ecc94782fbf31896090f2dc19a32e9f7ac702735f08e": {
        "package": "B02", "commit": "0326e45d7c8f8890481ac0e22102191027b1074c", "what": "ATT&CK test item ids"},
    "c09d327a340301415c3e7e11f7e55821542bc906e9dfc1ee49008418a867c8fe": {
        "package": "B03", "commit": "caf6a234d919c4e4903a6d996808624818ddcba4", "what": "B03 holdout freeze"},
    "7499783e46b33c695c3039210a0b698f9b3cec20acb22e2224930651660c122b": {
        "package": "B03.01", "commit": "caf6a234d919c4e4903a6d996808624818ddcba4", "what": "B03-EVAL-2 holdout freeze"},
}


class SealViolation(RuntimeError):
    pass


def commitment(expected: object, salt: bytes) -> str:
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    return sha256_hex(salt + b"\x00" + manifest_bytes(expected))


def verify_reveal(expected: object, salt: bytes, published_commitment: str) -> bool:
    return hmac.compare_digest(commitment(expected, salt), published_commitment)


def assert_public(cases: list[dict]) -> None:
    """Reject adapter payloads that carry anything but caseId/input or answer-named fields."""
    for case in cases:
        extra = set(case) - {"caseId", "input"}
        if extra:
            raise SealViolation(f"case {case.get('caseId')} carries non-input fields {sorted(extra)}")
        _scan(case["input"], case["caseId"])


def _scan(obj, case_id: str, depth: int = 0) -> None:
    if depth > 32:
        return
    if isinstance(obj, dict):
        bad = ANSWER_FIELD_NAMES.intersection(obj)
        if bad:
            raise SealViolation(f"case {case_id} input contains answer field(s) {sorted(bad)}")
        for v in obj.values():
            _scan(v, case_id, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _scan(v, case_id, depth + 1)


def check_fresh(dataset_digest: str) -> dict:
    """Refuse a dataset digest already opened by a published package."""
    if dataset_digest in OPENED_HOLDOUTS:
        raise SealViolation(f"dataset {dataset_digest[:16]}… was already opened: {OPENED_HOLDOUTS[dataset_digest]}")
    return {"digest": dataset_digest, "previouslyOpened": False, "registerSize": len(OPENED_HOLDOUTS)}


@dataclass
class SealedEvaluation:
    """Holds expected answers away from the run until ``reveal`` is called once."""

    expected: dict
    salt: bytes = field(default_factory=lambda: os.urandom(32))
    _opened: bool = False

    def __post_init__(self) -> None:
        self.commitment = commitment(self.expected, self.salt)

    def reveal(self) -> dict:
        if self._opened:
            raise SealViolation("sealed answers already opened; a second opening is not a fresh evaluation")
        self._opened = True
        return self.expected

    @property
    def opened(self) -> bool:
        return self._opened


BOUNDARY_STATEMENT = (
    "Harness runs in this repository are executed by the developer-side agent that also wrote the oracles. "
    "They are NOT independent evaluation. Independent evaluation requires an evaluator-controlled environment, "
    "evaluator-generated hidden inputs and answers, a commitment published before the system is frozen, and "
    "single opening (see D01_INDEPENDENT_EVALUATOR_GUIDE.md)."
)
