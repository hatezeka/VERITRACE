"""Engine C — external Compellio Registry checksum verification.

Canonical basis: CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md (status
CONFLICTING_EVIDENCE), EVIDENCE_LIFECYCLE_SPECIFICATION.md "Byte and proof
contract", INDEPENDENT_VERIFIER_SPECIFICATION.md step 4, and P04.01 evidence
(docs/evidence/P04.01/CHECKSUM_COMPARISON.json, SYNTHETIC_FIXTURES.json).

Three representations are deliberately NOT interchangeable:

  ORIGINAL_BYTES          SHA-256 over the exact bytes a producer submitted.
  RFC8785_CANONICAL       SHA-256 over JCS(parse(submitted bytes)) - the
                          Guide v1.1 p.1 claim.
  REGISTRY_STORED_TEXT    SHA-256 over the exact stored/retrieved Registry
                          JSON root text. Pinned Registry 341ddd7a hashes
                          UTF8(tar.Data.RootElement.ToString()).

The upstream contract discrepancy is UNRESOLVED. This module never selects a
representation on its own: `verify_registry_contract` returns INDETERMINATE /
CONTRACT_UNRESOLVED unless the caller passes an explicitly approved
representation, and even then the result only states agreement with that
representation for the supplied commitment.
"""

from __future__ import annotations

import enum
import hashlib
import json
import re
from typing import Mapping

from .digest import digests_equal
from .jcs import JCSError, MalformedJSON, jcs_sha256
from .outcomes import CheckResult, Outcome, Reason, result, valid

CONTRACT_STATUS = (
    "UNRESOLVED: BlockJump Getting Started Guide v1.1 p.1 specifies SHA-256 over "
    "RFC 8785 JCS; pinned Registry commit 341ddd7a9b171c89b0411ce63199cb0b41623379 "
    "hashes RootElement.ToString(). Compellio clarification required."
)

_REGISTRY_CHECKSUM = re.compile(r"0x[0-9a-fA-F]{64}")
_JSON_WS = b" \t\n\r"


class Representation(str, enum.Enum):
    ORIGINAL_BYTES = "ORIGINAL_BYTES"
    RFC8785_CANONICAL = "RFC8785_CANONICAL"
    REGISTRY_STORED_TEXT = "REGISTRY_STORED_TEXT"


class MalformedRegistryChecksum(ValueError):
    pass


def parse_registry_checksum(rendered: str) -> bytes:
    """Parse a Registry/RPC rendered checksum: exactly '0x' + 64 hex digits."""
    if not isinstance(rendered, str) or _REGISTRY_CHECKSUM.fullmatch(rendered) is None:
        raise MalformedRegistryChecksum("expected '0x' followed by exactly 64 hexadecimal digits")
    return bytes.fromhex(rendered[2:])


def observed_root_text_model(submitted: bytes) -> bytes:
    """P04.01 OBSERVED MODEL, not an upstream contract.

    In the P04.01 configuration-change fixture, JSON whitespace outside the root
    value was absent from the commitment while interior bytes (member order,
    whitespace, escape spelling, number tokens) were preserved. This helper
    reproduces exactly that observation: strip RFC 8259 insignificant
    whitespace before and after the root and require the remainder to be
    well-formed JSON. Behaviour for inputs unlike the P04.01 fixtures (BOMs,
    non-object roots, other whitespace) is NOT established.
    """
    if not isinstance(submitted, (bytes, bytearray, memoryview)):
        raise TypeError("submitted representation must be bytes")
    stripped = bytes(submitted).strip(_JSON_WS)
    json.loads(stripped.decode("utf-8"))  # well-formedness only; duplicates not judged here
    return stripped


def representation_digest(representation: Representation, candidate: bytes) -> bytes:
    """SHA-256 of `candidate` under exactly one named representation."""
    if not isinstance(candidate, (bytes, bytearray, memoryview)):
        raise TypeError("candidate representation must be bytes")
    candidate = bytes(candidate)
    if representation is Representation.ORIGINAL_BYTES:
        return hashlib.sha256(candidate).digest()
    if representation is Representation.REGISTRY_STORED_TEXT:
        return hashlib.sha256(candidate).digest()
    if representation is Representation.RFC8785_CANONICAL:
        return jcs_sha256(candidate)
    raise ValueError(f"unknown representation {representation!r}")


def verify_representation(
    representation: Representation, candidate: bytes | None, onchain_checksum: str | None
) -> CheckResult:
    """Compare one representation's digest with a rendered on-chain checksum."""
    check = f"registry_commitment[{representation.value}]"
    if candidate is None:
        return result(check, Outcome.MISSING, Reason.MISSING_EVIDENCE,
                      "representation bytes not supplied", representation=representation.value)
    if onchain_checksum is None:
        return result(check, Outcome.MISSING, Reason.MISSING_REFERENCE,
                      "on-chain checksum not supplied", representation=representation.value)
    try:
        expected = parse_registry_checksum(onchain_checksum)
    except MalformedRegistryChecksum as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e),
                      representation=representation.value)
    try:
        actual = representation_digest(representation, candidate)
    except MalformedJSON as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, str(e),
                      representation=representation.value)
    except JCSError as e:
        return result(check, Outcome.INDETERMINATE, Reason.UNSUPPORTED_REPRESENTATION, str(e),
                      representation=representation.value)
    observed = {"representation": representation.value, "actual_sha256": actual.hex(),
                "onchain": onchain_checksum.lower()}
    if not digests_equal(actual, expected):
        return result(check, Outcome.INVALID, Reason.CONTENT_MISMATCH,
                      "digest under this representation differs from the commitment", **observed)
    return valid(check, "digest under this representation equals the commitment", **observed)


def compare_representations(
    *,
    onchain_checksum: str | None,
    original_bytes: bytes | None = None,
    stored_registry_text: bytes | None = None,
) -> Mapping[Representation, CheckResult]:
    """Evaluate all three representations independently. No aggregate verdict.

    RFC8785_CANONICAL is computed from the original submitted bytes. The stored
    Registry text must be the exact retrieved representation; it is never
    inferred from the original bytes here.
    """
    return {
        Representation.ORIGINAL_BYTES: verify_representation(
            Representation.ORIGINAL_BYTES, original_bytes, onchain_checksum),
        Representation.RFC8785_CANONICAL: verify_representation(
            Representation.RFC8785_CANONICAL, original_bytes, onchain_checksum),
        Representation.REGISTRY_STORED_TEXT: verify_representation(
            Representation.REGISTRY_STORED_TEXT, stored_registry_text, onchain_checksum),
    }


def verify_registry_contract(
    *,
    onchain_checksum: str | None,
    approved_representation: Representation | None,
    candidate: bytes | None,
) -> CheckResult:
    """Contract-level check. INDETERMINATE unless a representation was approved.

    No representation is approved by this prototype; an approval must come from
    an authoritative Compellio/developer decision recorded outside this package.
    """
    if approved_representation is None:
        return result("registry_contract", Outcome.INDETERMINATE, Reason.CONTRACT_UNRESOLVED,
                      CONTRACT_STATUS)
    inner = verify_representation(approved_representation, candidate, onchain_checksum)
    detail = f"caller-approved representation {approved_representation.value} only; {inner.detail}"
    return result("registry_contract", inner.outcome, inner.reason, detail, **dict(inner.observed))
