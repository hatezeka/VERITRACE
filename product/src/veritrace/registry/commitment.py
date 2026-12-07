"""Registry representation admission and commitment classification.

Adapted from infrastructure/compellio/linux-lab/registry_commitment.py @ c5cab754
(sha256 8c3eeffd...), which encodes the P04.03L evidence:

* Registry commitment = SHA-256(lexical root slice of the transmitted JSON) - not RFC 8785.
  VERITRACE always transmits JCS bytes with no outer whitespace, so the Registry's
  lexical commitment, RFC 8785 and the bytes VERITRACE retains are the same value.
* Version binding is resolved by checksum lookup, never ``version - 1`` (D-REG-02).
* A checksum alone is not a unique identity: a repeated digest yields INDETERMINATE.
* Scalars and string roots are refused (D-REG-04, D-REG-08); BOM, invalid UTF-8 and
  duplicate names are refused.

Internal RFC 8785 manifest integrity (Engine B) is a separate domain from this
external Registry representation integrity, and the two are never substituted.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

JSON_WS = b" \t\r\n"

VERIFIED_INTEGRITY = "VERIFIED_INTEGRITY"
REGISTRY_MISMATCH = "REGISTRY_MISMATCH"
ON_CHAIN_MISMATCH = "ON_CHAIN_MISMATCH"
WRONG_CHAIN = "WRONG_CHAIN"
WRONG_VERSION = "WRONG_VERSION"
WRONG_CONTRACT = "WRONG_CONTRACT"
MISSING_VERIFICATION_EVIDENCE = "MISSING_VERIFICATION_EVIDENCE"
BLOCKCHAIN_UNAVAILABLE = "BLOCKCHAIN_UNAVAILABLE"
REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"
INDETERMINATE = "INDETERMINATE"
UPSTREAM_IDENTITY_CONFLICT = "UPSTREAM_IDENTITY_CONFLICT"  # PUB-01: declared genuine, observed TEST DOUBLE
# MEC04 chain-binding classifications (see registry/binding.py and MEC04_VERIFICATION_CONTRACT.md)
TRANSACTION_REVERTED = "TRANSACTION_REVERTED"
WRONG_GENESIS = "WRONG_GENESIS"
WRONG_TRANSACTION = "WRONG_TRANSACTION"
WRONG_EVENT = "WRONG_EVENT"
CONFIRMATION_PENDING = "CONFIRMATION_PENDING"
RECEIPT_UNAVAILABLE = "RECEIPT_UNAVAILABLE"
REORGANIZED_OR_CONTRADICTORY = "REORGANIZED_OR_CONTRADICTORY"
# MEC04.02: a raw route answered with a representation other than text/plain UTF-8 (for example a quoted JSON
# string). That is neither proof of a mismatch nor of a commitment, so it is retryable and fails closed.
REGISTRY_REPRESENTATION_UNSUPPORTED = "REGISTRY_REPRESENTATION_UNSUPPORTED"
INVALID_CLASSES = frozenset({REGISTRY_MISMATCH, WRONG_CHAIN, WRONG_VERSION, WRONG_CONTRACT, WRONG_GENESIS,
                             WRONG_TRANSACTION, WRONG_EVENT, TRANSACTION_REVERTED})
RETRYABLE_CLASSES = frozenset({BLOCKCHAIN_UNAVAILABLE, REGISTRY_UNAVAILABLE, CONFIRMATION_PENDING, RECEIPT_UNAVAILABLE,
                               REORGANIZED_OR_CONTRADICTORY, REGISTRY_REPRESENTATION_UNSUPPORTED})

MAX_PAYLOAD_BYTES = 64 * 1024


class AdmissionError(ValueError):
    """Payload VERITRACE must not submit to this Registry revision."""


def _reject_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise AdmissionError("duplicate member name")
    return dict(pairs)


def root_slice(raw: bytes) -> bytes:
    return raw.strip(JSON_WS)


def admit(raw: bytes) -> bytes:
    """Validate a payload before submission and return the exact committed byte slice."""
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise AdmissionError("payload exceeds the gateway bound")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AdmissionError("byte order mark")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdmissionError("invalid UTF-8") from exc
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicates)
    except AdmissionError:
        raise
    except ValueError as exc:
        raise AdmissionError(f"invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AdmissionError(f"root must be an object, got {type(value).__name__}")
    if root_slice(raw) != raw:
        raise AdmissionError("outer whitespace is not permitted; the transmitted bytes must equal the root slice")
    return raw


def expected_commitment(raw: bytes) -> str:
    return hashlib.sha256(admit(raw)).hexdigest()


def parse_registry_checksum(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.lower().removeprefix("0x")
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        return None
    return v


def parse_tar_id(tar_id: str) -> tuple[int, str]:
    """urn:tar:eip155.<chainId>:<0x address> -> (chain_id, lower-case address)."""
    parts = tar_id.split(":")
    if len(parts) != 4 or parts[0] != "urn" or parts[1] != "tar" or not parts[2].startswith("eip155."):
        raise ValueError("unsupported TAR identifier form")
    chain_id = int(parts[2][len("eip155."):])
    addr = parts[3].lower()
    if len(addr) != 42 or not addr.startswith("0x") or any(c not in "0123456789abcdef" for c in addr[2:]):
        raise ValueError("invalid contract address in TAR identifier")
    return chain_id, addr


@dataclass
class Verification:
    outcome: str
    checks: list = field(default_factory=list)
    chain_indices: list = field(default_factory=list)

    def add(self, name, ok, detail=None):
        self.checks.append({"check": name, "result": ok, "detail": detail})

    def to_dict(self) -> dict:
        return {"outcome": self.outcome, "checks": self.checks, "chain_indices": self.chain_indices}


def verify_version(*, payload: bytes | None, registry_version: int, registry_checksum: str | None,
                   chain_checksums: list[str] | None, expected_chain_id: int, observed_chain_id: int | None,
                   registry_history_digests: list[str] | None) -> Verification:
    """Classify one Registry TAR version against independently read chain state (unchanged rules)."""
    v = Verification(INDETERMINATE)
    if payload is None:
        v.add("payload_available", False)
        v.outcome = MISSING_VERIFICATION_EVIDENCE
        return v
    digest = hashlib.sha256(payload).hexdigest()
    v.add("payload_available", True, digest)
    if chain_checksums is None or observed_chain_id is None:
        v.add("chain_readable", False)
        v.outcome = BLOCKCHAIN_UNAVAILABLE
        return v
    v.add("chain_readable", True)
    if observed_chain_id != expected_chain_id:
        v.add("chain_id", False, {"expected": expected_chain_id, "observed": observed_chain_id})
        v.outcome = WRONG_CHAIN
        return v
    v.add("chain_id", True, observed_chain_id)
    norm = [c.lower().removeprefix("0x") for c in chain_checksums]
    if registry_checksum is not None:
        reg = registry_checksum.lower().removeprefix("0x")
        v.add("registry_checksum_matches_payload", reg == digest, reg)
        if reg != digest:
            v.outcome = REGISTRY_MISMATCH
            return v
    v.chain_indices = [i for i, c in enumerate(norm) if c == digest]
    v.add("committed_on_chain", bool(v.chain_indices), v.chain_indices)
    if not v.chain_indices:
        v.outcome = ON_CHAIN_MISMATCH
        return v
    repeats = (registry_history_digests or []).count(digest)
    if len(v.chain_indices) > 1 or repeats > 1 or registry_history_digests is None:
        v.add("unique_binding", False, {"chain_matches": len(v.chain_indices), "registry_repeats": repeats,
                                        "history_supplied": registry_history_digests is not None})
        v.outcome = INDETERMINATE
        return v
    v.add("unique_binding", True)
    candidate = registry_version - 1
    v.add("registry_version_matches_chain_index", candidate in v.chain_indices,
          {"registry_version": registry_version, "candidate_index": candidate})
    v.outcome = VERIFIED_INTEGRITY if candidate in v.chain_indices else WRONG_VERSION
    return v
