"""Independent Registry commitment rules derived from P04.03L evidence.

Scope: P04 independent blockchain verification for the pinned Registry
(compellio/DCAP.Web 341ddd7a). Candidate input for P22/P24 after qualification;
it is not the P24 toolkit.

Observed contract (source TAR.cs:53-55, runtime E1 19/19):
    commitment = SHA-256( lexical root element of the transmitted JSON )
i.e. the transmitted bytes without insignificant outer whitespace. It is not
RFC 8785. Version binding must be resolved by checksum lookup: E3 showed that
after a silent chain failure Registry version N is no longer at index N-1.

Outcome names follow docs/integrations/INDEPENDENT_VERIFIER_CONTRACT.md.
Integrity verification establishes that bytes were committed; it does not
establish authenticity of the submitter, completeness or factual truth.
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
MISSING_VERIFICATION_EVIDENCE = "MISSING_VERIFICATION_EVIDENCE"
BLOCKCHAIN_UNAVAILABLE = "BLOCKCHAIN_UNAVAILABLE"
INDETERMINATE = "INDETERMINATE"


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
    """Validate a payload before submission and return the exact committed byte slice.

    Rejects inputs whose committed representation is not the transmitted JSON:
    a string root (Registry hashes and stores the *unescaped* text, E6), and
    scalars. Also rejects duplicate names, a BOM and invalid UTF-8, which make
    the meaning of the committed bytes parser-dependent.
    """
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
    if not isinstance(value, (dict, list)):
        raise AdmissionError(f"root must be an object or array, got {type(value).__name__}")
    return root_slice(raw)


def expected_commitment(raw: bytes) -> str:
    return hashlib.sha256(admit(raw)).hexdigest()


@dataclass
class Verification:
    outcome: str
    checks: list = field(default_factory=list)
    chain_indices: list = field(default_factory=list)

    def add(self, name, ok, detail=None):
        self.checks.append({"check": name, "result": ok, "detail": detail})


def verify_version(*, payload: bytes | None, registry_version: int, registry_checksum: str | None,
                   chain_checksums: list[str] | None, expected_chain_id: int, observed_chain_id: int | None,
                   registry_history_digests: list[str] | None = None) -> Verification:
    """Classify one Registry TAR version against independently read chain state.

    chain_checksums is the full list of getChecksum(i) for i < totalVersions(),
    read by the caller from a trusted RPC endpoint; None means the chain could
    not be read. registry_history_digests is the SHA-256 of every Registry
    version of the same TAR (index 0 = version 1).

    A checksum is not a unique identity: when the digest repeats in the
    Registry history or on the chain, the Registry exposes no transaction
    reference that could bind this version to one commitment, so the result
    is withheld as INDETERMINATE (GIT.02 review finding).
    """
    v = Verification(INDETERMINATE)
    if payload is None:
        v.add("payload_available", False)
        v.outcome = MISSING_VERIFICATION_EVIDENCE
        return v
    digest = hashlib.sha256(payload).hexdigest()
    v.add("payload_available", True, digest)
    if chain_checksums is None or observed_chain_id is None:
        v.add("chain_readable", False)
        v.outcome = BLOCKCHAIN_UNAVAILABLE  # an outage does not establish tampering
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
