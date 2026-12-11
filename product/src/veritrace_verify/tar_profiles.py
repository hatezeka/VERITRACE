"""VERITRACE TAR Profiles: the record types that VERITRACE commitments point to.

Getting Started Guide v1.1, p.1 ("Good to know"): "TAR Profiles: any JSON is accepted, but in the Compellio
model a record points to a profile that describes its type." In DCAP.Web a profile is itself a TAR holding a
JSON-LD document; a record names it by putting the profile's TAR URN in ``@context`` and its kind in ``@type``.

This module is the single definition of the VERITRACE profiles. It lives in the standalone verifier so that the
verifier carries its own copy of what a genuine profile must say, independent of the producer; the product
imports it from here when it registers a profile or builds a record.

A profile TAR payload is the profile document plus the producer's ``veritrace_intent`` marker (every VERITRACE
TAR carries one so that an uncertain create can be located read-only). ``document_matches`` compares a payload
with the canonical document after removing only that marker.
"""

from __future__ import annotations

import hashlib

from veritrace_math import jcs

# Namespace IRI for VERITRACE terms: a stable URN, not a resolvable web address (no network fetch is implied).
NS = "urn:veritrace:tar-profile-terms:"
INTENT_MARKER = "veritrace_intent"

_COMMON_TERMS = {
    "veritrace": NS,
    "schema": "https://schema.org/",
    "profile": "veritrace:profileName",
    "profile_version": "veritrace:profileVersion",
    "veritrace_intent": "veritrace:intent",
}

_DOCUMENTS: dict[str, dict] = {
    "veritrace.evidence-manifest": {
        "@context": {**_COMMON_TERMS,
                     "manifest_sha256": "veritrace:manifestSha256",
                     "digest_alg": "veritrace:digestAlgorithm",
                     "media_type": "schema:encodingFormat",
                     "size": "schema:contentSize",
                     "signature_ref": "veritrace:signatureKeyReference"},
        "@id": "urn:veritrace:tar-profile:evidence-manifest:1",
        "@type": "veritrace:TarProfile",
        "schema:title": "VERITRACE evidence manifest commitment",
        "schema:description": "A TAR that commits the SHA-256 of a signed VERITRACE evidence manifest. The "
                              "manifest, the original bytes and the signature stay with the producer and travel "
                              "in the verification package; only digests and sizes are public.",
        "schema:version": "1",
        "veritrace:recordType": "veritrace:EvidenceManifestCommitment",
        "veritrace:requiredFields": ["digest_alg", "manifest_sha256", "media_type", "profile", "profile_version",
                                     "signature_ref", "size", "veritrace_intent"],
        "veritrace:digestAlgorithm": "sha-256",
        "veritrace:verification": "Recompute SHA-256 of the canonical manifest in the package, compare it with "
                                  "manifest_sha256, and compare SHA-256 of this TAR version's raw bytes with "
                                  "getChecksum(version) on the record's contract.",
    },
    "veritrace.merkle-evidence-batch": {
        "@context": {**_COMMON_TERMS,
                     "root": "veritrace:merkleRoot",
                     "leaf_count": "veritrace:leafCount",
                     "tree_alg": "veritrace:treeAlgorithm",
                     "sealed_at": "veritrace:sealedAt"},
        "@id": "urn:veritrace:tar-profile:merkle-evidence-batch:1",
        "@type": "veritrace:TarProfile",
        "schema:title": "VERITRACE Merkle evidence batch commitment",
        "schema:description": "A TAR that commits the RFC 9162-style Merkle root over the manifest digests of "
                              "one sealed batch. Inclusion proofs travel in the verification package.",
        "schema:version": "1",
        "veritrace:recordType": "veritrace:MerkleEvidenceBatchCommitment",
        "veritrace:requiredFields": ["leaf_count", "profile", "profile_version", "root", "sealed_at", "tree_alg",
                                     "veritrace_intent"],
        "veritrace:digestAlgorithm": "sha-256",
        "veritrace:verification": "Recompute the Merkle root from the inclusion proof and compare it with root; "
                                  "compare SHA-256 of this TAR version's raw bytes with getChecksum(version).",
    },
}

PROFILE_NAMES = tuple(sorted(_DOCUMENTS))


def document(name: str) -> dict:
    """A fresh copy of the canonical profile document (``KeyError`` for an unknown profile)."""
    import copy

    return copy.deepcopy(_DOCUMENTS[name])


def record_type(name: str) -> str:
    return _DOCUMENTS[name]["veritrace:recordType"]


def document_sha256(name: str) -> str:
    """SHA-256 of the RFC 8785 canonical form of the profile document (without any intent marker)."""
    return hashlib.sha256(jcs.canonicalize_value(_DOCUMENTS[name])).hexdigest()


def profile_for_record_type(rtype: str) -> str | None:
    return next((n for n, d in _DOCUMENTS.items() if d["veritrace:recordType"] == rtype), None)


def document_matches(name: str, payload_value: dict) -> bool:
    """True if a profile TAR payload (parsed) is the canonical document plus, at most, the intent marker."""
    if not isinstance(payload_value, dict) or name not in _DOCUMENTS:
        return False
    body = {k: v for k, v in payload_value.items() if k != INTENT_MARKER}
    return jcs.canonicalize_value(body) == jcs.canonicalize_value(_DOCUMENTS[name])


def profile_named_by(payload_value: dict) -> str | None:
    """Which canonical profile a profile TAR payload claims to be (by ``@id``), if any."""
    if not isinstance(payload_value, dict):
        return None
    pid = payload_value.get("@id")
    return next((n for n, d in _DOCUMENTS.items() if d["@id"] == pid), None)
