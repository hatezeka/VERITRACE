"""F01 resolution artefacts for the MEC04 Engine C / Engine K obligations O1-O6.

O1 and O2 and F01-K-01 are implemented inside Engine K (`veritrace_c03.verifier`) as opt-in policy
fields. This module holds the pieces that are not engine semantics:

  * the F01 product-comparator policy (`product_comparator_policy`) that switches them on for
    `veritrace.evidence-manifest/v1`;
  * the O4 normative outcome alignment (a recorded adapter; Engine K's own C03 vocabulary is kept so
    its historical tests remain valid);
  * the O6 representation lemma and its check over genuine commitments.

Nothing here performs a network read or a write.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from veritrace_c03.common import Check, Outcome, R
from veritrace_c03.verifier import ALL_CHECKS, VerificationPolicy
from veritrace_math import registry
from veritrace_math.registry import Representation

# --------------------------------------------------------------------------------------------- O1
EVIDENCE_MANIFEST_V1 = "veritrace.evidence-manifest/v1"
EVIDENCE_MANIFEST_V1_RAW_POINTER = "/original/sha256"  # MEC04 differential: product nests H_E here


def product_comparator_policy(required: frozenset[str], *, expected_version_index: int | None = 0,
                              signing_purpose: str = "manifest-signing") -> VerificationPolicy:
    """Engine K policy aligned with the product verifier contract (MEC04 + MEC04.02) for comparison runs.

    * O1: nested raw-digest binding at /original/sha256;
    * O2: canonical manifest bytes required (the product's stricter rule, ratified by F01);
    * O6: REGISTRY_STORED_TEXT approved as the Registry representation (ratified by F01, see lemma);
    * F01-K-01: expected version index from policy (product observes index 0 in the creation event).
    """
    return VerificationPolicy(
        policy_id="f01-product-comparator", version="1", required_checks=frozenset(required),
        signing_purpose=signing_purpose, manifest_raw_digest_pointer=EVIDENCE_MANIFEST_V1_RAW_POINTER,
        require_canonical_manifest_bytes=True,
        approved_registry_representation=Representation.REGISTRY_STORED_TEXT,
        trusted_expected_version_index=expected_version_index)


# --------------------------------------------------------------------------------------------- O4
@dataclass(frozen=True)
class AlignedOutcome:
    check: str
    outcome: Outcome
    reason: str
    source_outcome: Outcome
    source_reason: str
    rule: str


O4_RULES = {
    "O4-1": "A configured trust store that does not contain the key yields UNTRUSTED (closed world). "
            "INDETERMINATE/TRUST_NOT_CONFIGURED is reserved for verifiers with no trust store at all; "
            "MEC04 case L5 differed only because the harness gave Engine K no store.",
    "O4-2": "An observed network identity that is internally consistent but absent from the verifier's trusted "
            "set is UNTRUSTED (product UNTRUSTED_NETWORK). INVALID is reserved for evidence contradicting a "
            "trusted reference for the SAME declared network or the package's own declaration.",
    "O4-3": "Every other outcome passes through unchanged.",
}


def align_outcome(c: Check, *, observed_network_in_trusted_set: bool | None = None,
                  package_declared_chain_matches_observation: bool | None = None) -> AlignedOutcome:
    """Map an Engine K check to the canonical (product) vocabulary. Never maps a failure to success."""
    if c.check == "external_chain_identity" and c.outcome is Outcome.INVALID and c.reason == R.WRONG_CHAIN.value:
        if observed_network_in_trusted_set is False and package_declared_chain_matches_observation is not False:
            return AlignedOutcome(c.check, Outcome.UNTRUSTED, "UNTRUSTED_NETWORK", c.outcome, c.reason, "O4-2")
    return AlignedOutcome(c.check, c.outcome, c.reason, c.outcome, c.reason, "O4-3")


def disposition_class(outcome: Outcome) -> str:
    """Both INVALID and UNTRUSTED are failures; alignment never crosses the failure / non-failure boundary."""
    return "FAILURE" if outcome in (Outcome.INVALID, Outcome.UNTRUSTED) else (
        "SUCCESS" if outcome is Outcome.VALID else "NON_SUCCESS")


# --------------------------------------------------------------------------------------------- O6
_JSON_WS = b" \t\n\r"


def admitted_under_p0403l(payload: bytes) -> bool:
    """P04.03L admission: no insignificant JSON whitespace outside the root, and well-formed UTF-8 JSON."""
    if not payload or payload != payload.strip(_JSON_WS):
        return False
    try:
        json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return True


def representation_lemma_holds(payload: bytes) -> bool:
    """O6 lemma: for an admitted payload p, root_slice(p) == p, so SHA-256 over REGISTRY_STORED_TEXT equals
    SHA-256 over ORIGINAL_BYTES. Returns True when the lemma's premise and conclusion both hold."""
    if not admitted_under_p0403l(payload):
        return False
    return registry.observed_root_text_model(payload) == payload and (
        hashlib.sha256(registry.observed_root_text_model(payload)).digest() == hashlib.sha256(payload).digest())


assert "registry_contract" in ALL_CHECKS
