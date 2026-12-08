"""Separate human review / approval action (US-M20-003, SM-12 RESULT_READY -> REVIEWED).

Approval is a distinct call by a distinct principal. It re-verifies every
delivered citation under the reviewer's *current* authorization, binds the
exact result digest, and never modifies evidence, proof or the result.
"""
from __future__ import annotations

from typing import Any, Mapping

from .contracts import AuthorizationContext, JobState, canonical_json, sha256_hex
from .documents import EvidenceStore
from .pipeline import result_digest


def review_result(
    result: Mapping[str, Any],
    reviewer: AuthorizationContext,
    requester_principal: str,
    decision: str,
    store: EvidenceStore,
    *,
    rationale: str,
) -> dict[str, Any]:
    if decision not in ("APPROVE", "WITHHOLD"):
        return {"status": "REJECTED", "reason": "INVALID_DECISION"}
    if reviewer.principal_id == requester_principal:
        return {"status": "REJECTED", "reason": "SELF_APPROVAL_DENIED"}  # SC-19 separation of duties
    if result.get("jobState") != JobState.RESULT_READY.value:
        return {"status": "REJECTED", "reason": "NOT_REVIEWABLE_STATE"}
    if result_digest(result) != result.get("resultDigest"):
        return {"status": "REJECTED", "reason": "RESULT_DIGEST_MISMATCH"}
    scope = result.get("scope", {})
    if scope.get("tenantId") != reviewer.tenant_id or scope.get("caseId") != reviewer.case_id:
        return {"status": "REJECTED", "reason": "NOT_VISIBLE"}
    stale = []
    for group in ("observedFacts", "reportedClaims", "inferredConclusions"):
        for claim in result.get(group, []):
            for cit in claim.get("citations", []):
                if cit.get("status") != "VALID":
                    continue
                doc = store.get(reviewer, cit["documentId"], cit["documentVersion"])
                if doc is None or doc.availability.value != "AVAILABLE" or doc.text[cit["documentStart"] : cit["documentEnd"]] != cit["quote"]:
                    stale.append(claim["claimId"])
    if decision == "APPROVE" and stale:
        return {"status": "REJECTED", "reason": "CITATIONS_NO_LONGER_VALID", "claimIds": sorted(set(stale))}
    record = {
        "decision": decision,
        "reviewer": reviewer.principal_id,
        "requester": requester_principal,
        "resultDigest": result["resultDigest"],
        "rationale": rationale,
        "newJobState": JobState.REVIEWED.value if decision == "APPROVE" else JobState.CANCELLED.value,
        "evidenceModified": False,
        "proofStateModified": False,
        "remainingLimitations": list(result.get("limitations", [])),
    }
    record["reviewDigest"] = sha256_hex(canonical_json(record))
    return {"status": "RECORDED", "record": record}
