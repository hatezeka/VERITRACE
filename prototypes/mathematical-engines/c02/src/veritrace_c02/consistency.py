"""Cross-engine cryptographic consistency checks (reuses C01 Engines A, B and D unchanged).

Every check returns the C01 `CheckResult` with a canonical verifier outcome.
- A valid hash establishes integrity relative to the supplied commitment only:
  never source authenticity, completeness or factual truth.
- An unavailable commitment or content is never treated as valid.
- No Registry checksum representation is approved here, and C01's RFC 8785
  and Ed25519 behaviour is called, not altered.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from veritrace_math import hashchain, jcs, raw
from veritrace_math.outcomes import CheckResult, Outcome, Reason, result, valid

from .gaps import MissingEvidenceDetector, Observation, Scope, TrustedCheckpoint
from .graph import Availability, Budget, Completeness, NodeId, NodeType, ProvenanceGraph


def verify_node_content(graph: ProvenanceGraph, tenant: str, node_id: NodeId, content: bytes | None) -> CheckResult:
    """Exact-byte SHA-256 of supplied content against the node's recorded digest (C01 Engine A)."""
    node = graph.node(tenant, node_id)
    if node is None:
        return result("node_content", Outcome.MISSING, Reason.MISSING_REFERENCE, "node not visible in scope")
    if node.digest is None:
        return result("node_content", Outcome.NOT_APPLICABLE, Reason.MISSING_REFERENCE, "node has no content digest")
    if content is None:
        if graph.availability(node_id) is not Availability.AVAILABLE:
            return result("node_content", Outcome.UNAVAILABLE, Reason.MISSING_EVIDENCE,
                          f"content {graph.availability(node_id).value.lower()}", node=str(node_id))
        return result("node_content", Outcome.MISSING, Reason.MISSING_EVIDENCE, "content not supplied",
                      node=str(node_id))
    r = raw.verify_bytes(content, node.digest)
    return CheckResult("node_content", r.outcome, r.reason, r.detail, dict(r.observed, node=str(node_id)))


def verify_manifest_digest(manifest_text: bytes | str, expected_digest: object) -> CheckResult:
    """H_M = SHA-256(JCS(M)) (C01 Engine B)."""
    return jcs.verify_jcs_digest(manifest_text, expected_digest)


def verify_lineage_digests(graph: ProvenanceGraph, tenant: str, derived: NodeId) -> tuple[CheckResult, ...]:
    """Each declared parent digest (recorded at derivation) against the parent revision's digest."""
    node = graph.node(tenant, derived)
    if node is None:
        return (result("lineage_digest", Outcome.MISSING, Reason.MISSING_REFERENCE, "node not visible"),)
    out = []
    for p in node.declared_parents:
        parent = graph.node(tenant, p.node)
        if parent is None:
            out.append(result("lineage_digest", Outcome.MISSING, Reason.MISSING_REFERENCE,
                              "declared parent not recorded", parent=str(p.node)))
        elif p.digest is None:
            out.append(result("lineage_digest", Outcome.INDETERMINATE, Reason.MISSING_REFERENCE,
                              "no parent digest recorded at derivation", parent=str(p.node)))
        elif p.digest != parent.digest:
            out.append(result("lineage_digest", Outcome.INVALID, Reason.CONTENT_MISMATCH,
                              "recorded parent digest differs from the parent revision", parent=str(p.node),
                              recorded=p.digest.hex(), parent_digest=parent.digest.hex() if parent.digest else None))
        else:
            out.append(valid("lineage_digest", parent=str(p.node)))
    return tuple(out)


def verify_observation_binding(graph: ProvenanceGraph, obs: Observation, node_id: NodeId) -> CheckResult:
    """Engine H observation vs Engine G original evidence node: identity, digest and origin scope."""
    tenant = obs.scope.tenant
    node = graph.node(tenant, node_id)
    if node is None or node_id.node_type is not NodeType.EVIDENCE:
        return result("observation_binding", Outcome.MISSING, Reason.MISSING_REFERENCE,
                      "no visible original evidence node for this observation")
    if node_id.key != obs.evidence_id:
        return result("observation_binding", Outcome.INVALID, Reason.INVALID_REFERENCE, "evidence identity differs")
    if node.origin is None:
        return result("observation_binding", Outcome.INDETERMINATE, Reason.MISSING_REFERENCE,
                      "evidence node records no origin scope")
    o, s = node.origin, obs.scope
    if (o.source_id, o.stream_id, o.epoch_id, o.sequence) != (s.source, s.stream, s.epoch, obs.sequence):
        return result("observation_binding", Outcome.INVALID, Reason.INVALID_REFERENCE,
                      "origin source/stream/epoch/sequence differs from the observation scope")
    if node.digest != obs.digest:
        return result("observation_binding", Outcome.INVALID, Reason.CONTENT_MISMATCH,
                      "observation digest differs from the recorded evidence digest")
    return valid("observation_binding", node=str(node_id))


def verify_sequence_chain(detector: MissingEvidenceDetector, scope: Scope, checkpoint: TrustedCheckpoint,
                          manifest_digest_by_sequence: Mapping[int, bytes], *,
                          chain_order_equals_sequence: bool) -> CheckResult:
    """Recompute the C01 hash-chain head over the manifest digests of sequences start..last.

    Only meaningful under a declared profile in which chain position order equals
    source sequence order (the canonical lifecycle says they may differ), and only
    when the epoch start is authenticated and no interval in range is missing.
    """
    if not chain_order_equals_sequence:
        return result("sequence_chain", Outcome.NOT_APPLICABLE, Reason.CONTRACT_UNRESOLVED,
                      "chain order is not declared equal to source sequence order")
    if checkpoint.trusted is not True or checkpoint.chain_head is None:
        return result("sequence_chain", Outcome.MISSING, Reason.MISSING_REFERENCE, "no trusted chain head")
    record = detector.epoch_record(scope)
    start = record.start_sequence if record is not None and record.authenticated else None
    if start is None:
        return result("sequence_chain", Outcome.INDETERMINATE, Reason.MISSING_REFERENCE,
                      "epoch start unknown: prefix completeness cannot be established")
    last = checkpoint.last_sequence
    missing = [(lo, hi) for lo, hi, _ in detector.missing_intervals(scope) if lo <= last and hi >= start]
    absent = [k for k in range(start, last + 1) if k not in manifest_digest_by_sequence] if not missing else []
    if missing or absent:
        return result("sequence_chain", Outcome.MISSING, Reason.MISSING_EVIDENCE,
                      "chain head cannot be recomputed with missing entries",
                      missing_intervals=missing, missing_manifest_digests=len(absent))
    digests = [manifest_digest_by_sequence[k] for k in range(start, last + 1)]
    r = hashchain.verify_digest_sequence(digests, trusted_head=checkpoint.chain_head)
    return CheckResult("sequence_chain", r.outcome, r.reason, r.detail, dict(r.observed))


@dataclass(frozen=True)
class LineageAssessment:
    """Combined Engine G + C01 assessment of one evidence node's recorded lineage."""

    node: NodeId
    outcome: Outcome
    conclusion: str
    reasons: tuple[str, ...]
    checks: tuple[CheckResult, ...]
    originals: tuple[NodeId, ...]

    SCOPE_NOTE = ("A VALID lineage assessment establishes only that the recorded derivation links resolve to "
                  "original evidence whose supplied bytes match the recorded digests. It does not establish that "
                  "any asserted fact is true, that the source is authentic, or that evidence is complete.")


def assess_lineage(graph: ProvenanceGraph, tenant: str, node: NodeId, contents: Mapping[NodeId, bytes],
                   budget: Budget) -> LineageAssessment:
    """Assess whether a verified lineage conclusion is supportable. Uncertainty is preserved, never guessed."""
    origin = graph.origins(tenant, node, budget)
    if origin.completeness is Completeness.NOT_VISIBLE:
        return LineageAssessment(node, Outcome.MISSING, "NOT_VISIBLE", ("start node not visible",), (), ())
    checks: list[CheckResult] = []
    reasons: list[str] = []
    for n in origin.traversal.nodes:
        if n.node_type is NodeType.DERIVED:
            checks.extend(verify_lineage_digests(graph, tenant, n))
    for o in origin.originals:
        checks.append(verify_node_content(graph, tenant, o, contents.get(o)))
    conflicts = graph.conflicting_ancestry(tenant, node, budget).conflicts
    if origin.missing_parents:
        reasons.append("declared parent revision not recorded")
    if origin.unresolved_derived:
        reasons.append("derived revision without a recorded input")
    if origin.unavailable_originals:
        reasons.append("original evidence unavailable")
    if origin.traversal.completeness is not Completeness.COMPLETE:
        reasons.append("traversal truncated: " + ",".join(sorted({r for _, r in origin.traversal.truncated})))
    if not origin.originals:
        reasons.append("no original evidence reached")
    if conflicts:
        reasons.append("conflict recorded in ancestry: " + ",".join(sorted({c.category.value for c in conflicts})))
    outcomes = [c.outcome for c in checks]
    if Outcome.INVALID in outcomes:
        return LineageAssessment(node, Outcome.INVALID, "INVALID_LINEAGE",
                                 tuple(["digest mismatch in recorded lineage"] + reasons), tuple(checks),
                                 origin.originals)
    if Outcome.UNAVAILABLE in outcomes or origin.unavailable_originals:
        return LineageAssessment(node, Outcome.UNAVAILABLE, "ORIGINAL_UNAVAILABLE", tuple(reasons), tuple(checks),
                                 origin.originals)
    if conflicts:
        return LineageAssessment(node, Outcome.INDETERMINATE, "CONFLICTED_LINEAGE", tuple(reasons), tuple(checks),
                                 origin.originals)
    if reasons or any(o is not Outcome.VALID for o in outcomes):
        return LineageAssessment(node, Outcome.INDETERMINATE, "INCOMPLETE_PROVENANCE",
                                 tuple(reasons or ["a check did not verify"]), tuple(checks), origin.originals)
    return LineageAssessment(node, Outcome.VALID, "LINEAGE_INTEGRITY_VERIFIED", (), tuple(checks), origin.originals)
