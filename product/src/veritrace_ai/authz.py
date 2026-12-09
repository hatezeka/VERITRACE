"""Capability and tenant guard for F02 service boundaries (IF-24, IF-25, IF-26, IF-27).

Decisions are derived read-only from the canonical P07 role-capability matrix that the product already
loads (``veritrace.permissions.matrix()``; byte-identical to docs/product/ROLE_CAPABILITY_MATRIX.csv).
F02 does not edit ``veritrace.permissions.OPERATIONS``: the operation names below are a proposed
extension handed to Master Engineering (F02_DATABASE_AND_API_REQUIREMENTS.md).

Denials reuse the product's uniform error taxonomy: a missing operation grant on a collection
operation is ``Forbidden``; any cross-tenant or out-of-grant reference is ``NotVisible`` (404, no
discovery). The request context is built from an authenticated ``veritrace.identity.Principal``;
tenant, principal and roles are never taken from a request body.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from veritrace.errors import Forbidden, NotVisible
from veritrace.permissions import matrix

# operation -> (canonical capability, permitted matrix verbs)
AI_OPERATIONS: dict[str, tuple[str, frozenset[str]]] = {
    "ai.ml.candidate.train": ("CAP-18-01", frozenset({"prepare", "execute"})),
    "ai.ml.candidate.read": ("CAP-18-01", frozenset({"prepare", "execute", "read", "approve"})),
    "ai.ml.infer": ("CAP-18-02", frozenset({"request", "execute"})),
    "ai.ml.result.read": ("CAP-18-02", frozenset({"request", "observe", "read", "execute"})),
    "ai.ml.drift.observe": ("CAP-18-03", frozenset({"observe", "read", "execute"})),
    "ai.ml.promote": ("CAP-18-03", frozenset({"approve"})),
    "ai.nlp.extract": ("CAP-19-01", frozenset({"request", "execute"})),
    "ai.nlp.result.read": ("CAP-19-01", frozenset({"request", "read", "execute"})),
    "ai.nlp.adjudicate": ("CAP-19-02", frozenset({"adjudicate"})),
    "ai.llm.retrieve": ("CAP-20-01", frozenset({"request", "execute"})),
    "ai.llm.explain": ("CAP-20-02", frozenset({"request", "execute"})),
    "ai.llm.review": ("CAP-20-02", frozenset({"review", "approve"})),
    "ai.llm.result.read": ("CAP-20-02", frozenset({"request", "review", "approve", "read", "execute"})),
    "ai.trust.model_inputs.read": ("CAP-21-01", frozenset({"read", "execute"})),
}


@dataclass(frozen=True)
class AIRequestContext:
    """Trusted request context. ``grant_version`` binds results to the grant in force when produced."""

    tenant_id: str
    principal_id: str
    roles: tuple[str, ...]
    purpose: str
    case_id: str
    grant_version: str = "g1"
    granted_evidence_ids: frozenset[str] | None = None  # None = every evidence item of the case scope
    allowed_classifications: frozenset[str] = field(
        default_factory=lambda: frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"}))

    @classmethod
    def from_principal(cls, principal, *, purpose: str, case_id: str, grant_version: str = "g1",
                       granted_evidence_ids: Iterable[str] | None = None,
                       allowed_classifications: Iterable[str] | None = None) -> "AIRequestContext":
        return cls(tenant_id=str(principal.tenant_id), principal_id=str(principal.principal_id),
                   roles=tuple(principal.roles), purpose=purpose, case_id=case_id, grant_version=grant_version,
                   granted_evidence_ids=frozenset(granted_evidence_ids) if granted_evidence_ids is not None else None,
                   allowed_classifications=frozenset(allowed_classifications) if allowed_classifications is not None
                   else frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"}))


def allowed(roles: Iterable[str], operation: str) -> bool:
    cap, verbs = AI_OPERATIONS[operation]
    grants = matrix()
    return any((r, cap, verb) in grants for r in roles for verb in verbs)


def require(ctx: AIRequestContext, operation: str, *, resource_scoped: bool = False) -> None:
    if operation not in AI_OPERATIONS:
        raise Forbidden("unknown AI operation")
    if not allowed(ctx.roles, operation):
        raise (NotVisible if resource_scoped else Forbidden)()


def require_same_tenant(ctx: AIRequestContext, resource_tenant: str) -> None:
    """Uniform not-visible for any foreign-tenant reference (BS-*-D)."""
    if resource_tenant != ctx.tenant_id:
        raise NotVisible()


def require_evidence_granted(ctx: AIRequestContext, evidence_id: str, resource_tenant: str) -> None:
    require_same_tenant(ctx, resource_tenant)
    if ctx.granted_evidence_ids is not None and evidence_id not in ctx.granted_evidence_ids:
        raise NotVisible()


def require_distinct_reviewer(requested_by: str, reviewer: str) -> None:
    """SC-19 separation of duties for consequential approval (US-M20-003, US-M18-004)."""
    if requested_by == reviewer:
        raise Forbidden("reviewer must differ from requester")


def capability_of(operation: str) -> str:
    return AI_OPERATIONS[operation][0]
