"""SOC/CTI operations derived from the canonical P07 role-capability matrix.

Same rule as ``veritrace.permissions``: each operation names its canonical capability and the matrix verbs
that permit it, so no role gains an operation the matrix does not grant. The matrix snapshot is the one
already shipped in ``veritrace/data/ROLE_CAPABILITY_MATRIX.csv`` (no copy is made here).

Integration requirement (SOC_CTI_INTEGRATION_CONTRACTS.md §3): Master Engineering appends this table to
``veritrace.permissions.OPERATIONS`` unchanged when the routes are wired.
"""

from __future__ import annotations

from veritrace.errors import Forbidden, NotVisible
from veritrace.permissions import matrix

from .model import Actor

SOC_OPERATIONS: dict[str, tuple[str, frozenset[str]]] = {
    # M13 SOC/SIEM (P25)
    "soc.event.ingest": ("CAP-13-01", frozenset({"execute"})),
    "soc.event.read": ("CAP-13-01", frozenset({"read"})),
    "soc.profile.manage": ("CAP-13-02", frozenset({"approve"})),
    "soc.rule.prepare": ("CAP-13-02", frozenset({"prepare"})),
    "soc.rule.approve": ("CAP-13-02", frozenset({"approve"})),
    "soc.rule.read": ("CAP-13-02", frozenset({"prepare", "approve", "read"})),
    "soc.detect.execute": ("CAP-13-02", frozenset({"execute"})),
    "soc.detection.read": ("CAP-13-02", frozenset({"prepare", "approve", "read"})),
    # M14 alerts (P25) and missing evidence (P26)
    "soc.alert.read": ("CAP-14-01", frozenset({"manage", "adjudicate", "read"})),
    "soc.alert.triage": ("CAP-14-01", frozenset({"manage", "adjudicate"})),
    "soc.alert.execute": ("CAP-14-01", frozenset({"execute"})),
    "soc.gap.observe": ("CAP-14-02", frozenset({"observe", "execute"})),
    "soc.gap.read": ("CAP-14-02", frozenset({"observe", "read", "adjudicate"})),
    "soc.gap.adjudicate": ("CAP-14-02", frozenset({"adjudicate"})),
    "soc.signal.read": ("CAP-14-03", frozenset({"read", "approve"})),
    # M15 incidents (P25)
    "incident.open": ("CAP-15-01", frozenset({"request", "manage"})),
    "incident.manage": ("CAP-15-01", frozenset({"manage"})),
    "incident.read": ("CAP-15-01", frozenset({"request", "manage", "read"})),
    "incident.finding.prepare": ("CAP-15-02", frozenset({"prepare"})),
    "incident.close.approve": ("CAP-15-02", frozenset({"approve"})),
    "incident.handoff.review": ("CAP-15-02", frozenset({"review"})),
    "incident.finding.read": ("CAP-15-02", frozenset({"prepare", "review", "approve", "read"})),
    # M16 CTI (P27)
    "cti.prepare": ("CAP-16-01", frozenset({"prepare"})),
    "cti.activate": ("CAP-16-01", frozenset({"review"})),
    "cti.revoke": ("CAP-16-01", frozenset({"prepare", "review"})),
    "cti.read": ("CAP-16-01", frozenset({"prepare", "review", "read"})),
    "cti.assess": ("CAP-16-02", frozenset({"adjudicate"})),
    "cti.assessment.read": ("CAP-16-02", frozenset({"adjudicate", "read"})),
    "cti.correlate.execute": ("CAP-16-03", frozenset({"execute"})),
    "cti.match.read": ("CAP-16-03", frozenset({"read", "approve"})),
    # M17 BCBCTI (P28): intent and read-only observation; no execute-write operation exists
    "bcbcti.share.request": ("CAP-17-01", frozenset({"request"})),
    "bcbcti.share.approve": ("CAP-17-01", frozenset({"approve"})),
    "bcbcti.share.execute": ("CAP-17-01", frozenset({"execute"})),
    "bcbcti.status.execute": ("CAP-17-02", frozenset({"execute"})),
    "bcbcti.read": ("CAP-17-02", frozenset({"read", "verify", "execute"})),
    "bcbcti.audience.request": ("CAP-17-03", frozenset({"request"})),
    "bcbcti.audience.approve": ("CAP-17-03", frozenset({"approve"})),
    "bcbcti.audience.read": ("CAP-17-03", frozenset({"request", "approve", "read"})),
}


def allowed(roles, operation: str) -> bool:
    cap, verbs = SOC_OPERATIONS[operation]
    grants = matrix()
    return any((role, cap, verb) in grants for role in roles for verb in verbs)


def operations_for(roles) -> list[str]:
    return sorted(op for op in SOC_OPERATIONS if allowed(roles, op))


def require(actor: Actor, operation: str, *, resource_scoped: bool = False) -> None:
    """404 for resource-scoped refusals (no discovery), 403 for collection operations (MEC05 convention)."""
    if not allowed(tuple(actor.roles), operation):
        raise (NotVisible if resource_scoped else Forbidden)()
