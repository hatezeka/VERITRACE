"""MEC06 operations mapped onto the canonical P07 role-capability matrix.

The matrix is read through the product's own loader (``veritrace.permissions.matrix``), so MEC06 cannot
grant anything the matrix does not grant and drift is impossible. Product ``OPERATIONS`` is not modified;
the integration patch adds these names there (see MEC06 handoff, permission requirements).
"""

from __future__ import annotations

from veritrace import permissions as product_permissions
from veritrace.errors import Forbidden, NotVisible

# operation -> list of (capability, permitted verbs); ALL listed capabilities must be granted.
OPERATIONS: dict[str, tuple[tuple[str, frozenset[str]], ...]] = {
    "collector.source.register": (("CAP-05-01", frozenset({"request"})),),
    "collector.profile.propose": (("CAP-05-01", frozenset({"request"})),),
    "collector.profile.approve": (("CAP-05-01", frozenset({"approve"})),),
    "collector.enrollment.request": (("CAP-05-01", frozenset({"request"})),),
    "collector.enrollment.approve": (("CAP-05-01", frozenset({"approve"})),),
    "collector.enrollment.revoke": (("CAP-05-01", frozenset({"approve"})),),
    "collector.epoch.authorize": (("CAP-05-01", frozenset({"approve"})),),
    # A data submission is both a collector acquisition (CAP-05-02) and an intake (CAP-06-01).
    "collector.submit": (("CAP-05-02", frozenset({"submit"})), ("CAP-06-01", frozenset({"submit"}))),
    "collector.observe": (("CAP-05-02", frozenset({"observe"})),),
    "collector.read": (("CAP-05-02", frozenset({"read"})),),
    "collector.provenance.read": (("CAP-08-02", frozenset({"read"})),),
    "asset.manage": (("CAP-04-01", frozenset({"manage"})),),
    "asset.read": (("CAP-04-01", frozenset({"manage", "read"})),),
    "asset.resolve": (("CAP-04-02", frozenset({"read"})),),
    "vault.read": (("CAP-08-02", frozenset({"read"})),),
    "vault.register": (("CAP-08-01", frozenset({"request", "execute"})),),
    "vault.retention.request": (("CAP-08-03", frozenset({"request"})),),
    "vault.recover": (("CAP-08-01", frozenset({"execute"})),),
}


def allowed(roles, operation: str) -> bool:
    grants = product_permissions.matrix()
    return all(any((r, cap, v) in grants for r in roles for v in verbs) for cap, verbs in OPERATIONS[operation])


def require(roles, operation: str, *, resource_scoped: bool = False) -> None:
    if not allowed(tuple(roles), operation):
        raise (NotVisible if resource_scoped else Forbidden)()


def operations_for(roles) -> list[str]:
    return sorted(op for op in OPERATIONS if allowed(tuple(roles), op))
