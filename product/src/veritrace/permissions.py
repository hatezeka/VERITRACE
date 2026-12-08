"""Server-side authorization derived from the canonical P07 role-capability matrix.

``data/ROLE_CAPABILITY_MATRIX.csv`` is a byte-identical snapshot of
docs/product/ROLE_CAPABILITY_MATRIX.csv (drift is detected by tests). Each product
operation names the canonical capability and the matrix verbs that permit it, so a
role can never gain an operation the matrix does not grant.
"""

from __future__ import annotations

import csv
import functools
import hashlib
from importlib import resources

from .errors import Forbidden, NotVisible

# operation -> (capability, permitted matrix verbs)
OPERATIONS: dict[str, tuple[str, frozenset[str]]] = {
    "evidence.submit": ("CAP-06-01", frozenset({"submit"})),
    "evidence.read": ("CAP-08-02", frozenset({"read"})),
    "evidence.read_original": ("CAP-08-02", frozenset({"read"})),
    "manifest.read": ("CAP-07-01", frozenset({"request", "read"})),
    "chain.read": ("CAP-07-03", frozenset({"read"})),
    "batch.read": ("CAP-07-04", frozenset({"read"})),
    "registry.request": ("CAP-12-01", frozenset({"request"})),
    "registry.read": ("CAP-12-01", frozenset({"request", "read"})),
    "registry.reconcile": ("CAP-12-01", frozenset({"request"})),
    # MEC04.02: read-only re-observation of a terminal intent; same grant as reconciliation (custodian)
    "registry.requalify": ("CAP-12-01", frozenset({"request"})),
    "package.request": ("CAP-23-02", frozenset({"request", "prepare"})),
    "package.approve": ("CAP-23-02", frozenset({"approve"})),
    "package.release": ("CAP-23-02", frozenset({"release"})),
    "package.read": ("CAP-23-02", frozenset({"request", "prepare", "release", "approve", "read"})),
    "package.verify": ("CAP-22-01", frozenset({"verify"})),
    "audit.read": ("CAP-23-01", frozenset({"read", "observe"})),
    "health.read": ("CAP-24-02", frozenset({"observe", "read", "manage"})),
    "identity.read": ("CAP-03-01", frozenset({"read"})),
    # MEC05 (P19-P21). Each operation names its canonical capability and the matrix verbs that permit it.
    "forensic.prepare": ("CAP-09-01", frozenset({"prepare"})),        # create, run, derive, find (assigned)
    "forensic.review": ("CAP-09-01", frozenset({"review"})),          # independent review / closure
    "forensic.read_any": ("CAP-09-01", frozenset({"read"})),          # auditor / incident scoped read
    "forensic.read": ("CAP-09-01", frozenset({"prepare", "review", "read"})),
    "forensic.adjudicate": ("CAP-09-02", frozenset({"adjudicate"})),  # publish a timeline revision
    "forensic.timeline_read": ("CAP-09-02", frozenset({"adjudicate", "read"})),
    "provenance.append": ("CAP-10-01", frozenset({"request"})),
    "provenance.read": ("CAP-10-02", frozenset({"read"})),
    "custody.request": ("CAP-11-01", frozenset({"request"})),
    "custody.approve": ("CAP-11-01", frozenset({"approve"})),
    "custody.read": ("CAP-11-01", frozenset({"request", "approve", "read"})),
}


@functools.lru_cache(maxsize=1)
def matrix() -> frozenset[tuple[str, str, str]]:
    text = resources.files("veritrace.data").joinpath("ROLE_CAPABILITY_MATRIX.csv").read_text("utf-8")
    rows = csv.DictReader(text.splitlines())
    return frozenset((r["actor_id"], r["capability_id"], r["operation"]) for r in rows
                     if r["decision"] == "GRANTABLE_WITH_SCOPE")


def allowed(roles: list[str] | tuple[str, ...], operation: str) -> bool:
    cap, verbs = OPERATIONS[operation]
    grants = matrix()
    return any((role, cap, verb) in grants for role in roles for verb in verbs)


@functools.cache
def matrix_version() -> str:
    snapshot = resources.files("veritrace.data").joinpath("ROLE_CAPABILITY_MATRIX.csv").read_bytes()
    return "sha256:" + hashlib.sha256(snapshot).hexdigest()


def operations_for(roles: list[str]) -> list[str]:
    return sorted(op for op in OPERATIONS if allowed(roles, op))


def require(roles: list[str], operation: str, *, resource_scoped: bool = False) -> None:
    """Deny with 404 for resource-scoped reads (no discovery) and 403 for collection operations."""
    if not allowed(roles, operation):
        raise (NotVisible if resource_scoped else Forbidden)()
