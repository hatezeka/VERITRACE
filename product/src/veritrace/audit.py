"""Append-only, per-tenant hash-chained audit records (ENT-AUDIT).

entry_hash = SHA-256(prev_hash || JCS(entry)), where entry covers seq, tenant, time,
principal, action, resource, outcome, correlation and detail. Appends for a tenant are
serialized with a transaction-scoped advisory lock. UPDATE and DELETE are blocked by a
trigger and by privileges. Platform-level events (no tenant) are recorded unchained.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from typing import Any

from veritrace_math import jcs

from .errors import VeritraceError

GENESIS = bytes(32)


def _entry(seq: int, tenant_id: Any, occurred_at: dt.datetime, principal_id: Any, action: str,
           resource_type: str | None, resource_id: str | None, outcome: str, correlation_id: str,
           detail: dict) -> bytes:
    return jcs.canonicalize_value({
        "seq": seq, "tenant_id": str(tenant_id) if tenant_id else None,
        "occurred_at": occurred_at.isoformat(), "principal_id": str(principal_id) if principal_id else None,
        "action": action, "resource_type": resource_type, "resource_id": resource_id, "outcome": outcome,
        "correlation_id": correlation_id, "detail": detail,
    })


class AuditIsolationError(VeritraceError):
    """PRB-CL-29: the chain head must be read after the append lock, which a REPEATABLE READ snapshot cannot do."""
    code = "AUDIT_ISOLATION"


def append(t, *, tenant_id, principal_id, action: str, resource_type: str | None, resource_id: str | None,
           outcome: str, correlation_id: str, detail: dict | None = None, purpose: str | None = None,
           policy_version: str | None = None) -> None:
    detail = dict(detail or {})
    if purpose is not None:
        detail["purpose"] = purpose
    if policy_version is not None:
        detail["policy_version"] = policy_version
    occurred_at = dt.datetime.now(dt.timezone.utc)
    if tenant_id is None:
        seq, prev = 0, GENESIS
    else:
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('audit:' || $1::text, 0))", str(tenant_id))
        # PRB-CL-29: in a REPEATABLE READ (or SERIALIZABLE) transaction this read uses the snapshot taken before
        # the lock, misses heads committed meanwhile and collides on (tenant_id, seq). Refuse deterministically.
        last = t.one("SELECT current_setting('transaction_isolation') AS isolation, l.seq, l.entry_hash "
                     "FROM (SELECT 1) AS one LEFT JOIN LATERAL (SELECT seq, entry_hash FROM vt.audit "
                     "WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1) AS l ON true", tenant_id)
        if last["isolation"] != "read committed":
            raise AuditIsolationError(detail={"reason": "AUDIT_APPEND_REQUIRES_READ_COMMITTED",
                                              "isolation": last["isolation"]})
        seq, prev = (last["seq"] + 1, last["entry_hash"]) if last["seq"] is not None else (1, GENESIS)
    body = _entry(seq, tenant_id, occurred_at, principal_id, action, resource_type, resource_id, outcome,
                  correlation_id, detail)
    entry_hash = hashlib.sha256(prev + body).digest()
    t.run("INSERT INTO vt.audit (tenant_id, seq, occurred_at, principal_id, action, resource_type, resource_id, "
          "outcome, correlation_id, detail, prev_hash, entry_hash) "
          "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
          tenant_id, seq, occurred_at, principal_id, action, resource_type, resource_id, outcome, correlation_id,
          detail, prev, entry_hash)


def verify_chain(t, tenant_id) -> dict:
    """Recompute the tenant's audit chain; returns the first broken sequence if any."""
    rows = t.q("SELECT * FROM vt.audit WHERE tenant_id = $1 ORDER BY seq", tenant_id)
    prev = GENESIS
    for i, r in enumerate(rows, start=1):
        body = _entry(r["seq"], r["tenant_id"], r["occurred_at"], r["principal_id"], r["action"], r["resource_type"],
                      r["resource_id"], r["outcome"], r["correlation_id"], r["detail"])
        if r["seq"] != i or r["prev_hash"] != prev or hashlib.sha256(prev + body).digest() != r["entry_hash"]:
            return {"valid": False, "entries": len(rows), "first_invalid_seq": r["seq"]}
        prev = r["entry_hash"]
    return {"valid": True, "entries": len(rows), "head": prev.hex()}
