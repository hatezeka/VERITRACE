"""Audit sinks with the exact ENT-AUDIT entry and hash formula of ``veritrace.audit``.

``MemoryAudit`` reproduces ``entry_hash = SHA-256(prev_hash || JCS(entry))`` per tenant using the product's
own ``veritrace.audit._entry`` encoder, so a record produced here verifies under the same algorithm.
``ProductAudit`` forwards to ``veritrace.audit.append`` inside a caller transaction (Master Engineering
wiring). Denials are audited too, as in MEC05.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import threading
from dataclasses import dataclass
from typing import Any, Protocol

from veritrace import audit as product_audit

GENESIS = product_audit.GENESIS


class AuditSink(Protocol):
    def append(self, *, tenant_id: str, principal_id: str | None, action: str, resource_type: str | None,
               resource_id: str | None, outcome: str, correlation_id: str, detail: dict | None = None) -> None: ...


@dataclass(frozen=True)
class AuditRecord:
    tenant_id: str
    seq: int
    occurred_at: dt.datetime
    principal_id: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    outcome: str
    correlation_id: str
    detail: dict
    prev_hash: bytes
    entry_hash: bytes


class MemoryAudit:
    def __init__(self, clock=None) -> None:
        self._lock = threading.Lock()
        self._chains: dict[str, list[AuditRecord]] = {}
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def append(self, *, tenant_id, principal_id, action, resource_type, resource_id, outcome, correlation_id,
               detail=None) -> None:
        detail = dict(detail or {})
        with self._lock:
            chain = self._chains.setdefault(str(tenant_id), [])
            seq = len(chain) + 1
            prev = chain[-1].entry_hash if chain else GENESIS
            at = self._clock()
            body = product_audit._entry(seq, tenant_id, at, principal_id, action, resource_type, resource_id,
                                        outcome, correlation_id, detail)
            chain.append(AuditRecord(str(tenant_id), seq, at, principal_id, action, resource_type, resource_id,
                                     outcome, correlation_id, detail, prev, hashlib.sha256(prev + body).digest()))

    def records(self, tenant_id: str) -> list[AuditRecord]:
        with self._lock:
            return list(self._chains.get(str(tenant_id), []))

    def verify(self, tenant_id: str) -> dict:
        prev = GENESIS
        rows = self.records(tenant_id)
        for i, r in enumerate(rows, start=1):
            body = product_audit._entry(r.seq, r.tenant_id, r.occurred_at, r.principal_id, r.action,
                                        r.resource_type, r.resource_id, r.outcome, r.correlation_id, r.detail)
            if r.seq != i or r.prev_hash != prev or hashlib.sha256(prev + body).digest() != r.entry_hash:
                return {"valid": False, "entries": len(rows), "first_invalid_seq": r.seq}
            prev = r.entry_hash
        return {"valid": True, "entries": len(rows), "head": prev.hex()}


class ProductAudit:
    """Forwarder for the integrated product: ``veritrace.audit.append`` in the caller's transaction."""

    def __init__(self, transaction: Any) -> None:
        self.t = transaction

    def append(self, *, tenant_id, principal_id, action, resource_type, resource_id, outcome, correlation_id,
               detail=None) -> None:
        product_audit.append(self.t, tenant_id=tenant_id, principal_id=principal_id, action=action,
                             resource_type=resource_type, resource_id=resource_id, outcome=outcome,
                             correlation_id=correlation_id, detail=detail)
