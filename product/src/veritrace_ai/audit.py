"""Sanitized audit events for F02 operations (SC-11).

The product's hash-chained audit (``veritrace.audit.append``) requires a tenant database transaction,
which F02 does not own. Services therefore emit events to an ``AuditSink``; Master Engineering binds
``ProductAuditSink`` (or an equivalent outbox write) inside the job transaction. Events never contain
raw evidence text, prompts, model output text or credentials: only identifiers, digests, states and
reason codes.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

_ALLOWED_DETAIL_KEYS = frozenset({
    "jobId", "discipline", "operation", "capability", "state", "reasonCodes", "evidenceIds", "resultDigest",
    "modelId", "modelVersion", "runtime", "decision", "reviewer", "findingCount", "withheldCount",
    "inputDigest", "policyVersion", "denied", "grantVersion",
})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AuditSink(Protocol):
    def emit(self, *, tenant_id: str, principal_id: str, action: str, outcome: str, detail: dict) -> None: ...


def sanitize(detail: dict[str, Any]) -> dict[str, Any]:
    """Keep only allow-listed keys with scalar/identifier values (no free text from evidence or models)."""
    out: dict[str, Any] = {}
    for k, v in detail.items():
        if k not in _ALLOWED_DETAIL_KEYS:
            continue
        if isinstance(v, (bool, int)) or v is None:
            out[k] = v
        elif isinstance(v, str) and len(v) <= 160 and "\n" not in v:
            out[k] = v
        elif isinstance(v, (list, tuple)) and all(isinstance(x, str) and len(x) <= 160 for x in v):
            out[k] = list(v)[:200]
    return out


@dataclass
class MemoryAuditSink:
    """Test and laboratory sink. Not a durable audit record."""

    events: list[dict] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def emit(self, *, tenant_id: str, principal_id: str, action: str, outcome: str, detail: dict) -> None:
        with self._lock:
            self.events.append({"tenantId": tenant_id, "principalId": principal_id, "action": action,
                                "outcome": outcome, "detail": sanitize(detail)})


class ProductAuditSink:
    """Adapter onto ``veritrace.audit.append`` inside an open tenant transaction (integration target)."""

    def __init__(self, tx, correlation_id: str):
        self.tx, self.correlation_id = tx, correlation_id

    def emit(self, *, tenant_id: str, principal_id: str, action: str, outcome: str, detail: dict) -> None:
        from veritrace import audit  # imported lazily: requires the product database layer

        audit.append(self.tx, tenant_id=tenant_id, principal_id=principal_id, action=action,
                     resource_type="analysis_job", resource_id=detail.get("jobId"), outcome=outcome,
                     correlation_id=self.correlation_id, detail=sanitize(detail))
