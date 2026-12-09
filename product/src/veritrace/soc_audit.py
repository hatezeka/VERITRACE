"""Translate domain outcomes into the existing audit taxonomy without losing evidence."""

from veritrace_soc.audit import ProductAudit


AUDIT_OUTCOMES = frozenset(("SUCCESS", "DENIED", "FAILED", "NOT_FOUND", "CONFLICT", "PENDING"))
DOMAIN_OUTCOMES = {
    "ACCEPTED": "SUCCESS", "NEW_REVISION": "SUCCESS", "DUPLICATE": "SUCCESS",
    "AUTHENTICATED": "SUCCESS", "UNAUTHENTICATED": "DENIED", "HELD": "PENDING",
    "IN_ORDER": "SUCCESS", "GAP_OPENED": "SUCCESS", "REORDERED": "SUCCESS", "DELAYED": "SUCCESS",
    "UNSEQUENCED": "SUCCESS", "DUPLICATED": "SUCCESS", "REJECTED": "DENIED", "UNAVAILABLE": "PENDING",
    "DRAFT": "SUCCESS", "QUARANTINED": "PENDING", "REFUSED": "DENIED", "CREATED": "SUCCESS",
    "DUPLICATE_DETECTION": "SUCCESS", "ATTACHED": "SUCCESS", "REOPEN_CANDIDATE": "PENDING",
}


class DeferredAudit:
    """PRB-CL-29: collect audit records produced inside a REPEATABLE READ read and append them afterwards in their
    own READ COMMITTED transaction (the pattern MEC05 provenance reads already use). Flush before responding."""

    def __init__(self):
        self.records = []

    def append(self, **record):
        self.records.append(record)

    def flush(self, db, tenant_id):
        if self.records:
            with db.tenant_tx(tenant_id) as t:
                sink = SocAudit(t)
                for record in self.records:
                    sink.append(**record)
            self.records = []


class SocAudit(ProductAudit):
    def append(self, *, outcome, detail=None, **record):
        if outcome in AUDIT_OUTCOMES:
            super().append(outcome=outcome, detail=detail, **record)
        else:
            super().append(outcome=DOMAIN_OUTCOMES.get(outcome, "FAILED"),
                           detail={**(detail or {}), "domain_outcome": outcome}, **record)
