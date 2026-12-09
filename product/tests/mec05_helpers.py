"""Shared helpers for the MEC05 (P19-P21) tests. Real PostgreSQL; synthetic evidence only."""

from __future__ import annotations

import uuid

from conftest import drain
from test_workflow_services import ingest, login

REASON = "synthetic laboratory custody action for MEC05 tests"


def evidence(services, tenant="t-alpha", data: bytes | None = None, media="text/plain", acquired_at=None):
    from veritrace.evidence import IntakeRequest
    p = login(services, tenant, "forensic")
    w = services.store.writer(1 << 22)
    w.write(data if data is not None else f"MEC05 synthetic evidence {uuid.uuid4()}\n".encode())
    staged = w.finish()
    req = IntakeRequest("lab-host", f"k-{uuid.uuid4().hex[:12]}", media, None, acquired_at)
    r = services.evidence.accept(p, req, staged, correlation_id="test")
    drain(services)
    return r["evidence_id"]


def examination(services, tenant="t-alpha", user="forensic", evidence_ids=(), running=True):
    f = login(services, tenant, user)
    ex = services.forensics.create(f, title="Examination", purpose="MEC05 test examination",
                                   idempotency_key=f"x-{uuid.uuid4().hex}", correlation_id="t")
    xid = ex["examination_id"]
    for e in evidence_ids:
        services.forensics.add_evidence(f, xid, evidence_id=e, correlation_id="t")
    if running:
        services.forensics.transition(f, xid, to_status="RUNNING", expected_revision=1, reason=None, correlation_id="t")
    return f, xid


def established(services, eid, tenant="t-alpha"):
    """ESTABLISH by custodian, approved by custodian-2, recorded by custodian. Returns the action id."""
    c1, c2 = login(services, tenant, "custodian"), login(services, tenant, "custodian-2")
    a = services.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                                 idempotency_key=f"c-{uuid.uuid4().hex}", correlation_id="t")
    services.custody.decide(c2, a["action_id"], decision="APPROVED", reason="independent approval", valid_until=None,
                            correlation_id="t")
    services.custody.record(c1, a["action_id"], correlation_id="t")
    return a["action_id"]


def approved(services, holder, eid, kind, pred, tenant="t-alpha", **kw):
    c2 = login(services, tenant, "custodian-2")
    a = services.custody.propose(holder, eid, kind=kind, expected_predecessor_id=pred, reason=REASON,
                                 idempotency_key=f"c-{uuid.uuid4().hex}", correlation_id="t", **kw)
    services.custody.decide(c2, a["action_id"], decision="APPROVED", reason="independent approval",
                            valid_until=None, correlation_id="t")
    return a["action_id"]


def audit_rows(services, tenant_id, action, resource_id=None):
    with services.db.tenant_tx(tenant_id) as t:
        return t.q("SELECT action, outcome, detail, principal_id FROM vt.audit WHERE action = $1 "
                   "AND ($2::text IS NULL OR resource_id = $2) ORDER BY seq", action, resource_id)


def stored_path(services, tenant_id, evidence_id):
    with services.db.tenant_tx(tenant_id) as t:
        ref = t.one("SELECT storage_ref FROM vt.evidence WHERE evidence_id = $1", evidence_id)["storage_ref"]
    return services.store.resolve(ref, tenant_id)


def stored_plaintext(root, path, *, bound_to=None) -> bytes:
    """Plaintext of a vault object read directly from disk: decrypts a laboratory-encrypted object (SC-06),
    returns legacy plaintext as is. ``bound_to`` is the path the object was written for (default ``path``)."""
    from pathlib import Path

    from vt_mec06 import vault_crypt
    root, path = Path(root), Path(path)
    parts = Path(bound_to or path).relative_to(root).parts
    reader, _ = vault_crypt.open_plain(open(path, "rb"), parts)
    try:
        return reader.read()
    finally:
        reader.close()
