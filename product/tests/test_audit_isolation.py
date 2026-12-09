"""Audit appends must not run inside a REPEATABLE READ transaction (PRB-CL-29).

``veritrace.audit.append`` serializes writers with an advisory lock and then reads the tenant's last sequence. In a
REPEATABLE READ transaction that read uses the snapshot taken before the lock, so a sequence committed meanwhile is
invisible and the append collides (unique violation -> HTTP 500). F05-style concurrency made several read routes
fail intermittently (observed 1 in 6 on the event list while the SOC worker was writing audit records).
"""

from __future__ import annotations

import pytest

from test_workflow_services import login
from veritrace import audit


def _append(t, tenant, principal, action):
    audit.append(t, tenant_id=tenant, principal_id=principal, action=action, resource_type="test",
                 resource_id="*", outcome="SUCCESS", correlation_id="prb-cl-29")


def test_prb_cl_29_audit_append_inside_a_repeatable_read_snapshot_is_refused_deterministically(services):
    p = login(services, "t-alpha", "auditor")
    with services.db.tenant_tx(p.tenant_id, isolation="REPEATABLE READ") as reader:
        reader.one("SELECT 1 AS x FROM vt.audit LIMIT 1")              # the snapshot is now fixed
        with services.db.tenant_tx(p.tenant_id) as writer:              # a concurrent writer commits a sequence
            _append(writer, p.tenant_id, p.principal_id, "prb-cl-29.concurrent")
        with pytest.raises(audit.AuditIsolationError):
            _append(reader, p.tenant_id, p.principal_id, "prb-cl-29.stale")


def test_prb_cl_29_read_committed_append_after_a_concurrent_writer_chains_correctly(services):
    p = login(services, "t-alpha", "auditor")
    with services.db.tenant_tx(p.tenant_id) as a:
        a.one("SELECT 1 AS x FROM vt.audit LIMIT 1")
        with services.db.tenant_tx(p.tenant_id) as b:
            _append(b, p.tenant_id, p.principal_id, "prb-cl-29.first")
        _append(a, p.tenant_id, p.principal_id, "prb-cl-29.second")
    with services.db.tenant_tx(p.tenant_id) as t:
        assert audit.verify_chain(t, p.tenant_id)["valid"] is True
