"""MEC05 corrections to two pre-existing findings, verified on real PostgreSQL.

1. Producer key state (MEC04.01 open finding): a laboratory signing key must be registered ACTIVE with the same
   purpose and public key in vt.keyref before sealing or package signing.
2. SC-19 "self-approval denied and logged": the package self-approval denial was written inside the refused
   transaction and rolled back with it; it is now committed separately.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from conftest import drain
from test_workflow_services import ingest, login
from veritrace.errors import Forbidden, StateNotReady


def _unregistered_services(lab_env, double, tmp_path):
    """Services whose laboratory keys were generated elsewhere and never registered in vt.keyref
    (vt.keyref admits inserts only; a registered key's state cannot be changed through the database)."""
    from conftest import make_settings
    from veritrace.api import Services
    from veritrace.keys import init_keys
    import shutil
    d = tmp_path / "data"
    d.mkdir()
    for sub in ("objects", "staging", "packages"):  # same vault content, different (unregistered) keys
        (d / sub).symlink_to(Path(lab_env["data"]) / sub)
    init_keys(d)
    return Services(make_settings(lab_env, double, data_dir=d))


class _Row:
    def __init__(self, row):
        self.row = row

    def one(self, *_a):
        return self.row


@pytest.mark.parametrize("state,purpose,same_key,ok", [("ACTIVE", "MANIFEST", True, True),
                                                       ("RETIRED", "MANIFEST", True, False),
                                                       ("REVOKED", "MANIFEST", True, False),
                                                       ("ACTIVE", "PACKAGE", True, False),
                                                       ("ACTIVE", "MANIFEST", False, False)])
def test_require_registered_decision(lab_env, state, purpose, same_key, ok):
    from veritrace.keys import Keyring, KeyNotProvisioned
    kr = Keyring(lab_env["data"])
    pk = kr.get("MANIFEST").public_key if same_key else bytes(32)
    t = _Row({"state": state, "purpose": purpose, "public_key": pk})
    if ok:
        kr.require_registered(t, "MANIFEST")
    else:
        with pytest.raises(KeyNotProvisioned):
            kr.require_registered(t, "MANIFEST")
    with pytest.raises(KeyNotProvisioned):
        kr.require_registered(_Row(None), "MANIFEST")


def test_sealing_waits_for_a_registered_active_key(lab_env, double, services, tmp_path):
    s2 = _unregistered_services(lab_env, double, tmp_path)
    try:
        p = login(s2, "t-alpha", "forensic")
        r = ingest(services, p, f"key state {uuid.uuid4()}".encode())
        drain(s2)
        assert s2.evidence.detail(p.tenant_id, r["evidence_id"])["state"] == "DURABLE"  # deferred, not signed
    finally:
        s2.db.close()
    drain(services)  # the registered keyring seals the same item
    import time
    for _ in range(20):
        if services.evidence.detail(p.tenant_id, r["evidence_id"])["state"] != "DURABLE":
            break
        time.sleep(0.3)
        drain(services)
    assert services.evidence.detail(p.tenant_id, r["evidence_id"])["state"] in ("SEALED", "PUBLISHED")


def test_package_signing_requires_a_registered_active_key(lab_env, double, services, tmp_path):
    f = login(services, "t-alpha", "forensic")
    r = ingest(services, f, f"package key {uuid.uuid4()}".encode())
    drain(services)
    s2 = _unregistered_services(lab_env, double, tmp_path)
    try:
        with pytest.raises(StateNotReady):
            s2.packages.create(login(s2, "t-alpha", "custodian"), r["evidence_id"], correlation_id="t")
    finally:
        s2.db.close()
    assert services.packages.create(login(services, "t-alpha", "custodian"), r["evidence_id"],
                                    correlation_id="t")["state"] == "APPROVAL_PENDING"


def test_package_self_approval_denial_is_durably_audited(lab_env, services):
    s = services
    f = login(s, "t-alpha", "forensic")
    r = ingest(s, f, f"sod {uuid.uuid4()}".encode())
    drain(s)
    c = login(s, "t-alpha", "custodian")
    pkg = s.packages.create(c, r["evidence_id"], correlation_id="t")
    with pytest.raises(Forbidden):
        s.packages.approve(c, pkg["package_id"], correlation_id="sod-pkg")
    with s.db.tenant_tx(c.tenant_id) as t:
        rows = t.q("SELECT outcome, detail FROM vt.audit WHERE action = 'package.approve' AND resource_id = $1",
                   pkg["package_id"])
        assert t.one("SELECT state FROM vt.package WHERE package_id = $1", pkg["package_id"])["state"] == \
            "APPROVAL_PENDING"
    assert [(x["outcome"], x["detail"]["reason"]) for x in rows] == [("DENIED", "SELF_APPROVAL")]
