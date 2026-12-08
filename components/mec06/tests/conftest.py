"""MEC06 fixtures: reuse the product's real-PostgreSQL and TEST DOUBLE fixtures without copying or editing them.

The product conftest is loaded under a private module name (same approach as F04). ``VT_PRODUCT_ROOT``
selects the product tree under test: the published MEC05 tree (default) or an isolated copy with the MEC06
integration patches applied. The candidate schema C01 is applied once to the disposable test database after
product migrations 0001-0006, as the owner role, outside the product migration ledger.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import types
import uuid
from pathlib import Path

import pytest

MEC06 = Path(__file__).resolve().parents[1]
REPO = MEC06.parents[1]
PRODUCT = Path(os.environ.get("VT_PRODUCT_ROOT", REPO / "product")).resolve()
sys.path.insert(0, os.environ.get("VT_MEC06_SRC", str(MEC06 / "src")))

_spec = importlib.util.spec_from_file_location("vt_product_conftest", PRODUCT / "tests" / "conftest.py")
_pc = importlib.util.module_from_spec(_spec)
sys.modules["vt_product_conftest"] = _pc
_spec.loader.exec_module(_pc)  # inserts PRODUCT/src and PRODUCT/lab on sys.path

lab_env, double = _pc.lab_env, _pc.double
make_settings, drain, TEST_DB, trust_doc = _pc.make_settings, _pc.drain, _pc.TEST_DB, _pc.trust_doc
C01 = MEC06 / "sql" / "MEC06_C01_collectors_vault.sql"
EXTRA = [("collector-02", ["ACT-COLLECTOR"], "SERVICE"), ("analyst", ["ACT-ANALYST"], "HUMAN"),
         ("socmgr", ["ACT-SOC-MANAGER"], "HUMAN"), ("orgadmin-2", ["ACT-ORG-ADMIN"], "HUMAN"), ("human-collector", ["ACT-COLLECTOR"], "HUMAN"),
         ("collector-admin", ["ACT-COLLECTOR", "ACT-ORG-ADMIN"], "SERVICE")]


@pytest.fixture(scope="session")
def mec06_env(lab_env):
    from veritrace import cli
    owner = lab_env["owner"]
    integrated = owner.execute("SELECT to_regclass('vt.collector_enrollment') IS NOT NULL AS e").one()["e"]
    if not integrated:
        owner.execute("BEGIN")
        owner.execute_script(C01.read_text())
        owner.execute("COMMIT")
    for slug in ("t-alpha", "t-bravo"):
        tid = lab_env["creds"][slug]["tenant_id"]
        for user, roles, kind in EXTRA:
            lab_env["creds"][slug][user] = cli.create_principal(owner, tid, user, user, roles,
                                                                f"pw-{slug}-{user}-0123456789", kind)
    return lab_env


@pytest.fixture(scope="session")
def svc(mec06_env, double):
    from veritrace.api import Services
    s = Services(make_settings(mec06_env, double, max_evidence_bytes=1 << 20))
    yield s
    s.db.close()


@pytest.fixture(scope="session")
def mec(svc, mec06_env):
    from vt_mec06.collectors import CollectorService
    from vt_mec06.context import AssetService
    from vt_mec06.vault import VaultService
    return types.SimpleNamespace(
        collectors=CollectorService(svc.db, svc.evidence, svc.store, product_max_bytes=svc.settings.max_evidence_bytes),
        assets=AssetService(svc.db), vault=VaultService(svc.db, mec06_env["data"]))


@pytest.fixture(scope="session")
def who(svc, mec06_env):
    """Real product Principals obtained through the product login (cached per tenant and user)."""
    cache = {}

    def get(user: str, slug: str = "t-alpha"):
        if (slug, user) not in cache:
            _tok, p = svc.identity.login(slug, user, f"pw-{slug}-{user}-0123456789", correlation_id="mec06-login")
            cache[(slug, user)] = p
        return cache[(slug, user)]
    return get


def worker(tenant_id):
    """ACT-WORKER service context (same marker the product worker uses)."""
    return types.SimpleNamespace(tenant_id=str(tenant_id), principal_id="00000000-0000-0000-0000-000000000000",
                                 roles=("ACT-WORKER",))


def cid(prefix="t") -> str:
    return f"{prefix}{uuid.uuid4().hex[:20]}"


@pytest.fixture()
def stream(mec, who):
    """A fresh source + stream with an ACTIVE CONTIGUOUS profile and an ACTIVE enrolled collector."""
    return make_stream(mec, who)


def make_stream(mec, who, *, slug="t-alpha", semantics="CONTIGUOUS", heartbeat="DECLARED_INTERVAL",
                max_payload=1 << 16, collector_user="collector-01", initial_sequence=0):
    from vt_mec06 import envelope as E
    cust, admin, col = who("custodian", slug), who("orgadmin", slug), who(collector_user, slug)
    src = "src." + uuid.uuid4().hex[:12]
    st = "st." + uuid.uuid4().hex[:8]
    mec.collectors.register_source(cust, source_id=src, display_label="synthetic fixture source", correlation_id=cid())
    prof = mec.collectors.propose_profile(cust, source_id=src, stream_id=st, sequence_semantics=semantics,
                                          heartbeat_mode=heartbeat, clock_policy="SOURCE_CLAIMED_UNVERIFIED",
                                          max_payload_bytes=max_payload, initial_sequence=initial_sequence,
                                          heartbeat_interval_seconds=60 if heartbeat != "NONE" else None,
                                          correlation_id=cid())
    mec.collectors.approve_profile(admin, source_id=src, stream_id=st, profile_version=prof["profile_version"],
                                   correlation_id=cid())
    key = E.LabCollectorKey()
    enr = mec.collectors.request_enrollment(cust, collector_principal_id=col.principal_id, source_id=src, stream_id=st,
                                            public_key=key.public_key, correlation_id=cid())
    mec.collectors.decide_enrollment(admin, collector_id=enr["collector_id"], enrollment_version=1, approve=True,
                                     correlation_id=cid())
    return types.SimpleNamespace(source_id=src, stream_id=st, key=key, collector_id=enr["collector_id"],
                                 enrollment_version=1, profile_version=prof["profile_version"], principal=col,
                                 tenant_id=str(col.tenant_id), slug=slug, custodian=cust, admin=admin)


def envelope_for(s, *, kind="DATA", data: bytes = b"", sequence=None, acquisition_id=None, epoch_no=1,
                 media_type="application/octet-stream", restart=None, key=None, **over):
    import hashlib
    from vt_mec06 import envelope as E
    fields = dict(kind=kind, tenant_id=s.tenant_id, collector_id=s.collector_id,
                  enrollment_version=s.enrollment_version, source_id=s.source_id, stream_id=s.stream_id,
                  profile_version=s.profile_version, epoch_no=epoch_no, sequence=sequence,
                  acquisition_id=acquisition_id or ("acq." + uuid.uuid4().hex[:24]),
                  payload={"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "media_type": media_type}
                  if kind == "DATA" else None,
                  clocks={"acquired_at_claimed": "2026-12-08T10:00:00+00:00", "emitted_at_claimed": None})
    if restart is not None:
        fields["restart"] = restart
    fields.update(over)
    env = E.build(**fields)
    return E.sign(env, key or s.key)


def submit(mec, s, data: bytes = b"", **kw):
    canonical, sig = envelope_for(s, data=data, **kw)
    return mec.collectors.submit(s.principal, canonical=canonical, signature=sig, payload=[data] if data else None,
                                 correlation_id=cid("sub"))
