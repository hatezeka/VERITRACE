"""Asset and organization context: canonical identity, alias history, as-of resolution, attribution."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from conftest import cid, submit
from veritrace.errors import BadRequest, Conflict, Forbidden, NotVisible
from vt_mec06 import assets as A

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 1, 1, tzinfo=UTC)
T1 = dt.datetime(2026, 6, 1, tzinfo=UTC)
T2 = dt.datetime(2026, 9, 1, tzinfo=UTC)


@pytest.mark.parametrize("kind, raw, norm", [
    ("HOSTNAME", "WS-01.", "ws-01"), ("FQDN", "Host.Example.TEST", "host.example.test"),
    ("IPV4", "10.0.0.7", "10.0.0.7"), ("IPV6", "2001:DB8:0:0::1", "2001:db8::1"),
    ("MAC", "AA-BB-CC-00-11-22", "aa:bb:cc:00:11:22"), ("SERIAL", "sn123", "SN123"),
])
def test_alias_normalization(kind, raw, norm):
    assert A.normalize_alias(kind, raw) == norm


@pytest.mark.parametrize("kind, raw", [("IPV4", "::1"), ("IPV6", "10.0.0.1"), ("HOSTNAME", "bad host"),
                                       ("FQDN", "single"), ("MAC", "zz:zz"), ("LABEL", "a‮b"),
                                       ("LABEL", "x" * 300), ("NOPE", "x"), ("HOSTNAME", "")])
def test_alias_rejections(kind, raw):
    with pytest.raises(A.AliasError):
        A.normalize_alias(kind, raw)


def asset(mec, who, slug="t-alpha", label="workstation"):
    return mec.assets.register_asset(who("orgadmin", slug), asset_type="HOST", display_label=label,
                                     owner_ref="it-ops", request_key="rk." + uuid.uuid4().hex, correlation_id=cid())


def test_register_idempotent_versioned_and_permissioned(mec, who):
    admin = who("orgadmin")
    rk = "rk." + uuid.uuid4().hex
    a = mec.assets.register_asset(admin, asset_type="HOST", display_label="ws", owner_ref="it", request_key=rk,
                                  correlation_id=cid())
    assert mec.assets.register_asset(admin, asset_type="HOST", display_label="ws", owner_ref="it", request_key=rk,
                                     correlation_id=cid())["replayed"] is True
    with pytest.raises(Conflict):
        mec.assets.register_asset(admin, asset_type="HOST", display_label="other", owner_ref="it", request_key=rk,
                                  correlation_id=cid())
    v2 = mec.assets.revise_asset(admin, asset_id=a["asset_id"], expected_version=1, owner_ref="secops",
                                 request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    assert v2["version"] == 2
    with pytest.raises(Conflict):                  # stale expected version
        mec.assets.revise_asset(admin, asset_id=a["asset_id"], expected_version=1, owner_ref="x",
                                request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    with pytest.raises(Forbidden):                 # analyst has CAP-04-01 read, not manage
        mec.assets.register_asset(who("analyst"), asset_type="HOST", display_label="x", owner_ref="x",
                                  request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    with pytest.raises(NotVisible):                # cross-tenant revision
        mec.assets.revise_asset(who("orgadmin", "t-bravo"), asset_id=a["asset_id"], expected_version=2,
                                owner_ref="x", request_key="rk." + uuid.uuid4().hex, correlation_id=cid())


def test_alias_history_overlap_dispute_and_as_of(mec, who):
    admin, analyst = who("orgadmin"), who("analyst")
    host = "h" + uuid.uuid4().hex[:10]
    a, b = asset(mec, who), asset(mec, who)
    mec.assets.add_alias(admin, asset_id=a["asset_id"], kind="HOSTNAME", value=host, valid_from=T0, valid_to=T1,
                         request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    mec.assets.add_alias(admin, asset_id=b["asset_id"], kind="HOSTNAME", value=host.upper(), valid_from=T1,
                         valid_to=None, request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    r0 = mec.assets.resolve(analyst, kind="HOSTNAME", value=host, at=T0 + dt.timedelta(days=3), correlation_id=cid())
    r1 = mec.assets.resolve(analyst, kind="HOSTNAME", value=host, at=T2, correlation_id=cid())
    assert (r0["status"], r0["asset_id"]) == ("RESOLVED", a["asset_id"])
    assert (r1["status"], r1["asset_id"]) == ("RESOLVED", b["asset_id"])
    recorded_before_dispute = dt.datetime.now(UTC)
    # a third asset claims the same hostname over an overlapping interval: recorded DISPUTED, 409, no merge
    c = asset(mec, who)
    with pytest.raises(Conflict) as ei:
        mec.assets.add_alias(admin, asset_id=c["asset_id"], kind="HOSTNAME", value=host,
                             valid_from=T2 - dt.timedelta(days=1), valid_to=None,
                             request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    assert ei.value.detail["status"] == "DISPUTED"
    assert [x["asset_id"] for x in ei.value.detail["competing"]] == [b["asset_id"]]
    r2 = mec.assets.resolve(analyst, kind="HOSTNAME", value=host, at=T2, correlation_id=cid())
    assert r2["status"] == "CONFLICTING" and r2["asset_id"] is None
    assert {x["asset_id"] for x in r2["candidates"]} == {b["asset_id"], c["asset_id"]}
    # history is reproducible: as recorded before the dispute, the answer is unchanged
    r3 = mec.assets.resolve(analyst, kind="HOSTNAME", value=host, at=T2, known_at=recorded_before_dispute,
                            correlation_id=cid())
    assert (r3["status"], r3["asset_id"]) == ("RESOLVED", b["asset_id"])
    assert mec.assets.resolve(analyst, kind="HOSTNAME", value="unknown-" + host, at=T2,
                              correlation_id=cid())["status"] == "UNRESOLVED"
    with pytest.raises(BadRequest):
        mec.assets.resolve(analyst, kind="HOSTNAME", value=host, at=T2.replace(tzinfo=None), correlation_id=cid())


def test_resolution_is_tenant_scoped_and_permissioned(mec, who):
    admin = who("orgadmin")
    a = asset(mec, who)
    ip = f"10.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}.9"
    mec.assets.add_alias(admin, asset_id=a["asset_id"], kind="IPV4", value=ip, valid_from=T0, valid_to=None,
                         request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    assert mec.assets.resolve(who("analyst", "t-bravo"), kind="IPV4", value=ip, at=T2,
                              correlation_id=cid())["status"] == "UNRESOLVED"
    with pytest.raises(Forbidden):                 # collector may read assets (CAP-04-01) but not resolve (CAP-04-02)
        mec.assets.resolve(who("collector-01"), kind="IPV4", value=ip, at=T2, correlation_id=cid())
    with pytest.raises(NotVisible):                # alias on a foreign tenant's asset id
        mec.assets.add_alias(who("orgadmin", "t-bravo"), asset_id=a["asset_id"], kind="IPV4", value=ip,
                             valid_from=T0, valid_to=None, request_key="rk." + uuid.uuid4().hex,
                             correlation_id=cid())


def test_retire_alias_keeps_history(mec, who):
    admin, analyst = who("orgadmin"), who("analyst")
    a = asset(mec, who)
    sn = "SN" + uuid.uuid4().hex[:8].upper()
    al = mec.assets.add_alias(admin, asset_id=a["asset_id"], kind="SERIAL", value=sn, valid_from=T0, valid_to=None,
                              request_key="rk." + uuid.uuid4().hex, correlation_id=cid())
    before = dt.datetime.now(UTC)
    mec.assets.retire_alias(admin, alias_id=al["alias_id"], request_key="rk." + uuid.uuid4().hex,
                            correlation_id=cid())
    assert mec.assets.resolve(analyst, kind="SERIAL", value=sn, at=T2, correlation_id=cid())["status"] == "UNRESOLVED"
    assert mec.assets.resolve(analyst, kind="SERIAL", value=sn, at=T2, known_at=before,
                              correlation_id=cid())["status"] == "RESOLVED"


def test_source_attribution_is_context_not_proof(mec, who, stream):
    admin = who("orgadmin")
    a = asset(mec, who)
    mec.assets.attribute_source(admin, source_id=stream.source_id, asset_id=a["asset_id"], asset_version=1,
                                valid_from=T0, valid_to=None, basis="DECLARED_BY_ADMIN", basis_ref=None,
                                correlation_id=cid())
    r = submit(mec, stream, b"attributed", sequence=0)
    from vt_mec06.context import AssetService
    prov = mec.collectors.provenance(stream.custodian, r["evidence_id"], attribution_resolver=AssetService.attribution_at)
    assert prov["asset_attribution"]["status"] == "ATTRIBUTED"
    assert prov["asset_attribution"]["asset_id"] == a["asset_id"]
    assert "not proof of origin" in prov["asset_attribution"]["note"]
    b = asset(mec, who)
    mec.assets.attribute_source(admin, source_id=stream.source_id, asset_id=b["asset_id"], asset_version=1,
                                valid_from=T0, valid_to=None, basis="DECLARED_BY_ADMIN", basis_ref=None,
                                correlation_id=cid())
    prov = mec.collectors.provenance(stream.custodian, r["evidence_id"], attribution_resolver=AssetService.attribution_at)
    assert prov["asset_attribution"]["status"] == "CONFLICTING"
    with pytest.raises(NotVisible):
        mec.assets.attribute_source(admin, source_id="src.does-not-exist", asset_id=a["asset_id"], asset_version=1,
                                    valid_from=T0, valid_to=None, basis="DECLARED_BY_ADMIN", basis_ref=None,
                                    correlation_id=cid())
