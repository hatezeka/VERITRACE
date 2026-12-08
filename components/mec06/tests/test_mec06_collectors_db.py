"""Secure collectors and validated admission on real PostgreSQL (FORCE RLS) through the product intake/outbox.

Covers enrollment and separation of duties, credential reuse, revocation, authentication failures, tenant
isolation, malformed and mismatched payloads, duplicates, conflicts, sequence anomalies, epochs and restarts,
heartbeats, interrupted recording, concurrency and database guards."""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import uuid

import pytest

from conftest import cid, envelope_for, make_stream, submit, worker
from veritrace.db import pgwire
from veritrace.errors import BadRequest, Conflict, Forbidden, NotVisible, PayloadTooLarge, StateNotReady
from vt_mec06 import envelope as E
from vt_mec06.collectors import Rejected, Unauthorized, replay_key


def count(svc, tenant, sql, *a):
    with svc.db.tenant_tx(tenant) as t:
        return t.one(sql, *a)["n"]


# ------------------------------------------------------------------ enrollment
def test_enrollment_separation_of_duties_and_profile_staleness(mec, who):
    cust, admin, col = who("custodian"), who("orgadmin"), who("collector-01")
    src, st = "src." + uuid.uuid4().hex[:10], "st.sod"
    mec.collectors.register_source(cust, source_id=src, display_label="fixture", correlation_id=cid())
    prof = mec.collectors.propose_profile(cust, source_id=src, stream_id=st, sequence_semantics="CONTIGUOUS",
                                          heartbeat_mode="NONE", clock_policy="NONE", max_payload_bytes=1024,
                                          correlation_id=cid())
    with pytest.raises(Forbidden):                 # custodian cannot approve (matrix: CAP-05-01 approve)
        mec.collectors.approve_profile(cust, source_id=src, stream_id=st, profile_version=1, correlation_id=cid())
    with pytest.raises(StateNotReady):
        mec.collectors.request_enrollment(cust, collector_principal_id=col.principal_id, source_id=src, stream_id=st,
                                          public_key=E.LabCollectorKey().public_key, correlation_id=cid())
    mec.collectors.approve_profile(admin, source_id=src, stream_id=st, profile_version=prof["profile_version"],
                                   correlation_id=cid())
    with pytest.raises(BadRequest):                # not a SERVICE collector principal
        mec.collectors.request_enrollment(cust, collector_principal_id=who("human-collector").principal_id,
                                          source_id=src, stream_id=st, public_key=E.LabCollectorKey().public_key,
                                          correlation_id=cid())
    enr = mec.collectors.request_enrollment(admin, collector_principal_id=col.principal_id, source_id=src,
                                            stream_id=st, public_key=E.LabCollectorKey().public_key,
                                            correlation_id=cid())
    with pytest.raises(Forbidden):                 # requester cannot approve its own request
        mec.collectors.decide_enrollment(admin, collector_id=enr["collector_id"], enrollment_version=1, approve=True,
                                         correlation_id=cid())
    # a new profile version makes the pending enrollment stale: it stays inactive
    p2 = mec.collectors.propose_profile(cust, source_id=src, stream_id=st, sequence_semantics="MONOTONIC",
                                        heartbeat_mode="NONE", clock_policy="NONE", max_payload_bytes=1024,
                                        correlation_id=cid())
    mec.collectors.approve_profile(admin, source_id=src, stream_id=st, profile_version=p2["profile_version"],
                                   correlation_id=cid())
    with pytest.raises(StateNotReady):             # distinct approver, but the referenced profile is no longer ACTIVE
        mec.collectors.decide_enrollment(who("orgadmin-2"), collector_id=enr["collector_id"], enrollment_version=1,
                                         approve=True, correlation_id=cid())


def test_profile_rejects_unapproved_transport_and_bad_fields(mec, who, stream):
    from vt_mec06.policy import PolicyDecisionRequired
    cust = who("custodian")
    with pytest.raises(PolicyDecisionRequired):
        mec.collectors.propose_profile(cust, source_id=stream.source_id, stream_id="st.tls", transport="SYSLOG_TLS",
                                       sequence_semantics="CONTIGUOUS", heartbeat_mode="NONE", clock_policy="NONE",
                                       max_payload_bytes=10, correlation_id=cid())
    from veritrace.errors import BadRequest
    with pytest.raises(BadRequest):
        mec.collectors.propose_profile(cust, source_id=stream.source_id, stream_id="st.x",
                                       sequence_semantics="CONTIGUOUS", heartbeat_mode="DECLARED_INTERVAL",
                                       clock_policy="NONE", max_payload_bytes=10, correlation_id=cid())


def test_credential_never_reused_across_versions_or_tenants(mec, who, stream):
    other = make_stream(mec, who, slug="t-bravo")
    with pytest.raises(BadRequest):
        mec.collectors.request_enrollment(other.custodian, collector_principal_id=other.principal.principal_id,
                                          source_id=other.source_id, stream_id=other.stream_id,
                                          public_key=stream.key.public_key, correlation_id=cid())
    with pytest.raises(BadRequest):                # rotation must use a new key
        mec.collectors.request_enrollment(stream.custodian, collector_principal_id=stream.principal.principal_id,
                                          source_id=stream.source_id, stream_id=stream.stream_id,
                                          public_key=stream.key.public_key, collector_id=stream.collector_id,
                                          correlation_id=cid())


def test_rotation_supersedes_old_key(mec, who, stream):
    assert submit(mec, stream, b"before rotation", sequence=0)["disposition"] == "ADMIT"
    new_key = E.LabCollectorKey()
    r = mec.collectors.request_enrollment(stream.custodian, collector_principal_id=stream.principal.principal_id,
                                          source_id=stream.source_id, stream_id=stream.stream_id,
                                          public_key=new_key.public_key, collector_id=stream.collector_id,
                                          correlation_id=cid())
    assert r["enrollment_version"] == 2
    mec.collectors.decide_enrollment(stream.admin, collector_id=stream.collector_id, enrollment_version=2,
                                     approve=True, correlation_id=cid())
    with pytest.raises(Unauthorized):              # old version superseded
        submit(mec, stream, b"old key", sequence=1)
    stream.enrollment_version, stream.key = 2, new_key
    assert submit(mec, stream, b"new key", sequence=1)["classification"] == "NEXT"


def test_revocation_and_suspension_stop_submission(mec, stream):
    mec.collectors.revoke_enrollment(stream.admin, collector_id=stream.collector_id, enrollment_version=1,
                                     reason="key exposure drill", suspend=True, correlation_id=cid())
    with pytest.raises(Unauthorized):
        submit(mec, stream, b"x", sequence=0)
    mec.collectors.revoke_enrollment(stream.admin, collector_id=stream.collector_id, enrollment_version=1,
                                     reason="decommissioned", correlation_id=cid())
    with pytest.raises(Unauthorized):
        submit(mec, stream, b"x", sequence=0)
    with pytest.raises(StateNotReady):
        mec.collectors.revoke_enrollment(stream.admin, collector_id=stream.collector_id, enrollment_version=1,
                                         reason="again", correlation_id=cid())


# ------------------------------------------------------------------ authentication and tenant scope
def test_unauthorized_submissions(mec, who, stream, svc):
    can, sig = envelope_for(stream, data=b"d", sequence=0)
    with pytest.raises(Unauthorized):              # session principal is not the enrolled collector
        mec.collectors.submit(who("collector-02"), canonical=can, signature=sig, payload=[b"d"], correlation_id=cid())
    with pytest.raises(Unauthorized):              # wrong key
        mec.collectors.submit(stream.principal, canonical=can, signature=E.LabCollectorKey().sign(can),
                              payload=[b"d"], correlation_id=cid())
    with pytest.raises(Forbidden):                 # forensic examiner has no CAP-05-02 submit... and no enrollment
        try:
            mec.collectors.submit(who("forensic"), canonical=can, signature=sig, payload=[b"d"], correlation_id=cid())
        except Unauthorized:
            raise Forbidden()
    bravo = who("collector-01", "t-bravo")
    with pytest.raises(NotVisible):                # envelope names tenant alpha, session is bravo
        mec.collectors.submit(bravo, canonical=can, signature=sig, payload=[b"d"], correlation_id=cid())
    assert count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.collector_observation WHERE source_id=$1",
                 stream.source_id) == 0
    denied = count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.audit WHERE action='collector.submit' AND "
                                          "outcome='DENIED' AND correlation_id LIKE 't%'")
    assert denied >= 3


def test_scope_and_profile_version_binding(mec, stream):
    can, sig = envelope_for(stream, data=b"d", sequence=0, stream_id="st.other")
    with pytest.raises(Forbidden):
        mec.collectors.submit(stream.principal, canonical=can, signature=sig, payload=[b"d"], correlation_id=cid())
    can, sig = envelope_for(stream, data=b"d", sequence=0, profile_version=99)
    with pytest.raises(Rejected, match="PROFILE_VERSION_MISMATCH"):
        mec.collectors.submit(stream.principal, canonical=can, signature=sig, payload=[b"d"], correlation_id=cid())


# ------------------------------------------------------------------ payload validation and bounds
def test_payload_mismatch_and_bounds(mec, who, svc):
    s = make_stream(mec, who, max_payload=64)
    can, sig = envelope_for(s, data=b"signed bytes", sequence=0)
    with pytest.raises(Rejected, match="PAYLOAD_DIGEST_OR_SIZE_MISMATCH"):
        mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[b"other bytes!"],
                              correlation_id=cid())
    with pytest.raises(PayloadTooLarge):           # longer than signed: stopped while streaming
        mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[b"signed bytes", b"+extra"],
                              correlation_id=cid())
    big = b"z" * 65
    can, sig = envelope_for(s, data=big, sequence=0)
    with pytest.raises(PayloadTooLarge):           # profile bound
        mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[big], correlation_id=cid())
    assert count(svc, s.tenant_id, "SELECT count(*) AS n FROM vt.intake WHERE source_id=$1", s.source_id) == 0
    assert list(svc.store.staging.glob("*.part")) == []
    obs = count(svc, s.tenant_id, "SELECT count(*) AS n FROM vt.collector_observation WHERE source_id=$1 AND "
                                  "classification='PAYLOAD_MISMATCH'", s.source_id)
    assert obs == 1


def test_malformed_envelope_rejected_without_effect(mec, stream, svc):
    with pytest.raises(Rejected):
        mec.collectors.submit(stream.principal, canonical=b'{"tenant_id":', signature=b"\0" * 64, payload=None,
                              correlation_id=cid())
    bad = b'{"collector_id":"%s","enrollment_version":1,"tenant_id":"%s","x":1}' % (
        stream.collector_id.encode(), stream.tenant_id.encode())
    with pytest.raises(Rejected, match="FIELD_"):
        mec.collectors.submit(stream.principal, canonical=bad, signature=stream.key.sign(bad), payload=None,
                              correlation_id=cid())


# ------------------------------------------------------------------ admission, duplicates, conflicts
def test_admission_uses_product_intake_and_outbox(mec, stream, svc):
    r = submit(mec, stream, b"record-0", sequence=0)
    assert r["disposition"] == "ADMIT" and r["classification"] == "NEXT" and r["evidence_id"]
    with svc.db.tenant_tx(stream.tenant_id) as t:
        ev = t.one("SELECT * FROM vt.evidence WHERE evidence_id=$1", r["evidence_id"])
        work = t.one("SELECT kind, state FROM vt.work WHERE subject_id=$1", r["evidence_id"])
        intake = t.one("SELECT replay_key, state FROM vt.intake WHERE intake_id=$1", r["intake_id"])
    assert bytes(ev["raw_sha256"]) == hashlib.sha256(b"record-0").digest() and ev["source_id"] == stream.source_id
    assert work == {"kind": "SEAL_EVIDENCE", "state": "QUEUED"}
    assert intake["replay_key"] == replay_key(stream.tenant_id, stream.source_id, stream.stream_id, 1, "DATA", 0,
                                              "ignored")
    assert svc.store.read_verified(ev["storage_ref"], stream.tenant_id, ev["raw_sha256"]) == b"record-0"


def test_duplicate_returns_same_receipt_without_new_evidence(mec, stream, svc):
    a = submit(mec, stream, b"dup", sequence=0, acquisition_id="acq.dup0000001")
    b = submit(mec, stream, b"dup", sequence=0, acquisition_id="acq.dup0000001")
    c = submit(mec, stream, b"dup", sequence=0, acquisition_id="acq.dup0000002")     # same seq+digest, new label
    assert (b["disposition"], c["disposition"]) == ("DUPLICATE", "DUPLICATE")
    assert a["evidence_id"] == b["evidence_id"] == c["evidence_id"] and c["acquisition_id"] == "acq.dup0000001"
    assert b["product_replayed"] is True
    assert count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.evidence WHERE source_id=$1",
                 stream.source_id) == 1
    assert count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.work w JOIN vt.evidence e ON "
                                        "e.evidence_id=w.subject_id WHERE e.source_id=$1", stream.source_id) == 1


def test_conflicting_bytes_quarantined_original_untouched(mec, stream, svc):
    a = submit(mec, stream, b"original", sequence=0)
    with pytest.raises(Conflict):
        submit(mec, stream, b"tampered", sequence=0)
    with pytest.raises(Conflict):                  # acquisition id rebound to another sequence
        submit(mec, stream, b"x", sequence=5, acquisition_id=a["acquisition_id"])
    with svc.db.tenant_tx(stream.tenant_id) as t:
        q = t.q("SELECT state, reason FROM vt.intake WHERE source_id=$1 ORDER BY received_at", stream.source_id)
        obs = t.q("SELECT outcome, classification, intake_id FROM vt.collector_observation WHERE source_id=$1 "
                  "ORDER BY received_at", stream.source_id)
        ev = t.one("SELECT raw_sha256 FROM vt.evidence WHERE evidence_id=$1", a["evidence_id"])
    assert [x["state"] for x in q] == ["DURABLE", "QUARANTINED"] and q[1]["reason"] == "REPLAY_DIGEST_CONFLICT"
    assert [(o["outcome"], o["classification"]) for o in obs] == [
        ("ADMIT", "NEXT"), ("CONFLICT", "DIGEST_CONFLICT"), ("CONFLICT", "ACQUISITION_ID_REUSE")]
    assert obs[1]["intake_id"] is not None                     # linked to the product quarantine record
    assert bytes(ev["raw_sha256"]) == hashlib.sha256(b"original").digest()


# ------------------------------------------------------------------ sequence anomalies
def test_gaps_late_fill_and_status(mec, stream):
    for s in (0, 1, 4):
        submit(mec, stream, f"r{s}".encode(), sequence=s)
    late = submit(mec, stream, b"r2", sequence=2)
    assert late["classification"] == "LATE_FILL"
    st = mec.collectors.stream_status(stream.custodian, source_id=stream.source_id, stream_id=stream.stream_id)
    e1 = st["epochs"][0]
    assert e1["observed_gaps"] == [[2, 3]] and e1["late_filled_sequences"] == [2] and e1["high_water"] == 4
    with pytest.raises(Rejected, match="SEQUENCE_REQUIRED"):
        submit(mec, stream, b"noseq", sequence=None)


def test_unsupported_sequence_profile(mec, who):
    s = make_stream(mec, who, semantics="UNSUPPORTED", heartbeat="NONE")
    a = submit(mec, s, b"u1", acquisition_id="acq.unsupp0001")
    assert a["classification"] == "UNSUPPORTED_SEQUENCE" and a["sequence"] is None
    assert submit(mec, s, b"u1", acquisition_id="acq.unsupp0001")["disposition"] == "DUPLICATE"
    with pytest.raises(Rejected, match="SEQUENCE_NOT_SUPPORTED"):
        submit(mec, s, b"u2", sequence=3)
    with pytest.raises(Rejected, match="HEARTBEAT_NOT_IN_PROFILE"):
        submit(mec, s, kind="HEARTBEAT")


def test_heartbeat_liveness_recorded_without_intake(mec, stream, svc):
    h = submit(mec, stream, kind="HEARTBEAT", acquisition_id="acq.hb00000001")
    assert h["disposition"] == "ADMIT" and h["classification"] == "HEARTBEAT" and h["evidence_id"] is None
    assert submit(mec, stream, kind="HEARTBEAT", acquisition_id="acq.hb00000001")["disposition"] == "DUPLICATE"
    st = mec.collectors.stream_status(stream.custodian, source_id=stream.source_id, stream_id=stream.stream_id)
    assert st["epochs"][0]["last_heartbeat_received_at"] is not None
    assert count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.intake WHERE source_id=$1",
                 stream.source_id) == 0


# ------------------------------------------------------------------ epochs and replay boundaries
def restart(mec, s, *, prior=1, last=None, new=2, epoch_no=1, key=None):
    r = {"prior_epoch_no": prior, "prior_last_sequence": last, "new_epoch_no": new, "reason": "COLLECTOR_RESTART",
         "observed_at_claimed": None}
    return submit(mec, s, kind="RESTART", restart=r, epoch_no=epoch_no, key=key)


def test_authenticated_restart_requires_separate_authorization(mec, stream, who, svc):
    for s in (0, 1, 2):
        submit(mec, stream, f"e1-{s}".encode(), sequence=s)
    r = restart(mec, stream, last=5)
    assert r["disposition"] == "HOLD" and r["proposed_epoch_no"] == 2
    assert r["coverage_note"] == {"kind": "CLAIMED_NOT_DELIVERED", "from": 3, "to": 5}
    held = submit(mec, stream, b"e2-0", sequence=0, epoch_no=2)
    assert held["disposition"] == "HOLD" and held["policy_decision"] == "PD-03"
    assert submit(mec, stream, b"e1-3", sequence=3)["classification"] == "NEXT"      # prior epoch still ACTIVE
    with pytest.raises(Rejected, match="RESTART_ALREADY_PENDING"):
        restart(mec, stream, new=3)
    with pytest.raises(Forbidden):                 # the collector cannot authorize its own restart
        mec.collectors.authorize_epoch(stream.principal, source_id=stream.source_id, stream_id=stream.stream_id,
                                       epoch_no=2, approve=True, reason="self", correlation_id=cid())
    mec.collectors.authorize_epoch(stream.admin, source_id=stream.source_id, stream_id=stream.stream_id, epoch_no=2,
                                   approve=True, reason="restart verified with operator", correlation_id=cid())
    assert submit(mec, stream, b"e2-0", sequence=0, epoch_no=2)["classification"] == "NEXT"
    late = submit(mec, stream, b"e1-late", sequence=4, epoch_no=1)
    assert (late["disposition"], late["classification"]) == ("HOLD", "LATE_PRIOR_EPOCH")
    assert submit(mec, stream, b"e1-0", sequence=0, epoch_no=1)["disposition"] == "DUPLICATE"   # replay, closed epoch
    with pytest.raises(E.EnvelopeError, match="EPOCH_NOT_INCREASING"):    # refused before it is even signed
        restart(mec, stream, prior=2, new=2, epoch_no=2)
    with pytest.raises(Rejected, match="EPOCH_REQUIRES_AUTHENTICATED_RESTART"):
        submit(mec, stream, b"future", sequence=0, epoch_no=9)
    with svc.db.tenant_tx(stream.tenant_id) as t:
        eps = t.q("SELECT epoch_no, state, basis, restart_signature IS NOT NULL AS signed FROM vt.collector_epoch "
                  "WHERE source_id=$1 ORDER BY epoch_no", stream.source_id)
    assert [(e["epoch_no"], e["state"], e["basis"], e["signed"]) for e in eps] == [
        (1, "ENDED", "ENROLLMENT_APPROVAL", False), (2, "ACTIVE", "AUTHENTICATED_RESTART", True)]


def test_rejected_restart_preserves_prior_epoch(mec, stream, svc):
    submit(mec, stream, b"a", sequence=0)
    submit(mec, stream, b"b", sequence=1)
    with pytest.raises(Rejected, match="PRIOR_LAST_SEQUENCE_BELOW_ACCEPTED"):
        restart(mec, stream, last=0)
    with pytest.raises(Rejected, match="RESTART_MUST_BE_SENT_IN_PRIOR_EPOCH"):
        submit(mec, stream, kind="RESTART", epoch_no=1,
               restart={"prior_epoch_no": 2, "prior_last_sequence": None, "new_epoch_no": 3, "reason": "UNKNOWN",
                        "observed_at_claimed": None})
    r = restart(mec, stream, last=1)
    mec.collectors.authorize_epoch(stream.admin, source_id=stream.source_id, stream_id=stream.stream_id, epoch_no=2,
                                   approve=False, reason="operator could not confirm restart", correlation_id=cid())
    assert submit(mec, stream, b"c", sequence=2)["classification"] == "NEXT"
    with pytest.raises(Rejected):
        submit(mec, stream, b"x", sequence=0, epoch_no=2)
    with pytest.raises(Rejected, match="EPOCH_REUSE"):            # a rejected epoch number is never reused
        restart(mec, stream, last=2, new=2)
    with svc.db.tenant_tx(stream.tenant_id) as t:
        states = [x["state"] for x in t.q("SELECT state FROM vt.collector_epoch WHERE source_id=$1 ORDER BY epoch_no",
                                          stream.source_id)]
    assert states == ["ACTIVE", "REJECTED"] and r["disposition"] == "HOLD"


# ------------------------------------------------------------------ interrupted recording and concurrency
def test_interrupted_recording_recovers_idempotently(mec, stream, svc):
    """Product accepted the bytes but the observation commit was lost (crash between the two)."""
    from veritrace.evidence import IntakeRequest
    data = b"accepted-before-crash"
    rk = replay_key(stream.tenant_id, stream.source_id, stream.stream_id, 1, "DATA", 0, "x")
    w = svc.store.writer(1024)
    w.write(data)
    first = svc.evidence.accept(stream.principal, IntakeRequest(stream.source_id, rk, "application/octet-stream",
                                                                None, None), w.finish(), correlation_id=cid())
    r = submit(mec, stream, data, sequence=0)
    assert r["disposition"] == "ADMIT" and r["evidence_id"] == first["evidence_id"]
    assert r["reason"] == "RECOVERED_AFTER_INTERRUPTED_RECORDING" and r["product_replayed"] is True
    assert count(svc, stream.tenant_id, "SELECT count(*) AS n FROM vt.evidence WHERE source_id=$1",
                 stream.source_id) == 1


def test_concurrent_identical_and_conflicting_deliveries(mec, who, svc):
    s = make_stream(mec, who)
    canon = [envelope_for(s, data=b"same", sequence=0, acquisition_id="acq.conc000001") for _ in range(6)]
    canon += [envelope_for(s, data=b"diff-%d" % i, sequence=0, acquisition_id=f"acq.conc10000{i}") for i in range(3)]

    def go(cs):
        can, sig = cs
        data = b"same" if b'"acq.conc000001"' in can else None
        if data is None:
            import json
            data = {hashlib.sha256(b"diff-%d" % i).hexdigest(): b"diff-%d" % i for i in range(3)}[
                json.loads(can)["payload"]["sha256"]]
        try:
            return mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[data],
                                         correlation_id=cid())["disposition"]
        except Conflict:
            return "CONFLICT"
    with cf.ThreadPoolExecutor(6) as ex:
        results = list(ex.map(go, canon))
    assert results.count("ADMIT") == 1
    assert count(svc, s.tenant_id, "SELECT count(*) AS n FROM vt.evidence WHERE source_id=$1", s.source_id) == 1
    assert count(svc, s.tenant_id, "SELECT count(*) AS n FROM vt.collector_observation WHERE source_id=$1 AND "
                                   "outcome='ADMIT'", s.source_id) == 1


# ------------------------------------------------------------------ sealing, provenance, guards and isolation
def test_admitted_evidence_seals_and_provenance(mec, stream, svc, mec06_env):
    from conftest import drain
    r = submit(mec, stream, b"sealable", sequence=0)
    drain(svc)
    with svc.db.tenant_tx(stream.tenant_id) as t:
        ev = t.one("SELECT state, stream_id, epoch FROM vt.evidence WHERE evidence_id=$1", r["evidence_id"])
    assert ev["state"] == "PUBLISHED"
    import dataclasses
    from veritrace.evidence import IntakeRequest
    integrated = "stream_id" in {f.name for f in dataclasses.fields(IntakeRequest)}
    assert r["product_chain_scope"] == ("STREAM_EPOCH" if integrated else "PRODUCT_DEFAULT_STREAM_EPOCH")
    if integrated:                                                     # MEC06-INT-01 applied
        assert (ev["stream_id"], ev["epoch"]) == (stream.stream_id, 1)
    else:
        assert (ev["stream_id"], ev["epoch"]) == ("default", 1)       # MEC06-INT-01 not applied (published tree)
    from vt_mec06.context import AssetService
    prov = mec.collectors.provenance(stream.custodian, r["evidence_id"], attribution_resolver=AssetService.attribution_at)
    assert prov["collector"]["key_fingerprint"] == stream.key.fingerprint
    assert prov["classification"] == "NEXT" and prov["asset_attribution"]["status"] == "UNATTRIBUTED"
    assert prov["clocks"]["claimed_clocks_verified"] is False
    with pytest.raises(NotVisible):
        mec.collectors.provenance(stream.principal, r["evidence_id"])          # collector has no CAP-08-02 read


def test_rls_and_append_only_guards(mec, stream, svc, mec06_env):
    submit(mec, stream, b"guarded", sequence=0)
    bravo = mec06_env["creds"]["t-bravo"]["tenant_id"]
    with svc.db.tenant_tx(bravo) as t:
        assert t.one("SELECT count(*) AS n FROM vt.collector_observation WHERE source_id=$1", stream.source_id)["n"] == 0
        assert t.one("SELECT count(*) AS n FROM vt.collector_enrollment WHERE collector_id=$1",
                     stream.collector_id)["n"] == 0
    with pytest.raises(pgwire.DatabaseError):
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("UPDATE vt.collector_observation SET classification='X' WHERE source_id=$1", stream.source_id)
    with pytest.raises(pgwire.DatabaseError):
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("DELETE FROM vt.collector_observation WHERE source_id=$1", stream.source_id)
    with pytest.raises(pgwire.DatabaseError):      # identity columns are not updatable by the runtime role
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("UPDATE vt.collector_enrollment SET public_key=$2 WHERE collector_id=$1", stream.collector_id,
                  b"\0" * 32)
    with pytest.raises(pgwire.DatabaseError):      # invalid transition REVOKED->ACTIVE also blocked for the owner
        owner = mec06_env["owner"]
        owner.execute("BEGIN")
        try:
            owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (stream.tenant_id,))
            owner.execute("UPDATE vt.collector_enrollment SET state='REVOKED' WHERE collector_id=$1",
                          (stream.collector_id,))
            owner.execute("UPDATE vt.collector_enrollment SET state='ACTIVE' WHERE collector_id=$1",
                          (stream.collector_id,))
        finally:
            owner.execute("ROLLBACK")
    with pytest.raises(pgwire.DatabaseError):      # cross-tenant insert through RLS WITH CHECK
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("INSERT INTO vt.collector_source (tenant_id, source_id, display_label, acquisition_mode, state, "
                  "created_by) VALUES ($1,'x','x','SYNTHETIC_FIXTURE','ACTIVE',$2)", bravo, stream.custodian.principal_id)


def test_worker_role_cannot_submit(mec, stream):
    can, sig = envelope_for(stream, data=b"w", sequence=0)
    with pytest.raises((Unauthorized, Forbidden)):
        mec.collectors.submit(worker(stream.tenant_id), canonical=can, signature=sig, payload=[b"w"],
                              correlation_id=cid())


def test_collector_holding_approve_rights_still_cannot_authorize_its_own_restart(mec, who):
    """Separation of duties does not depend on the role matrix alone (mutation M09)."""
    s = make_stream(mec, who, collector_user="collector-admin")
    submit(mec, s, b"x", sequence=0)
    assert restart(mec, s, last=0)["disposition"] == "HOLD"
    with pytest.raises(Forbidden):
        mec.collectors.authorize_epoch(s.principal, source_id=s.source_id, stream_id=s.stream_id, epoch_no=2,
                                       approve=True, reason="self authorization attempt", correlation_id=cid())
    assert mec.collectors.authorize_epoch(s.admin, source_id=s.source_id, stream_id=s.stream_id, epoch_no=2,
                                          approve=True, reason="independent approver", correlation_id=cid())["state"] \
        == "ACTIVE"
