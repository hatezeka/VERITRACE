"""Service-level workflow, identity, gateway fault classification and recovery (real PostgreSQL + TEST DOUBLE).

TEST DOUBLE notice: every Registry/chain outcome below is produced by lab/registry_double.py.
These tests demonstrate VERITRACE logic, not genuine Compellio behaviour.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import time
import uuid

import pytest

from conftest import drain, make_settings
from veritrace.errors import Conflict, Forbidden, NotVisible, RateLimited, StateNotReady, Unauthenticated
from veritrace.evidence import IntakeRequest

PW = "pw-{t}-{u}-0123456789"


def login(services, tenant, user):
    _, p = services.identity.login(tenant, user, PW.format(t=tenant, u=user), correlation_id="test")
    return p


def ingest(services, principal, data: bytes, key=None):
    w = services.store.writer(1 << 20)
    w.write(data)
    staged = w.finish()
    req = IntakeRequest("lab-host", key or f"k-{uuid.uuid4().hex[:12]}", "text/plain", None, None)
    return services.evidence.accept(principal, req, staged, correlation_id="test")


def sealed_evidence(services, tenant="t-alpha"):
    p = login(services, tenant, "forensic")
    r = ingest(services, p, f"evidence {uuid.uuid4()}".encode())
    drain(services)
    return p, r["evidence_id"]


def commit(services, tenant="t-alpha", settle=True):
    _, eid = sealed_evidence(services, tenant)
    c = login(services, tenant, "custodian")
    intent = services.gateway.request_evidence_commitment(c, eid, correlation_id="test")
    drain(services)
    return c, eid, intent["intent_id"]


def intent_state(services, principal, iid):
    return services.gateway.intent_detail(principal.tenant_id, iid)


# ------------------------------------------------------------------ identity
def test_login_resolve_logout_and_revocation(lab_env, services):
    token, p = services.identity.login("t-alpha", "auditor", PW.format(t="t-alpha", u="auditor"), correlation_id="t")
    assert services.identity.resolve(token).principal_id == p.principal_id
    services.identity.logout(p, correlation_id="t")
    with pytest.raises(Unauthenticated):
        services.identity.resolve(token)
    with pytest.raises(Unauthenticated):
        services.identity.resolve("vts_not-a-real-token")
    with pytest.raises(Unauthenticated):
        services.identity.resolve(None)


def test_wrong_password_uniform_and_throttled(lab_env, services):
    for _ in range(5):
        with pytest.raises(Unauthenticated):
            services.identity.login("t-alpha", "platform", "wrong-password-xx", correlation_id="t")
    with pytest.raises(RateLimited):
        services.identity.login("t-alpha", "platform", PW.format(t="t-alpha", u="platform"), correlation_id="t")
    with pytest.raises(Unauthenticated):  # unknown user and unknown tenant look the same
        services.identity.login("t-alpha", "nobody", "whatever-password", correlation_id="t")
    with pytest.raises(Unauthenticated):
        services.identity.login("no-such-tenant", "auditor", "whatever-password", correlation_id="t")


def test_suspension_invalidates_existing_sessions(lab_env, services):
    token, _ = services.identity.login("t-bravo", "auditor", PW.format(t="t-bravo", u="auditor"), correlation_id="t")
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (lab_env["creds"]["t-bravo"]["tenant_id"],))
    owner.execute("UPDATE vt.principal SET state = 'SUSPENDED' WHERE username = 'auditor'")
    owner.execute("COMMIT")
    try:
        with pytest.raises(Unauthenticated):
            services.identity.resolve(token)
    finally:
        owner.execute("BEGIN")
        owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (lab_env["creds"]["t-bravo"]["tenant_id"],))
        owner.execute("UPDATE vt.principal SET state = 'ACTIVE' WHERE username = 'auditor'")
        owner.execute("COMMIT")


def test_expired_session_rejected(lab_env, services):
    token, p = services.identity.login("t-bravo", "custodian", PW.format(t="t-bravo", u="custodian"),
                                       correlation_id="t")
    with services.db.tenant_tx(p.tenant_id) as t:
        assert t.run("UPDATE vt.session SET revoked_at = NULL WHERE session_id = $1", p.session_id) == 1
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (p.tenant_id,))
    owner.execute("UPDATE vt.session SET expires_at = now() - interval '1 second' WHERE session_id = $1",
                  (p.session_id,))
    owner.execute("COMMIT")
    with pytest.raises(Unauthenticated):
        services.identity.resolve(token)


# ------------------------------------------------------------------ intake
def test_ingest_exact_bytes_replay_and_conflict(lab_env, services):
    p = login(services, "t-alpha", "forensic")
    data = b"\x00\xff exact bytes \r\n\r\n no normalization \xe2\x80\xa8"
    r1 = ingest(services, p, data, key="replay-key-0001")
    assert r1["raw_sha256"] == hashlib.sha256(data).hexdigest() and not r1["replayed"]
    r2 = ingest(services, p, data, key="replay-key-0001")
    assert r2["replayed"] and r2["evidence_id"] == r1["evidence_id"]
    with pytest.raises(Conflict):
        ingest(services, p, data + b"!", key="replay-key-0001")
    with services.db.tenant_tx(p.tenant_id) as t:
        q = t.one("SELECT state, reason FROM vt.intake WHERE replay_key = 'replay-key-0001' AND state = 'QUARANTINED'")
        ev = t.one("SELECT storage_ref, raw_sha256 FROM vt.evidence WHERE evidence_id = $1", r1["evidence_id"])
    assert q == {"state": "QUARANTINED", "reason": "REPLAY_DIGEST_CONFLICT"}
    assert services.store.read_verified(ev["storage_ref"], p.tenant_id, ev["raw_sha256"]) == data


def test_seal_produces_engine_verifiable_manifest_and_chain(lab_env, services):
    from veritrace_math import hashchain, jcs, signature
    p, eid = sealed_evidence(services)
    d = services.evidence.detail(p.tenant_id, eid)
    assert d["state"] == "PUBLISHED"
    man = d["manifest"]["canonical_json"].encode()
    assert jcs.canonicalize(man) == man
    h = hashlib.sha256(man).digest()
    pub = services.keyring.for_tenant(p.tenant_id).get("MANIFEST").public_key
    assert signature.verify_manifest_signature(pub, h, bytes.fromhex(d["manifest"]["signature_hex"])).is_valid
    assert hashchain.link(bytes.fromhex(d["chain"]["prev_head"]), h).hex() == d["chain"]["head"]


def test_cross_tenant_reads_are_not_visible(lab_env, services):
    _, eid = sealed_evidence(services, "t-alpha")
    bravo = login(services, "t-bravo", "custodian")
    with pytest.raises(NotVisible):
        services.evidence.detail(bravo.tenant_id, eid)
    with pytest.raises(NotVisible):
        services.gateway.request_evidence_commitment(bravo, eid, correlation_id="t")
    with pytest.raises(NotVisible):
        services.packages.create(bravo, eid, correlation_id="t")


# ------------------------------------------------------------------ gateway (TEST DOUBLE)
def test_gateway_verifies_only_after_independent_chain_read(lab_env, services):
    c, _, iid = commit(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "VERIFIED"
    assert [a["kind"] for a in d["attempts"]][:2] == ["DISPATCH", "OBSERVE"]
    obs = d["attempts"][1]["observations"]
    assert obs["upstream_identity"] == "TEST_DOUBLE_NOT_GENUINE"
    assert obs["classification"] == "VERIFIED_INTEGRITY" and obs["contract_identity"] == "MATCHES_PINNED_CODE"
    assert d["bindings"][0]["status"] == "VERIFIED"


def test_ack_without_commit_is_never_verified(lab_env, services, double):
    double.set_fault("ack_without_commit")
    c, _, iid = commit(services)
    double.set_fault("normal")
    d = intent_state(services, c, iid)
    assert d["state"] in ("AMBIGUOUS", "MANUAL_REVIEW")
    assert d["reason"] == "REGISTRY_ACK_WITHOUT_CHAIN_COMMITMENT"
    for _ in range(4):  # bounded observation budget leads to manual review, never VERIFIED
        time.sleep(2.1)
        drain(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "MANUAL_REVIEW" and d["bindings"][0]["status"] == "DISPUTED"


def test_wrong_reported_checksum_is_invalid(lab_env, services, double):
    double.set_fault("wrong_reported_checksum")
    c, _, iid = commit(services)
    double.set_fault("normal")
    d = intent_state(services, c, iid)
    assert d["state"] == "INVALID" and d["reason"] == "REGISTRY_MISMATCH"


def test_registry_unreachable_is_not_sent_and_blocked(lab_env, double):
    from veritrace.api import Services
    s = Services(make_settings(lab_env, double, registry_base_url="http://127.0.0.1:9"))
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "BLOCKED" and d["reason"] == "REGISTRY_UNREACHABLE_NOT_SENT"
        assert d["attempts"][0]["state"] == "NOT_SENT"
    finally:
        s.db.close()


def test_timeout_after_commit_is_ambiguous_then_reconciled(lab_env, services, double):
    double.set_fault("timeout_after_commit", sleep=2.0)  # client timeout is 1 s; the double still commits
    c, _, iid = commit(services)
    double.set_fault("normal")
    d = intent_state(services, c, iid)
    assert d["attempts"][0]["state"] == "UNCERTAIN"
    assert d["state"] in ("AMBIGUOUS", "VERIFIED")
    time.sleep(2.2)
    drain(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "VERIFIED" and d["reason"] == "VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED"
    assert any(a["kind"] == "RECONCILE" for a in d["attempts"])


def test_rpc_outage_keeps_submission_unverified(lab_env, services, double):
    _, eid = sealed_evidence(services)
    c = login(services, "t-alpha", "custodian")
    iid = services.gateway.request_evidence_commitment(c, eid, correlation_id="t")["intent_id"]
    double.set_fault("rpc_down")
    drain(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "SUBMITTED" and d["reason"] == "BLOCKCHAIN_UNAVAILABLE"
    double.set_fault("normal")
    time.sleep(2.2)
    drain(services)
    assert intent_state(services, c, iid)["state"] == "VERIFIED"


def test_unpinned_contract_code_cannot_verify(lab_env, double):
    from veritrace.api import Services
    s = Services(make_settings(lab_env, double, expected_tar_code_sha256=None))
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "MANUAL_REVIEW" and "UNPINNED" in d["reason"]
    finally:
        s.db.close()


def test_registry_not_configured_holds(lab_env):
    from veritrace.api import Services
    s = Services(make_settings(lab_env, None))
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "BLOCKED" and d["reason"] == "REGISTRY_NOT_CONFIGURED"
    finally:
        s.db.close()


# ------------------------------------------------------------------ recovery
def test_restart_recovers_queued_sealing(lab_env, double):
    from veritrace.api import Services
    s1 = Services(make_settings(lab_env, double))
    p = login(s1, "t-alpha", "forensic")
    r = ingest(s1, p, b"accepted before a crash")
    s1.db.close()  # process "dies" before the worker runs
    s2 = Services(make_settings(lab_env, double))
    try:
        assert s2.evidence.detail(p.tenant_id, r["evidence_id"])["state"] == "DURABLE"
        drain(s2)
        assert s2.evidence.detail(p.tenant_id, r["evidence_id"])["state"] == "PUBLISHED"
    finally:
        s2.db.close()


def test_interrupted_dispatch_is_reconciled_not_replayed(lab_env, services, double):
    """Simulate a crash after the Registry accepted the request but before the response was recorded."""
    from veritrace.registry.transport import http_request
    _, eid = sealed_evidence(services)
    c = login(services, "t-alpha", "custodian")
    iid = services.gateway.request_evidence_commitment(c, eid, correlation_id="t")["intent_id"]
    with services.db.tenant_tx(c.tenant_id) as t:
        it = t.one("SELECT payload FROM vt.reg_intent WHERE intent_id = $1", iid)
        services.gateway._set_intent(t, iid, "LEASED", None)
        services.gateway._attempt(t, c.tenant_id, iid, "DISPATCH", "DISPATCHING")
    ex = http_request(double.registry_url, "POST", "/api/v1/TAR", it["payload"], content_type="application/json")
    assert ex.status == 201  # the external effect happened; VERITRACE never saw the response
    before = len(double.state.tars)
    drain(services)
    time.sleep(2.2)
    drain(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "VERIFIED" and d["reason"] == "VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED"
    assert len(double.state.tars) == before, "no blind replay of the uncertain write"


def test_expired_work_lease_is_recovered(lab_env, services):
    p = login(services, "t-alpha", "forensic")
    r = ingest(services, p, b"lease recovery")
    job = services.worker.claim()
    assert job is not None
    with services.db.tenant_tx(job["tenant_id"]) as t:
        t.run("UPDATE vt.work SET lease_expires = now() - interval '1 second' WHERE work_id = $1", job["work_id"])
    again = services.worker.claim()
    assert again["work_id"] == job["work_id"] and again["recovered"] and again["fence"] == job["fence"] + 1
    with services.db.tenant_tx(job["tenant_id"]) as t:  # the stale lease holder is fenced out
        assert t.run("UPDATE vt.work SET state = 'COMPLETED' WHERE work_id = $1 AND fence = $2",
                     job["work_id"], job["fence"]) == 0
        t.run("UPDATE vt.work SET state = 'QUEUED', not_before = now() WHERE work_id = $1", job["work_id"])
    drain(services)
    assert services.evidence.detail(p.tenant_id, r["evidence_id"])["state"] == "PUBLISHED"


# ------------------------------------------------------------------ packages
def test_package_separation_of_duties(lab_env, services):
    c, eid, _ = commit(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    assert pkg["state"] == "APPROVAL_PENDING"
    with pytest.raises(StateNotReady):
        services.packages.download(c, pkg["package_id"], correlation_id="t")
    with pytest.raises(Forbidden):
        services.packages.approve(c, pkg["package_id"], correlation_id="t")  # even if a role allowed it
    admin = login(services, "t-alpha", "orgadmin")
    assert services.packages.approve(admin, pkg["package_id"], correlation_id="t")["state"] == "APPROVED"
    data, meta = services.packages.download(c, pkg["package_id"], correlation_id="t")
    assert hashlib.sha256(data).hexdigest() == pkg["package_sha256"] == meta["sha256"]


def test_audit_chain_is_intact(lab_env, services):
    from veritrace import audit
    tid = lab_env["creds"]["t-alpha"]["tenant_id"]
    with services.db.tenant_tx(tid) as t:
        res = audit.verify_chain(t, tid)
    assert res["valid"] and res["entries"] > 10


def test_timestamps_are_timezone_aware(lab_env, services):
    _, eid = sealed_evidence(services)
    p = login(services, "t-alpha", "custodian")
    assert services.evidence.detail(p.tenant_id, eid)["received_at"].tzinfo == dt.timezone.utc
