"""F04 API input and authentication/session controls (SC-02, SC-09, SC-10).

Runs against the product tree selected by VT_PRODUCT_ROOT (real PostgreSQL, real uvicorn, TEST DOUBLE upstream).
Expected outcomes are fixed in advance from the control requirement (RFC 8259 / the F04 findings), not read
back from the implementation.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
import uuid

import pytest

PW = "pw-{t}-{u}-0123456789"


def call(base, method, path, body=None, ctype="application/json", token=None, extra=None):
    h = {"Host": "127.0.0.1"}
    if ctype:
        h["Content-Type"] = ctype
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(extra or {})
    req = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def login_raw(base, tenant, user, pw=None, ctype="application/json"):
    raw = json.dumps({"tenant": tenant, "username": user, "password": pw or PW.format(t=tenant, u=user)}).encode()
    return call(base, "POST", "/api/v1/auth/login", raw, ctype=ctype)


def err(body):
    return json.loads(body)["error"]


# ------------------------------------------------------------------ strict JSON (unit, product module)
def test_strictjson_rejects_ambiguous_and_invalid_inputs():
    from veritrace import strictjson as sj
    cases = {
        b'{"a":1,"a":2}': "DUPLICATE_KEY",
        b'{"a":{"b":1,"b":1}}': "DUPLICATE_KEY",
        b'{"a":NaN}': "NON_FINITE_NUMBER",
        b'{"a":-Infinity}': "NON_FINITE_NUMBER",
        b'{"a":1e400}': "NON_FINITE_NUMBER",
        b'{"a":123456789012345678901}': "INTEGER_TOO_LARGE",
        b'\xef\xbb\xbf{"a":1}': "BYTE_ORDER_MARK",
        b'{"a":"\xff"}': "INVALID_UTF8",
        b'{"a":"\\ud800"}': "INVALID_UNICODE",
        b'{"\\udfff":1}': "INVALID_UNICODE",
        b'[' * 40 + b']' * 40: "TOO_DEEP",
        b'{"a":1} {"b":2}': "MALFORMED",
        b'[1,2]': "NOT_AN_OBJECT",
    }
    for body, reason in cases.items():
        with pytest.raises(sj.StrictJSONError) as ei:
            sj.loads_object(body)
        assert ei.value.reason == reason, (body[:30], ei.value.reason)
    assert sj.loads_object(b'{"a":[1,2.5,"x",{"b":null}],"c":true}') == {"a": [1, 2.5, "x", {"b": None}], "c": True}
    nested = b'{"a":' * 31 + b'1' + b'}' * 31  # depth 31 objects: within MAX_DEPTH 32
    assert sj.loads_object(nested)


def test_strictjson_media_type_rule():
    from veritrace.strictjson import is_json_media_type as m
    assert m("application/json") and m("Application/JSON; charset=UTF-8") and m('application/json;charset="utf-8"')
    for bad in (None, "", "text/plain", "application/json; charset=latin-1", "application/json-patch+json",
                "multipart/form-data", "application/json; boundary=x", "application/x-www-form-urlencoded"):
        assert not m(bad), bad


# ------------------------------------------------------------------ HTTP input boundary
def test_http_duplicate_keys_rejected(http_app):
    raw = ('{"tenant":"t-bravo","tenant":"t-alpha","username":"auditor","password":"%s"}'
           % PW.format(t="t-alpha", u="auditor")).encode()
    st, body = call(http_app["base"], "POST", "/api/v1/auth/login", raw)
    assert st == 400 and err(body)["detail"]["reason"] == "DUPLICATE_KEY"


def test_http_non_json_media_type_rejected(http_app):
    st, body = login_raw(http_app["base"], "t-alpha", "auditor", ctype="text/plain")
    assert st == 415 and err(body)["code"] == "UNSUPPORTED_MEDIA_TYPE"
    st, _ = login_raw(http_app["base"], "t-alpha", "auditor", ctype="application/x-www-form-urlencoded")
    assert st == 415


def test_http_declared_oversize_rejected_before_read(http_app):
    st, body = call(http_app["base"], "POST", "/api/v1/auth/login", b"{" + b" " * 20000 + b"}")
    assert st == 413 and err(body)["detail"]["max_bytes"] == 16384


def test_http_nonfinite_and_deep_bodies_are_400_not_500(http_app):
    for raw in (b'{"tenant":NaN}', b'{"a":' * 40 + b'1' + b'}' * 40, b'{"tenant":"x"', b'\xff\xfe'):
        st, body = call(http_app["base"], "POST", "/api/v1/auth/login", raw)
        assert st == 400, (raw[:20], st)


def test_http_valid_login_unchanged(http_app):
    st, body = login_raw(http_app["base"], "t-alpha", "auditor")
    assert st == 200 and json.loads(body)["token"].startswith("vts_")


def test_requalification_body_requires_json_media_type(http_app):
    st, body = login_raw(http_app["base"], "t-alpha", "custodian")
    tok = json.loads(body)["token"]
    st, body = call(http_app["base"], "POST", f"/api/v1/registry/intents/{uuid.uuid4()}/requalifications",
                    b'{"reason":"x"}', ctype="text/plain", token=tok)
    assert st == 415


# ------------------------------------------------------------------ throttling
def test_concurrent_guessing_cannot_exceed_the_failure_limit(http_app):
    """20 simultaneous wrong passwords for one account with max_failures=5: at most 5 may be evaluated."""
    results, lock = [], threading.Lock()

    def one(i):
        st, _ = login_raw(http_app["base"], "t-bravo", "custodian", pw=f"wrong-password-{i:04d}")
        with lock:
            results.append(st)
    ths = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert results.count(401) <= 5, results
    assert results.count(401) + results.count(429) == 20, results


def test_throttle_state_is_bounded_and_expires(lab_env, double):
    """F04 v1.1 (owner-approved revision of the v1.0 test of the same name, 2026-12-10).

    The product replaced the process-local ``veritrace.identity._Throttle`` by shared database login accounting
    (migrations 0014 and 0016, ``vt_adm.login_accounting_begin/finish``). The control is unchanged: failure state of
    one identity expires after its window, and the shared state is bounded: at the bound a new identity is refused
    instead of growing the state, and expired entries make room again. Bound: 65,536 identities (migration 0016).
    """
    from veritrace.api import Services
    from veritrace.db.pool import Tx
    from veritrace.errors import RateLimited, Unauthenticated
    from veritrace.identity import throttle_key
    from vt_product_conftest import make_settings

    # Expiry, through the public login: limit 2 failures per 2-second window for one unknown identity.
    s = Services(make_settings(lab_env, double, login_max_failures=2, login_lockout_seconds=2))
    try:
        user = f"f04-v11-{uuid.uuid4().hex[:12]}"
        for _ in range(2):
            with pytest.raises(Unauthenticated):
                s.identity.login("t-alpha", user, "wrong-password-0001", correlation_id="f04-v11")
        with pytest.raises(RateLimited):
            s.identity.login("t-alpha", user, "wrong-password-0002", correlation_id="f04-v11")
        time.sleep(2.3)  # the window has passed: the identity is evaluated again
        with pytest.raises(Unauthenticated):
            s.identity.login("t-alpha", user, "wrong-password-0003", correlation_id="f04-v11")
    finally:
        s.db.close()

    # Bound, inside a transaction that is rolled back (the shared table is left unchanged).
    owner = lab_env["owner"]
    for expired, admitted in ((False, False), (True, True)):
        owner.execute("BEGIN")
        try:
            owner.execute("SET LOCAL ROLE veritrace_definer")
            owner.execute("DELETE FROM vt_adm.login_accounting")
            offset = "- interval '1 second'" if expired else "+ interval '60 seconds'"
            owner.execute("INSERT INTO vt_adm.login_accounting (identity_sha256, expires_at) "
                          "SELECT decode(lpad(to_hex(i),64,'0'),'hex'), clock_timestamp() " + offset + " "
                          "FROM generate_series(1,65536) AS value(i)")
            key = throttle_key("t-alpha", uuid.uuid4().hex)
            got = Tx(owner).one("SELECT vt_adm.login_accounting_begin($1,$2,$3) AS a", key, 5, 60)["a"]
            assert got is admitted, (expired, got)
            assert owner.execute("SELECT count(*) AS n FROM vt_adm.login_accounting").one()["n"] <= 65536
        finally:
            owner.execute("ROLLBACK")


def test_throttle_inflight_counts_against_limit(services):
    """F04 v1.1 (owner-approved revision of the v1.0 test of the same name, 2026-12-10).

    Same control as v1.0 on the shared database accounting: an attempt that is in flight (begun, not finished)
    counts against admission. A second attempt for the same identity from an independent session is not admitted
    while the first is in flight, and once the in-flight attempt is recorded as a failure the limit (here 1) refuses
    the next attempt. A successful attempt clears the identity.
    """
    from contextlib import ExitStack

    from veritrace.identity import throttle_key

    def begin(tx, key, limit):
        return tx.one("SELECT vt_adm.login_accounting_begin($1,$2,$3) AS a", key, limit, 60)["a"]

    def finish(tx, key, failed):
        tx.run("SELECT vt_adm.login_accounting_finish($1,$2,$3)", key, failed, 60)

    db = services.db
    key = throttle_key("t-alpha", f"f04-v11-{uuid.uuid4().hex}")
    with ExitStack() as flight:
        first = flight.enter_context(db.tx())
        assert begin(first, key, 1) is True            # one attempt in flight, not completed
        with db.tx() as other:
            assert begin(other, key, 1) is not True   # not admitted while the first is in flight
        finish(first, key, failed=True)
    with db.tx() as tx:
        assert begin(tx, key, 1) is False             # the recorded in-flight failure reached the limit

    other_key = throttle_key("t-alpha", f"f04-v11-{uuid.uuid4().hex}")
    with db.tx() as tx:
        assert begin(tx, other_key, 3) is True
        finish(tx, other_key, failed=False)           # success clears the identity
    with db.tx() as tx:
        assert begin(tx, other_key, 3) is True
        finish(tx, other_key, failed=False)


def test_throttle_key_is_unambiguous_and_fixed_size():
    from veritrace.identity import throttle_key
    assert throttle_key("ab", "c") != throttle_key("a", "bc")
    assert len(throttle_key("t" * 256, "u" * 256)) == 32


def test_dependency_fault_is_not_counted_as_a_failed_password(lab_env, double):
    from veritrace.api import Services
    from veritrace.errors import DependencyUnavailable, Unauthenticated
    from vt_product_conftest import make_settings
    s = Services(make_settings(lab_env, double, login_max_failures=2))
    real_tx = s.db.tx
    try:
        def broken(*a, **k):
            raise DependencyUnavailable("database pool exhausted")
        s.db.tx = broken
        for _ in range(5):
            with pytest.raises(DependencyUnavailable):
                s.identity.login("t-alpha", "orgadmin", "wrong-password-xyz", correlation_id="f04")
        s.db.tx = real_tx
        with pytest.raises(Unauthenticated):  # not RateLimited: the outages were not counted
            s.identity.login("t-alpha", "orgadmin", "wrong-password-xyz", correlation_id="f04")
    finally:
        s.db.tx = real_tx
        s.db.close()


def test_password_verification_concurrency_is_bounded(monkeypatch):
    from veritrace import identity
    active, peak, lock = [0], [0], threading.Lock()
    real = identity.verify_password

    def counting(pw, enc):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        try:
            time.sleep(0.05)
            return real(pw, enc)
        finally:
            with lock:
                active[0] -= 1
    monkeypatch.setattr(identity, "verify_password", counting)
    enc = identity.hash_password("bounded-password-01")
    ths = [threading.Thread(target=identity._bounded_verify, args=("bounded-password-01", enc)) for _ in range(16)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert 1 <= peak[0] <= 4  # F04 design bound, fixed independently of the module constant
    assert identity.HASH_CONCURRENCY <= 4


def test_password_slot_exhaustion_is_refused_not_queued_forever(monkeypatch):
    from veritrace import identity
    from veritrace.errors import RateLimited
    monkeypatch.setattr(identity, "HASH_SLOT_WAIT_SECONDS", 0.05)
    taken = [identity._HASH_SLOTS.acquire(timeout=1) for _ in range(identity.HASH_CONCURRENCY)]
    try:
        assert all(taken)
        with pytest.raises(RateLimited):
            identity._bounded_verify("x" * 12, None)
    finally:
        for _ in taken:
            identity._HASH_SLOTS.release()


# ------------------------------------------------------------------ session qualification
def test_session_token_entropy_format_and_storage(lab_env, services):
    import base64
    import hashlib
    tok, p = services.identity.login("t-alpha", "auditor", PW.format(t="t-alpha", u="auditor"), correlation_id="f04")
    body = tok[len("vts_"):]
    assert len(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))) == 32  # 256-bit random token
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (p.tenant_id,))
    rows = owner.execute("SELECT * FROM vt.session WHERE session_id = $1", (p.session_id,)).dicts()
    owner.execute("COMMIT")
    assert len(rows) == 1
    assert rows[0]["token_sha256"] == hashlib.sha256(tok.encode()).digest()
    assert tok not in json.dumps(rows[0], default=str)  # the raw token is stored nowhere in the row
    services.identity.logout(p, correlation_id="f04")


def test_tenant_suspension_and_membership_revocation_invalidate_sessions(lab_env, services):
    from veritrace.errors import Unauthenticated
    owner, tid = lab_env["owner"], lab_env["creds"]["t-alpha"]["tenant_id"]

    def owner_sql(sql, *a):
        owner.execute("BEGIN")
        owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
        owner.execute(sql, a)
        owner.execute("COMMIT")
    for sql_off, sql_on in (("UPDATE vt.tenant SET state='SUSPENDED' WHERE tenant_id=$1",
                             "UPDATE vt.tenant SET state='ACTIVE' WHERE tenant_id=$1"),
                            ("UPDATE vt.membership SET state='REVOKED' WHERE tenant_id=$1 AND principal_id="
                             "(SELECT principal_id FROM vt.principal WHERE tenant_id=$1 AND username='auditor')",
                             "UPDATE vt.membership SET state='ACTIVE' WHERE tenant_id=$1 AND principal_id="
                             "(SELECT principal_id FROM vt.principal WHERE tenant_id=$1 AND username='auditor')")):
        tok, _ = services.identity.login("t-alpha", "auditor", PW.format(t="t-alpha", u="auditor"), correlation_id="f04")
        try:
            owner_sql(sql_off, tid)
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"owner cannot change state under the published grants: {e}")
        try:
            with pytest.raises(Unauthenticated):
                services.identity.resolve(tok)
        finally:
            owner_sql(sql_on, tid)
        services.identity.resolve(tok)  # restored state resolves again (state is re-read, never cached)
