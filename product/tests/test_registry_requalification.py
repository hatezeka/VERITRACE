"""MEC04.02: Registry raw-route representation correction and read-only calibration requalification.

TEST DOUBLE notice: every Registry and chain observation here is simulated (lab/registry_double.py and a
loopback fixture server). The double's content negotiation is an emulation of ASP.NET Core's default
behaviour for ``ActionResult<string>``, documented in ``negotiate_string_result``; it is not upstream code.
No test here constitutes genuine calibration requalification.

Expected outcomes are derived from the MEC04.02 contract addendum (exact bytes; explicit ``Accept: text/plain``;
text/plain UTF-8 only; unsupported representations are never INVALID and never VERIFIED; requalification is
a separate record that never changes the original verdict and never dispatches), not from the implementation.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import subprocess
import sys
import threading
import urllib.request
import uuid
from pathlib import Path

import pytest

from conftest import drain, make_settings, trust_doc
from test_workflow_services import commit, intent_state, login

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab"))

PAYLOAD = '{"a":"é漢 \\u00e9","b":[1, 2],  "c":"tab\\tsp"}'.encode()  # Unicode + inner whitespace


# ------------------------------------------------------------------ loopback representation server
class _Rep:
    status, body, ctype = 200, PAYLOAD, "text/plain; charset=utf-8"
    accepts: list = []


@pytest.fixture()
def rep_server():
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            _Rep.accepts.append(self.headers.get("Accept"))
            self.send_response(_Rep.status)
            if _Rep.ctype is not None:
                self.send_header("Content-Type", _Rep.ctype)
            self.send_header("Content-Length", str(len(_Rep.body)))
            self.end_headers()
            self.wfile.write(_Rep.body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    _Rep.status, _Rep.body, _Rep.ctype, _Rep.accepts = 200, PAYLOAD, "text/plain; charset=utf-8", []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


REPRESENTATIONS = [
    # (status, body, content type) -> expected status for both the gateway and the independent verifier
    (200, PAYLOAD, "text/plain; charset=utf-8", "OK"),
    (200, PAYLOAD, "text/plain", "OK"),                                  # charset absent: UTF-8 per contract
    (200, PAYLOAD, "Text/Plain; Charset=\"UTF-8\"", "OK"),               # media type / parameter case-insensitive
    (200, json.dumps(PAYLOAD.decode()).encode(), "application/json; charset=utf-8", "UNSUPPORTED_REPRESENTATION"),
    (200, PAYLOAD, "text/html; charset=utf-8", "UNSUPPORTED_REPRESENTATION"),
    (200, PAYLOAD, "text/plain; charset=iso-8859-1", "UNSUPPORTED_REPRESENTATION"),
    (200, PAYLOAD, None, "UNSUPPORTED_REPRESENTATION"),
    (200, PAYLOAD + b"\xff", "text/plain; charset=utf-8", "UNSUPPORTED_REPRESENTATION"),
    (404, b'{"status":404}', "application/json", "NOT_FOUND"),
    (500, b"boom", "text/plain", "HTTP_ERROR"),
]


@pytest.mark.parametrize("status,body,ctype,expected", REPRESENTATIONS)
def test_gateway_raw_fetch_sends_text_plain_and_validates_representation(rep_server, status, body, ctype, expected):
    from veritrace.registry.transport import RAW_ACCEPT, fetch_raw
    _Rep.status, _Rep.body, _Rep.ctype = status, body, ctype
    r = fetch_raw(rep_server, "/api/v1/TAR/version/raw/x:1", timeout=2.0)
    assert _Rep.accepts == ["text/plain"] and RAW_ACCEPT == "text/plain"
    assert r.status == expected, (r.status, r.detail)
    if expected == "OK":
        assert r.body == body  # exact bytes: no unquoting, normalization or trimming


@pytest.mark.parametrize("status,body,ctype,expected", REPRESENTATIONS)
def test_verifier_raw_fetch_sends_text_plain_and_validates_representation(rep_server, status, body, ctype, expected):
    from veritrace_verify.mec04 import _raw_get
    _Rep.status, _Rep.body, _Rep.ctype = status, body, ctype
    observed: dict = {}
    st, got = _raw_get(rep_server, "/api/v1/TAR/receipt/raw/r", {}, observed, "receipt_raw")
    assert _Rep.accepts == ["text/plain"]
    assert st == expected
    if expected == "OK":
        assert got == body and observed["receipt_raw_sha256"] == hashlib.sha256(body).hexdigest()


def test_raw_fetch_bounds_the_body(rep_server):
    from veritrace.registry.transport import RAW_MAX_BYTES, fetch_raw
    from veritrace_verify.mec04 import RAW_LIMIT, _raw_get
    _Rep.body = b"a" * (RAW_MAX_BYTES + 1)
    assert fetch_raw(rep_server, "/r", timeout=2.0).status == "UNSUPPORTED_REPRESENTATION"
    assert RAW_LIMIT == RAW_MAX_BYTES
    assert _raw_get(rep_server, "/r", {}, {}, "x")[0] == "UNSUPPORTED_REPRESENTATION"


@pytest.mark.parametrize("variant", [b"\n", b" ", b"\r\n", b"\xef\xbb\xbf"])
def test_whitespace_or_bom_variants_are_exact_byte_mismatches_not_trimmed(rep_server, variant):
    """A text/plain body differing only by outer whitespace or a BOM is a different representation."""
    from veritrace.registry.transport import fetch_raw
    _Rep.body = variant + PAYLOAD if variant.startswith(b"\xef") else PAYLOAD + variant
    r = fetch_raw(rep_server, "/r", timeout=2.0)
    assert r.status == "OK" and r.body != PAYLOAD and r.body == _Rep.body


def test_structured_requests_keep_json_negotiation(rep_server):
    from veritrace.registry.transport import STRUCTURED_ACCEPT, http_request
    http_request(rep_server, "GET", "/api/v1/TAR/receipt/x", timeout=2.0)
    assert _Rep.accepts == [STRUCTURED_ACCEPT] and STRUCTURED_ACCEPT.startswith("application/json")


def test_read_only_context_refuses_writes_without_sending(rep_server):
    from veritrace.registry.transport import http_request, in_read_only, read_only
    with read_only():
        assert in_read_only()
        for m in ("POST", "PUT", "PATCH", "DELETE"):
            ex = http_request(rep_server, m, "/api/v1/TAR", timeout=2.0, body=b"{}")
            assert ex.outcome == "NOT_SENT" and "read-only" in ex.error
        assert http_request(rep_server, "GET", "/x", timeout=2.0).status == 200
    assert not in_read_only()
    assert _Rep.accepts == ["application/json, text/plain"]  # only the GET reached the server


def test_read_only_context_allows_only_read_rpc_methods(rep_server):
    from veritrace.registry.transport import Rpc, read_only
    rpc = Rpc(rep_server, timeout=0.5)
    with read_only():
        for method in ("eth_sendRawTransaction", "eth_sendTransaction", "anvil_reset", "evm_mine"):
            with pytest.raises(ValueError, match="read-only"):
                rpc.call(method, [])
    assert _Rep.accepts == []  # nothing was sent
    assert not {"eth_sendRawTransaction", "eth_sendTransaction", "anvil_reset", "evm_mine"} & set(Rpc.READ_METHODS)


# ------------------------------------------------------------------ test-double negotiation emulation
@pytest.mark.parametrize("accept,expected", [
    (None, "text"), ("", "text"), ("*/*", "text"), ("text/plain", "text"), ("text/*", "text"),
    ("application/json, text/plain", "json"),          # the historical gateway header
    ("application/json", "json"), ("text/json", "json"), ("application/problem+json", "json"),
    ("text/plain, application/json", "text"), ("application/json;q=0.5, text/plain", "text"),
    ("image/png", "text"),                              # nothing acceptable: string formatter fallback
])
def test_double_negotiation_emulation(accept, expected):
    from registry_double import negotiate_string_result
    assert negotiate_string_result(accept) == expected


def _double_requests(double) -> dict:
    with urllib.request.urlopen(double.registry_url + "/__double/requests", timeout=5) as r:
        return json.loads(r.read())


def test_both_raw_routes_are_requested_as_text_plain(lab_env, services, double):
    before = len(_double_requests(double)["raw_requests"])
    c, _, iid = commit(services)
    d = intent_state(services, c, iid)
    assert d["state"] == "VERIFIED"
    seen = _double_requests(double)
    raw = seen["raw_requests"][before:]
    assert {r["route"] for r in raw} == {"version/raw", "receipt/raw"}
    assert raw and all(r["accept"] == "text/plain" for r in raw)
    assert seen["structured_accepts"] and seen["structured_accepts"][-1]["accept"].startswith("application/json")


def test_historical_json_first_accept_now_fails_closed(lab_env, services, double):
    """The MEC04 request header against the double's negotiation yields quoted JSON: unsupported, not INVALID."""
    from veritrace.registry.transport import http_request
    from veritrace.registry.gateway import _ci  # noqa: F401  (module import check)
    c, _, iid = commit(services)
    d = intent_state(services, c, iid)
    ex = http_request(double.registry_url, "GET", f"/api/v1/TAR/version/raw/{d['tar_id']}:1", timeout=2.0)
    assert ex.status == 200 and ex.body.startswith(b'"')  # reproduces the CODEX.LOCAL.GENUINE.03 shape


@pytest.mark.parametrize("mode", ["raw_json_regardless_of_accept", "raw_wrong_media_type", "raw_non_utf8_charset",
                                  "raw_no_content_type", "raw_invalid_utf8"])
def test_unsupported_raw_representation_is_retryable_never_invalid_or_verified(lab_env, services, double, mode):
    from veritrace.registry import commitment as C
    double.set_fault(mode)
    try:
        c, _, iid = commit(services)
        d = intent_state(services, c, iid)
    finally:
        double.set_fault("normal")
    assert d["state"] not in ("VERIFIED", "INVALID"), (mode, d["state"], d["reason"])
    assert d["reason"] == C.REGISTRY_REPRESENTATION_UNSUPPORTED
    assert C.REGISTRY_REPRESENTATION_UNSUPPORTED in C.RETRYABLE_CLASSES
    assert not d["genuine_anchor"]
    # once the Registry representation is correct the ordinary retry path verifies it, with no new dispatch
    import time
    for _ in range(4):
        time.sleep(2.1)
        drain(services)
        d = intent_state(services, c, iid)
        if d["state"] == "VERIFIED":
            break
    assert d["state"] == "VERIFIED"
    with services.db.tenant_tx(c.tenant_id) as t:
        assert t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH'",
                     iid)["n"] == 1


@pytest.mark.parametrize("mode", ["raw_quoted_mislabelled", "raw_trailing_newline"])
def test_mislabelled_or_altered_bytes_are_an_exact_byte_mismatch(lab_env, services, double, mode):
    double.set_fault(mode)
    try:
        c, _, iid = commit(services)
        d = intent_state(services, c, iid)
    finally:
        double.set_fault("normal")
    assert (d["state"], d["reason"]) == ("INVALID", "REGISTRY_MISMATCH")


def test_missing_raw_routes_are_never_verified(lab_env, services, double):
    double.set_fault("raw_routes_missing")
    try:
        c, _, iid = commit(services)
        d = intent_state(services, c, iid)
    finally:
        double.set_fault("normal")
    assert d["state"] != "VERIFIED" and not d["genuine_anchor"]


# ------------------------------------------------------------------ requalification
def invalid_calibration(services, double):
    """Synthetic reproduction of the historical outcome: the raw routes returned quoted bytes, so the exact-byte
    comparison failed and the intent became terminal INVALID / REGISTRY_MISMATCH."""
    double.set_fault("raw_quoted_mislabelled")
    try:
        c, eid, iid = commit(services)
    finally:
        double.set_fault("normal")
    d = intent_state(services, c, iid)
    assert (d["state"], d["reason"]) == ("INVALID", "REGISTRY_MISMATCH")
    return c, iid, d


def snapshot(services, tenant_id, iid):
    with services.db.tenant_tx(tenant_id) as t:
        it = t.one("SELECT state, reason, tar_id, registry_version, payload, upstream_kind, updated_at "
                   "FROM vt.reg_intent WHERE intent_id = $1", iid)
        att = t.q("SELECT attempt_id, kind, state, http_status, observations::text AS o FROM vt.ext_attempt "
                  "WHERE intent_id = $1 ORDER BY attempt_no", iid)
        bind = t.q("SELECT * FROM vt.ext_bind WHERE intent_id = $1", iid)
        work = t.q("SELECT kind, state, attempts, fence, updated_at FROM vt.work WHERE subject_id = $1 "
                   "ORDER BY created_at", iid)
    return {"intent": dict(it), "attempts": [dict(a) for a in att], "bind": [dict(b) for b in bind],
            "work": [dict(w) for w in work]}


REASON = "MEC04.02 re-observation after the raw-route Accept correction"


def test_requalification_preserves_original_and_records_a_linked_simulated_result(lab_env, services, double):
    c, iid, before_detail = invalid_calibration(services, double)
    before = snapshot(services, c.tenant_id, iid)
    reqs = _double_requests(double)
    r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t-rq")
    # new linked record
    assert r["intent_id"] == iid and r["status"] == "COMPLETED" and r["requested_by"] == c.principal_id
    assert r["original_state"] == "INVALID" and r["original_reason"] == "REGISTRY_MISMATCH"
    assert r["outcome"] == "REQUALIFIED_SIMULATED"  # a TEST DOUBLE is never requalified as bound/genuine
    assert r["classification"] == "VERIFIED_INTEGRITY"
    assert r["dispatches_before"] == r["dispatches_after"] == 1
    assert r["ref_tar_id"] == before_detail["tar_id"] and r["ref_payload_sha256"] == \
        hashlib.sha256(before["intent"]["payload"]).hexdigest()
    assert r["observations"]["registry"]["outcome"] == "MATCH"
    assert all(x["accept"] == "text/plain" for x in r["observations"]["registry"]["raw_routes"])
    # the original verdict, its attempts, bindings and work queue are byte-for-byte unchanged
    assert snapshot(services, c.tenant_id, iid) == before
    after = _double_requests(double)
    assert (after["tar_posts"], after["tar_puts"], after["transactions"]) == \
        (reqs["tar_posts"], reqs["tar_puts"], reqs["transactions"])  # zero Registry or chain writes
    d = intent_state(services, c, iid)
    assert d["state"] == "INVALID" and d["reason"] == "REGISTRY_MISMATCH" and not d["genuine_anchor"]
    assert d["disposition"]["product_disposition"] == "REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED"
    assert d["disposition"]["genuine"] is False
    assert [x["requalification_id"] for x in d["requalifications"]] == [r["requalification_id"]]
    # nothing was queued that could redispatch later
    assert drain(services) == 0
    assert _double_requests(double)["tar_posts"] == reqs["tar_posts"]


def test_requalification_is_audited_in_causal_order(lab_env, services, double):
    c, iid, _ = invalid_calibration(services, double)
    r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t-audit")
    with services.db.tenant_tx(c.tenant_id) as t:
        rows = t.q("SELECT outcome, detail, principal_id FROM vt.audit WHERE action = 'registry.requalify' "
                   "AND correlation_id = 't-audit' ORDER BY seq")
    assert [x["outcome"] for x in rows] == ["PENDING", "SUCCESS"]
    assert all(str(x["principal_id"]) == c.principal_id for x in rows)
    assert rows[1]["detail"]["requalification_id"] == r["requalification_id"]
    assert rows[1]["detail"]["dispatches_before"] == rows[1]["detail"]["dispatches_after"] == 1


def test_requalification_that_still_fails_stays_invalid(lab_env, services, double):
    c, iid, _ = invalid_calibration(services, double)
    double.set_fault("raw_trailing_newline")
    try:
        r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    finally:
        double.set_fault("normal")
    assert r["outcome"] == "STILL_INVALID" and intent_state(services, c, iid)["state"] == "INVALID"
    d = intent_state(services, c, iid)
    assert d["disposition"]["product_disposition"] == "INVALID"


def test_requalification_with_unsupported_representation_is_unresolved(lab_env, services, double):
    c, iid, _ = invalid_calibration(services, double)
    double.set_fault("raw_json_regardless_of_accept")
    try:
        r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    finally:
        double.set_fault("normal")
    assert r["outcome"] == "UNRESOLVED" and r["classification"] == "REGISTRY_REPRESENTATION_UNSUPPORTED"
    assert intent_state(services, c, iid)["state"] == "INVALID"


@pytest.mark.parametrize("mode", ["rpc_down", "raw_routes_missing"])  # read-time faults
def test_requalification_with_unavailable_evidence_is_unresolved(lab_env, services, double, mode):
    from registry_double import FAULTS
    if mode not in FAULTS:
        pytest.skip(f"double has no {mode} fault")
    c, iid, _ = invalid_calibration(services, double)
    double.set_fault(mode)
    try:
        r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    finally:
        double.set_fault("normal")
    assert r["outcome"] in ("UNRESOLVED", "STILL_INVALID") and r["outcome"] != "REQUALIFIED_SIMULATED"


def test_requalification_rejects_a_contradicting_transaction_reference(lab_env, services, double):
    c, iid, _ = invalid_calibration(services, double)
    with services.db.tenant_tx(c.tenant_id) as t:
        n = t.run("UPDATE vt.ext_bind SET tx_hash = $2 WHERE intent_id = $1", iid, "0x" + "ee" * 32)
    if not n:
        pytest.skip("no binding row retained for this INVALID intent")
    r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    assert r["outcome"] == "REFERENCE_CONFLICT"


def test_requalification_never_promotes_across_upstream_kinds(lab_env, services, double):
    """A record committed against the TEST DOUBLE cannot be requalified under a genuine declaration."""
    from veritrace.api import Services
    c, iid, _ = invalid_calibration(services, double)
    s2 = Services(make_settings(lab_env, double, upstream_kind="GENUINE_LAB"))
    try:
        r = s2.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    finally:
        s2.db.close()
    assert r["outcome"] != "REQUALIFIED_BOUND"
    assert intent_state(services, c, iid)["disposition"]["genuine"] is False


def test_requalification_preconditions(lab_env, services, double):
    from veritrace.errors import BadRequest, Conflict, NotVisible
    c, iid, _ = invalid_calibration(services, double)
    with pytest.raises(BadRequest):
        services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason="short", correlation_id="t")
    with pytest.raises(BadRequest):
        services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason="x" * 2001, correlation_id="t")
    with pytest.raises(NotVisible):
        services.gateway.requalify(c.tenant_id, c.principal_id, str(uuid.uuid4()), reason=REASON, correlation_id="t")
    # a VERIFIED (non-terminal-INVALID) intent cannot be requalified; nothing resets its state
    c2, _, ok = commit(services)
    assert intent_state(services, c2, ok)["state"] == "VERIFIED"
    with pytest.raises(Conflict):
        services.gateway.requalify(c2.tenant_id, c2.principal_id, ok, reason=REASON, correlation_id="t")


def test_cross_tenant_requalification_is_not_visible(lab_env, services, double):
    from veritrace.errors import NotVisible
    c, iid, _ = invalid_calibration(services, double)
    other = login(services, "t-bravo", "custodian")
    with pytest.raises(NotVisible):
        services.gateway.requalify(other.tenant_id, other.principal_id, iid, reason=REASON, correlation_id="t")
    with services.db.tenant_tx(other.tenant_id) as t:
        assert t.one("SELECT count(*) AS n FROM vt.reg_requalification WHERE intent_id = $1", iid)["n"] == 0
    assert intent_state(services, c, iid)["requalifications"] == []


def test_concurrent_requalification_conflicts(lab_env, services, double):
    from veritrace.errors import Conflict
    c, iid, _ = invalid_calibration(services, double)
    with services.db.tenant_tx(c.tenant_id) as t:  # a requalification already in progress
        it = t.one("SELECT tar_id, registry_version, payload FROM vt.reg_intent WHERE intent_id = $1", iid)
        t.run("INSERT INTO vt.reg_requalification (requalification_id, tenant_id, intent_id, requested_by, "
              "correlation_id, reason, original_state, ref_tar_id, ref_registry_version, ref_payload_sha256, "
              "dispatches_before) VALUES ($1,$2,$3,$4,'t',$5,'INVALID',$6,$7,$8,1)", str(uuid.uuid4()), c.tenant_id,
              iid, c.principal_id, REASON, it["tar_id"], it["registry_version"],
              hashlib.sha256(it["payload"]).hexdigest())
    with pytest.raises(Conflict):
        services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    # the unique index enforces the same rule below the service
    from veritrace.db import pgwire
    with pytest.raises(pgwire.DatabaseError):
        with services.db.tenant_tx(c.tenant_id) as t:
            t.run("INSERT INTO vt.reg_requalification (requalification_id, tenant_id, intent_id, requested_by, "
                  "correlation_id, reason, original_state, ref_tar_id, ref_registry_version, ref_payload_sha256, "
                  "dispatches_before) VALUES ($1,$2,$3,$4,'t',$5,'INVALID',$6,$7,$8,1)", str(uuid.uuid4()),
                  c.tenant_id, iid, c.principal_id, REASON, it["tar_id"], it["registry_version"],
                  hashlib.sha256(it["payload"]).hexdigest())


def test_parallel_requalifications_produce_one_record(lab_env, services, double):
    from veritrace.api import Services
    from veritrace.errors import Conflict
    c, iid, _ = invalid_calibration(services, double)
    results, errors = [], []

    def run():
        s = Services(make_settings(lab_env, double))
        try:
            results.append(s.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="p"))
        except Conflict as e:
            errors.append(e)
        finally:
            s.db.close()
    ths = [threading.Thread(target=run) for _ in range(2)]
    [t.start() for t in ths]
    [t.join(60) for t in ths]
    double.set_fault("normal")
    assert len(results) + len(errors) == 2 and len(results) >= 1
    with services.db.tenant_tx(c.tenant_id) as t:
        rows = t.q("SELECT status FROM vt.reg_requalification WHERE intent_id = $1", iid)
    assert len(rows) == len(results) and all(r["status"] == "COMPLETED" for r in rows)


def test_completed_requalification_is_immutable(lab_env, services, double):
    from veritrace.db import pgwire
    c, iid, _ = invalid_calibration(services, double)
    r = services.gateway.requalify(c.tenant_id, c.principal_id, iid, reason=REASON, correlation_id="t")
    for sql in ("UPDATE vt.reg_requalification SET outcome = 'REQUALIFIED_BOUND' WHERE requalification_id = $1",
                "DELETE FROM vt.reg_requalification WHERE requalification_id = $1"):
        with pytest.raises(pgwire.DatabaseError) as ei:
            with services.db.tenant_tx(c.tenant_id) as t:
                t.run(sql, r["requalification_id"])
        assert ei.value.sqlstate == "42501"
    assert services.gateway.requalification_detail(c.tenant_id, r["requalification_id"])["outcome"] == \
        "REQUALIFIED_SIMULATED"


def test_runtime_role_cannot_alter_requalification_references(lab_env, services, double):
    from veritrace.db import pgwire
    c, iid, _ = invalid_calibration(services, double)
    with services.db.tenant_tx(c.tenant_id) as t:
        it = t.one("SELECT tar_id, payload FROM vt.reg_intent WHERE intent_id = $1", iid)
        rid = str(uuid.uuid4())
        t.run("INSERT INTO vt.reg_requalification (requalification_id, tenant_id, intent_id, requested_by, "
              "correlation_id, reason, original_state, ref_tar_id, ref_registry_version, ref_payload_sha256, "
              "dispatches_before) VALUES ($1,$2,$3,$4,'t',$5,'INVALID',$6,1,$7,1)", rid, c.tenant_id, iid,
              c.principal_id, REASON, it["tar_id"], hashlib.sha256(it["payload"]).hexdigest())
    for col, val in (("ref_tar_id", "x"), ("reason", "y" * 20), ("original_state", "VERIFIED")):
        with pytest.raises(pgwire.DatabaseError) as ei:
            with services.db.tenant_tx(c.tenant_id) as t:
                t.run(f"UPDATE vt.reg_requalification SET {col} = $2 WHERE requalification_id = $1", rid, val)
        assert ei.value.sqlstate == "42501"
    with services.db.tenant_tx(c.tenant_id) as t:  # clear the synthetic RUNNING row through the allowed path
        t.run("UPDATE vt.reg_requalification SET status = 'ABORTED', completed_at = now() "
              "WHERE requalification_id = $1", rid)


# ------------------------------------------------------------------ independent verifier on the requalified record
def _export(lab_env, double, monkeypatch, tenant_id, iid, out: Path):
    from veritrace import cli
    from test_mec04_binding import _cli_env
    _cli_env(monkeypatch, lab_env, double)
    assert cli.main(["registry", "export-commitment", "--tenant-id", tenant_id, "--intent-id", iid,
                     "--out", str(out)]) == 0
    return json.loads((out / "intent.json").read_text())


def _verify_commitment(trust: dict, out: Path, meta: dict, *extra) -> tuple[int, dict]:
    tp = out / "trust.json"
    tp.write_text(json.dumps(trust))
    rep = out / "report.json"
    proc = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "verify-commitment", "--trust", str(tp),
                           "--tar-id", meta["tar_id"], "--registry-version", str(meta["registry_version"]),
                           "--payload", str(out / "payload.bin"), "--write-response", str(out / "write-response.json"),
                           "--format", "json", "--out", str(rep), *extra], capture_output=True,
                          env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}, timeout=120)
    return proc.returncode, json.loads(rep.read_text()) if rep.exists() else {"stderr": proc.stderr.decode()}


def test_export_commitment_is_exact_and_read_only(lab_env, services, double, monkeypatch, tmp_path):
    c, iid, d = invalid_calibration(services, double)
    before = snapshot(services, c.tenant_id, iid)
    meta = _export(lab_env, double, monkeypatch, c.tenant_id, iid, tmp_path)
    assert meta["state"] == "INVALID" and meta["tar_id"] == d["tar_id"] and meta["dispatch_attempts"] == 1
    assert (tmp_path / "payload.bin").read_bytes() == before["intent"]["payload"]
    assert meta["payload_sha256"] == hashlib.sha256(before["intent"]["payload"]).hexdigest()
    assert json.loads((tmp_path / "write-response.json").read_text())["id"] == d["tar_id"]
    assert snapshot(services, c.tenant_id, iid) == before
    from veritrace import cli
    with pytest.raises(SystemExit):
        cli.main(["registry", "export-commitment", "--tenant-id", str(uuid.uuid4()), "--intent-id", iid,
                  "--out", str(tmp_path / "x")])


def test_independent_verifier_requalifies_the_commitment_as_simulated_only(lab_env, services, double, monkeypatch,
                                                                           tmp_path):
    c, iid, _ = invalid_calibration(services, double)
    meta = _export(lab_env, double, monkeypatch, c.tenant_id, iid, tmp_path)
    reqs = _double_requests(double)
    code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, meta, "--profile", "simulated-anchor")
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED") and rep["genuine_anchoring"] is False, rep
    checks = {x["id"]: x["outcome"] for x in rep["checks"]}
    assert [k for k in checks if "registry" in k] and \
        all(v == "VALID" for k, v in checks.items() if "registry" in k and rep["checks"]), checks
    code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, meta)  # default anchored profile
    assert code != 0 and rep["disposition"] != "VERIFIED" and rep["genuine_anchoring"] is False
    after = _double_requests(double)
    assert (after["tar_posts"], after["tar_puts"], after["transactions"]) == \
        (reqs["tar_posts"], reqs["tar_puts"], reqs["transactions"])


def test_independent_verifier_does_not_trust_a_mismatching_registry(lab_env, services, double, monkeypatch, tmp_path):
    c, iid, _ = invalid_calibration(services, double)
    meta = _export(lab_env, double, monkeypatch, c.tenant_id, iid, tmp_path)
    for mode, want in (("raw_trailing_newline", "FAILED"), ("raw_quoted_mislabelled", "FAILED"),
                       ("raw_json_regardless_of_accept", "INCONCLUSIVE"), ("raw_wrong_media_type", "INCONCLUSIVE")):
        double.set_fault(mode)
        try:
            code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, meta, "--profile", "simulated-anchor")
        finally:
            double.set_fault("normal")
        assert rep["disposition"] == want, (mode, rep["disposition"])
    tampered = tmp_path / "payload.bin"
    tampered.write_bytes(tampered.read_bytes() + b" ")
    code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, meta, "--profile", "simulated-anchor")
    assert rep["disposition"] == "FAILED"


def test_independent_verifier_rejects_a_wrong_version(lab_env, services, double, monkeypatch, tmp_path):
    c, iid, _ = invalid_calibration(services, double)
    meta = _export(lab_env, double, monkeypatch, c.tenant_id, iid, tmp_path)
    code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, dict(meta, registry_version=2),
                                   "--profile", "simulated-anchor")
    assert (code, rep.get("disposition")) == (1, "FAILED"), rep
    registry = next(c for c in rep["checks"] if c["id"] == "commitment_1_registry_crosscheck")
    assert (registry["outcome"], registry["reason"]) == ("INVALID", "REGISTRY_MISMATCH")


def test_independent_verifier_returns_structured_verdict_for_registry_404(
        lab_env, services, double, monkeypatch, tmp_path):
    c, iid, _ = invalid_calibration(services, double)
    meta = _export(lab_env, double, monkeypatch, c.tenant_id, iid, tmp_path)
    monkeypatch.delitem(double.state.tars, meta["tar_id"])
    code, rep = _verify_commitment(trust_doc(lab_env, double), tmp_path, meta, "--profile", "simulated-anchor")
    assert (code, rep.get("disposition")) == (1, "FAILED"), rep
    registry = next(c for c in rep["checks"] if c["id"] == "commitment_1_registry_crosscheck")
    assert (registry["outcome"], registry["reason"]) == ("INVALID", "REGISTRY_MISMATCH")
    assert registry["observed"]["version_raw_http_status"] == 404
    assert not rep["genuine_anchoring"]


# ------------------------------------------------------------------ migration 0005
MIGRATION_HASHES_6B68684 = {
    "0001_foundation.sql": "8e0491185d3b9e0c58c6ae5c9cc61225e2653950af22f7c58da988919550c75c",
    "0003_chain_binding.sql": "d4a56ee52833cc2855adee17545ddad9816e38a716da31e1d11e7b2656b160ba",
    "0004_admin_lookup_grant.sql": "ab04bec1832b1b21e3eadef972b4610e8fe20fd89e432fec7fca35ee1920d2d3",
}


def test_historical_migrations_0001_to_0004_are_byte_identical():
    for name, digest in MIGRATION_HASHES_6B68684.items():
        assert hashlib.sha256((ROOT / "src/veritrace/migrations" / name).read_bytes()).hexdigest() == digest, name
    names = sorted(p.name for p in (ROOT / "src/veritrace/migrations").glob("0*.sql"))
    assert names[:4] == ["0001_foundation.sql", "0002_upstream_kind.sql", "0003_chain_binding.sql",
                         "0004_admin_lookup_grant.sql"] and \
        [n for n in names[4:] if n < "0006"] == ["0005_registry_requalification.sql"]  # MEC05 adds 0006+


def test_upgrade_from_published_mec04_01_applies_0005_only(lab_env):
    from conftest import _psql
    from veritrace.db import migrate, pgwire
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)",
          "CREATE DATABASE veritrace_upgrade OWNER veritrace_owner TEMPLATE template0",
          "GRANT CONNECT ON DATABASE veritrace_upgrade TO veritrace_app")
    conn = pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database="veritrace_upgrade",
                          password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"])
    real = migrate.discover
    try:
        migrate.discover = lambda: [m for m in real() if m.version <= 4]
        assert migrate.upgrade(conn) == [1, 2, 3, 4]
    finally:
        migrate.discover = real
    tid = str(uuid.uuid4())
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    conn.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,'kept5','kept5')", (tid,))
    conn.execute("COMMIT")
    # MEC05: this test pins the MEC04.01 -> 0005 step; 0006 is covered by
    # test_mec05_database.test_upgrade_from_published_mec04_02_applies_0006_only.
    migrate.discover = lambda: [m for m in real() if m.version <= 5]
    try:
        assert migrate.upgrade(conn) == [5]
        assert migrate.upgrade(conn) == []
        st = migrate.status(conn)
        assert st["current"] and st["head"] == 5 and st["applied"] == [1, 2, 3, 4, 5]
        assert str(conn.execute("SELECT vt.admin_tenant_by_slug('kept5') AS t").one()["t"]) == tid
        rls = conn.execute("SELECT relrowsecurity AND relforcerowsecurity AS ok FROM pg_class "
                           "WHERE oid = 'vt.reg_requalification'::regclass").one()
        assert rls["ok"] is True
        priv = conn.execute(
            "SELECT has_table_privilege('veritrace_app','vt.reg_requalification','SELECT') AS s, "
            "has_table_privilege('veritrace_app','vt.reg_requalification','INSERT') AS i, "
            "has_table_privilege('veritrace_app','vt.reg_requalification','DELETE') AS d, "
            "has_table_privilege('veritrace_app','vt.reg_requalification','TRUNCATE') AS tr, "
            "has_column_privilege('veritrace_app','vt.reg_requalification','outcome','UPDATE') AS uo, "
            "has_column_privilege('veritrace_app','vt.reg_requalification','ref_tar_id','UPDATE') AS ur, "
            "has_column_privilege('veritrace_app','vt.reg_requalification','reason','UPDATE') AS ue, "
            "has_function_privilege('public','vt.requalification_guard()','EXECUTE') AS pub").one()
        assert (priv["s"], priv["i"], priv["uo"]) == (True, True, True)
        assert not any((priv["d"], priv["tr"], priv["ur"], priv["ue"], priv["pub"]))
        super_ = conn.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'veritrace_app'").one()
        assert not super_["rolsuper"] and not super_["rolbypassrls"]
        conn.execute("UPDATE vt_meta.schema_migration SET sha256 = 'tampered' WHERE version = 5")
        with pytest.raises(migrate.MigrationError, match="drift"):
            migrate.upgrade(conn)
    finally:
        migrate.discover = real
    conn.close()
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)")


# ------------------------------------------------------------------ HTTP authority (module-scoped server last)
def test_http_requalification_authority(lab_env, double, http_app):
    from veritrace.api import Services
    from test_http import call, token
    double.set_fault("normal")
    s = Services(make_settings(lab_env, double))
    try:
        c, iid, _ = invalid_calibration(s, double)
    finally:
        s.db.close()
    base = http_app["base"]
    path = f"/api/v1/registry/intents/{iid}/requalifications"
    for role in ("auditor", "forensic", "orgadmin"):
        st, body, _ = call(base, "POST", path, token(base, "t-alpha", role), body={"reason": REASON})
        assert st == 404, (role, st, body)  # resource-scoped denial: no discovery (same as reconcile)
    st, _, _ = call(base, "POST", path, None, body={"reason": REASON})
    assert st == 401
    st, _, _ = call(base, "POST", path, token(base, "t-bravo", "custodian"), body={"reason": REASON})
    assert st == 404
    cust = token(base, "t-alpha", "custodian")
    st, body, _ = call(base, "POST", path, cust, body={"reason": "x"})
    assert st == 400
    st, body, _ = call(base, "POST", path, cust, body={"reason": REASON})
    assert st == 201, body
    r = json.loads(body)
    assert r["outcome"] == "REQUALIFIED_SIMULATED" and r["dispatches_before"] == r["dispatches_after"]
    st, body, _ = call(base, "GET", f"/api/v1/registry/intents/{iid}", token(base, "t-alpha", "auditor"))
    d = json.loads(body)
    assert st == 200 and d["state"] == "INVALID" and d["requalifications"][0]["requalification_id"] == \
        r["requalification_id"] and d["disposition"]["genuine"] is False
