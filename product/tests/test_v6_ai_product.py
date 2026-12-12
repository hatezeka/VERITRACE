"""v6 (laboratory): NLP extraction and ML inference executed by the product, with the ENT-MODEL lifecycle.

Before v6 the product exposed no NLP route, and every ML request ended MODEL_UNAVAILABLE because the worker loaded
no model (``test_durable_ai_execution``). These tests drive both disciplines through the HTTP API, the shared
admission queue and the worker, and check the guards: grants, digests, separation of duties, the database lifecycle
guard, and a tampered model bundle.
"""

import hashlib
import json
import socket
import threading
import time
import uuid

import pytest
import uvicorn

from conftest import TEST_DB, _psql, make_settings
from test_http import PW, call, token
from veritrace import cli
from veritrace.api import create_app
from veritrace.db.pool import Tx
from veritrace_ai.contracts import validate_result

ROLE = "vt_ml_qualification_worker"  # the only analysis-worker login the test cluster's pg_hba admits
TEXT = (b"Incident note (synthetic). Host WS-17 connected to 203.0.113.45 over port 4444. The file invoice.exe with "
        b"SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 was dropped. "
        b"The attacker did not exploit CVE-2024-3400.\n")


@pytest.fixture(scope="module")
def v6(lab_env):
    root = lab_env["owner"]
    slug = f"v6-ai-{uuid.uuid4().hex[:6]}"
    tenant = cli.create_tenant(root, slug, "v6 analysis fixture")
    cli.provision_lab_keys(root, lab_env["data"], tenant)
    for user, roles in (("forensic", ["ACT-FORENSIC", "ACT-COLLECTOR"]), ("auditor", ["ACT-AUDITOR"]),
                        ("analyst", ["ACT-ANALYST"]), ("analyst-2", ["ACT-ANALYST"]),
                        ("soc-manager", ["ACT-SOC-MANAGER"]), ("other-forensic", ["ACT-FORENSIC"])):
        cli.create_principal(root, tenant, user, user, roles, PW.format(t=slug, u=user))
    password = uuid.uuid4().hex
    created = root.execute("SELECT 1 AS x FROM pg_roles WHERE rolname = $1", (ROLE,)).one() is None
    _psql(TEST_DB, *([f"CREATE ROLE {ROLE} LOGIN"] if created else []),
          f"ALTER ROLE {ROLE} PASSWORD $pw${password}$pw$", f"GRANT CONNECT ON DATABASE {TEST_DB} TO {ROLE}",
          f"GRANT veritrace_app, veritrace_admission_worker TO {ROLE}")
    app = create_app(make_settings(lab_env, ai_admission_worker_user=ROLE, ai_admission_worker_password=password))
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, proxy_headers=False))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(.05)
        assert server.started
        s = app.state.services
        cli._tx(root)
        root.execute("SET LOCAL ROLE veritrace_definer")
        previous = root.execute("SELECT * FROM vt_adm.global_config").one()
        s.admission.set_global_config(Tx(root), max_running=2, max_queued=50, lease_seconds=120, max_attempts=2,
                                      actor="v6-test")
        s.admission.set_tenant_quota(Tx(root), tenant_id=tenant, max_running=1, max_queued=10, byte_budget=8 << 20,
                                     window_seconds=600, max_job_bytes=256 << 10, max_run_seconds=90, actor="v6-test")
        root.execute("COMMIT")
        try:
            yield {"s": s, "base": base, "slug": slug, "tenant": tenant, "root": root, "data": lab_env["data"],
                   "tok": {u: token(base, slug, u) for u in ("forensic", "auditor", "analyst", "analyst-2",
                                                             "soc-manager", "other-forensic")}}
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            if created:  # leave the cluster as found: test_durable_ai_execution creates this login itself
                _psql(TEST_DB, f"REVOKE CONNECT ON DATABASE {TEST_DB} FROM {ROLE}",
                      f"DROP OWNED BY {ROLE}", f"DROP ROLE {ROLE}")
            if previous is not None:
                cli._tx(root)
                root.execute("SET LOCAL ROLE veritrace_definer")
                s.admission.set_global_config(Tx(root), max_running=previous["max_running"],
                                              max_queued=previous["max_queued"],
                                              lease_seconds=previous["lease_seconds"],
                                              max_attempts=previous["max_attempts"], actor="v6-test-restore")
                root.execute("COMMIT")


def _evidence(f, raw, media):
    st, body, _ = call(f["base"], "POST", f"/api/v1/evidence?source_id=v6&media_type={media}", f["tok"]["forensic"],
                       raw, {"Idempotency-Key": uuid.uuid4().hex})
    assert st == 201, body
    eid = json.loads(body)["evidence_id"]
    f["s"].evidence.seal(f["tenant"], eid, correlation_id="v6-seal")
    return eid


def _drain(execution):
    """Run the worker until the queue is empty. Earlier test modules may leave queued admissions of their own; the
    worker finishes those too (as FAILED when their job record no longer matches), so callers check their job."""
    n = 0
    while execution.run_once():
        n += 1
    return n


def test_nlp_extraction_runs_in_the_product_with_grants_and_digest_checks(v6):
    f, s = v6, v6["s"]
    eid = _evidence(f, TEXT, "text/plain")
    route = f"/api/v1/ai/nlp/evidence/{eid}/extract"
    req = {"evidenceVersion": 1, "sha256": hashlib.sha256(TEXT).hexdigest(), "purpose": "triage", "caseId": "CASE-1"}
    assert call(f["base"], "POST", route, f["tok"]["auditor"], req)[0] == 403        # no CAP-19-01
    st, body, _ = call(f["base"], "POST", route, f["tok"]["forensic"], {**req, "sha256": "0" * 64})
    assert st == 400 and json.loads(body)["error"]["detail"]["reason"] == "CONTRADICTORY_EVIDENCE_DIGEST"
    assert call(f["base"], "POST", route, f["tok"]["forensic"], {**req, "extra": 1})[0] == 400
    st, body, headers = call(f["base"], "POST", route, f["tok"]["forensic"], req)
    assert st == 202, body
    queued = json.loads(body)
    job = queued["jobId"]
    assert queued["stateHistory"] == ["REQUESTED", "QUEUED"] and headers["location"] == f"/api/v1/ai/nlp/jobs/{job}"
    assert _drain(s.nlp_execution) >= 1
    st, body, _ = call(f["base"], "GET", f"/api/v1/ai/nlp/jobs/{job}", f["tok"]["forensic"])
    assert st == 200
    view = json.loads(body)
    r = view["result"]
    assert view["stateHistory"] == ["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY"]
    assert view["admissionState"] == "FINISHED"
    assert r["jobId"] == job and r["jobState"] == "RESULT_READY" and r["discipline"] == "NLP"
    assert validate_result(r, sources={(eid, "1"): TEXT.decode()}) == []
    assert r["inputRefs"] == [{"evidenceId": eid, "evidenceVersion": "1", "tenantId": f["tenant"],
                               "sha256": hashlib.sha256(TEXT).hexdigest()}]
    found = {(x["entityType"], x["surface"]) for x in r["findings"] if x.get("entityType")}
    assert {("IPV4", "203.0.113.45"), ("CVE", "CVE-2024-3400")} <= found
    for x in r["findings"]:
        assert x["findingClass"] in ("TEXTUAL_ASSERTION", "MODEL_INTERPRETATION")
        for span in x.get("supports", []):
            if span.get("kind") == "SPAN":
                assert TEXT[span["byteStart"]:span["byteEnd"]].decode() == x["surface"]
    # Another principal, even one allowed to extract, does not see the job.
    assert call(f["base"], "GET", f"/api/v1/ai/nlp/jobs/{job}", f["tok"]["other-forensic"])[0] == 404
    with s.db.tenant_tx(f["tenant"]) as t:
        assert t.one("SELECT count(*) AS n FROM vt.nlp_result WHERE job_id=$1", job)["n"] == 1
        stored = t.one("SELECT result_digest FROM vt.nlp_result WHERE job_id=$1", job)["result_digest"]
        assert bytes(stored).hex() == r["resultDigest"]
        assert t.one("SELECT count(*) AS n FROM vt.audit WHERE action='ai.result.published' AND resource_id=$1",
                     job)["n"] == 1


def test_nlp_job_is_cancelled_when_the_grant_changes_before_execution(v6):
    f, s = v6, v6["s"]
    eid = _evidence(f, b"Synthetic note: host 198.51.100.20 beaconed.\n", "text/plain")
    raw = b"Synthetic note: host 198.51.100.20 beaconed.\n"
    st, body, _ = call(f["base"], "POST", f"/api/v1/ai/nlp/evidence/{eid}/extract", f["tok"]["forensic"],
                       {"evidenceVersion": 1, "sha256": hashlib.sha256(raw).hexdigest(), "purpose": "p",
                        "caseId": "CASE-2"})
    assert st == 202
    job = json.loads(body)["jobId"]
    root = f["root"]
    cli._tx(root, f["tenant"])
    root.execute("UPDATE vt.membership SET version = version + 1 WHERE principal_id = "
                 "(SELECT principal_id FROM vt.principal WHERE username = 'forensic')")
    root.execute("COMMIT")
    try:
        assert _drain(s.nlp_execution) >= 1
        with s.db.tenant_tx(f["tenant"]) as t:
            history = [r["state"] for r in t.q("SELECT state FROM vt.analysis_job_event WHERE job_id=$1 "
                                               "ORDER BY position", job)]
            assert history == ["REQUESTED", "QUEUED", "CANCELLED"]
            assert t.one("SELECT count(*) AS n FROM vt.nlp_result WHERE job_id=$1", job)["n"] == 0
    finally:
        f["tok"]["forensic"] = token(f["base"], f["slug"], "forensic")


def test_ml_model_lifecycle_and_inference_with_a_synthetic_model(v6):
    from veritrace.ai_models import bundle_dir, register_synthetic_model
    from veritrace_ai.ml import synthetic

    f, s, root = v6, v6["s"], v6["root"]
    with pytest.raises(SystemExit, match="may not submit"):
        register_synthetic_model(root, f["data"], f["tenant"], "forensic", model_id="m", version="1",
                                 algorithm="RANDOM_FOREST", units=600, seed=1)
    out = register_synthetic_model(root, f["data"], f["tenant"], "analyst", model_id="b01-synthetic", version="1",
                                   algorithm="RANDOM_FOREST", units=1500, seed=20261208)
    assert out["state"] == "CANDIDATE" and out["trainingDataClass"] == "SYNTHETIC"
    assert out["validation"]["split"] == "SEALED_TEST_OPENED_ONCE"
    ref = "sha256:" + out["validationSha256"]
    base, tok = f["base"], f["tok"]
    route = "/api/v1/ai/ml/models/b01-synthetic/1"
    models = json.loads(call(base, "GET", "/api/v1/ai/ml/models", tok["analyst"])[1])["models"]
    assert [m["state"] for m in models if m["modelId"] == "b01-synthetic"] == ["CANDIDATE"]
    assert call(base, "GET", "/api/v1/ai/ml/models", tok["auditor"])[0] == 200     # CAP-18-01 read (matrix)
    assert call(base, "GET", "/api/v1/ai/ml/models", tok["forensic"])[0] == 403

    # Inference before approval: MODEL_NOT_APPROVED, never a score.
    data = synthetic.generate(400, seed=99)
    i_anom = next(i for i, y in enumerate(data["labels"]) if y == 1)
    unit = data["units"][i_anom]
    raw = json.dumps(unit, ensure_ascii=False, indent=2).encode()
    uid = _evidence(f, raw, "application/json")
    body = {"unit": unit, "inputRefs": [{"evidenceId": uid, "evidenceVersion": "1",
                                         "sha256": hashlib.sha256(raw).hexdigest()}]}
    st, early, _ = call(base, "POST", f"{route}/infer", tok["analyst"], body)
    assert st == 404  # only APPROVED models are visible to inference
    # Lifecycle: candidate -> approved directly is refused; submitter may not approve; distinct approver may.
    assert call(base, "POST", f"{route}/transitions", tok["soc-manager"], {"state": "APPROVED", "evidenceRef": ref})[0] == 409
    assert call(base, "POST", f"{route}/transitions", tok["analyst-2"], {"state": "VALIDATED"})[0] == 400
    assert call(base, "POST", f"{route}/transitions", tok["forensic"], {"state": "VALIDATED", "evidenceRef": ref})[0] == 403
    st, b, _ = call(base, "POST", f"{route}/transitions", tok["analyst-2"], {"state": "VALIDATED", "evidenceRef": ref})
    assert st == 200 and json.loads(b)["state"] == "VALIDATED"
    assert call(base, "POST", f"{route}/transitions", tok["analyst"], {"state": "APPROVED", "evidenceRef": ref})[0] == 403
    st, b, _ = call(base, "POST", f"{route}/transitions", tok["soc-manager"], {"state": "APPROVED", "evidenceRef": ref})
    assert st == 200
    approved = json.loads(b)
    assert [h["state"] for h in approved["history"]] == ["CANDIDATE", "VALIDATED", "APPROVED"]
    # The database refuses a state change that skips its lifecycle event, and any identity change.
    with pytest.raises(Exception, match="lifecycle event|not an ENT-MODEL transition"):
        with s.db.tenant_tx(f["tenant"]) as t:
            t.run("UPDATE vt.ai_model SET state='RETIRED' WHERE model_id='b01-synthetic'")
    with pytest.raises(Exception):
        with s.db.tenant_tx(f["tenant"]) as t:
            t.run("UPDATE vt.ai_model SET algorithm='X' WHERE model_id='b01-synthetic'")

    # Inference on the approved model: a genuine model run on the exact vault unit.
    st, b, _ = call(base, "POST", f"{route}/infer", tok["analyst"], body)
    assert st == 202, b
    job = json.loads(b)["jobId"]
    assert _drain(s.ml_execution) >= 1
    st, b, _ = call(base, "GET", f"/api/v1/ai/results/{job}", tok["analyst"])
    assert st == 200
    r = json.loads(b)
    assert validate_result(r) == []
    assert r["jobId"] == job and r["stateHistory"][-1] == r["jobState"] and r["jobState"] in ("RESULT_READY", "ABSTAINED")
    assert r["model"]["runtime"] == "GENUINE_MODEL" and r["model"]["trainingData"] == "SYNTHETIC"
    assert r["model"]["manifestSha256"] == out["manifestSha256"]
    assert r["native"]["result"]["state"] in ("NORMAL", "ANOMALOUS", "UNCERTAIN")
    assert r["native"]["result"]["authority"] == "ADVISORY_ONLY"
    assert r["inputRefs"][0]["sha256"] == hashlib.sha256(raw).hexdigest()
    with s.db.tenant_tx(f["tenant"]) as t:
        row = t.one("SELECT state FROM vt.ml_result WHERE job_id=$1", job)
        assert row["state"] == r["native"]["result"]["state"]

    # A tampered bundle is never executed: the next request ends MODEL_UNAVAILABLE.
    model_json = bundle_dir(f["data"], f["tenant"], "b01-synthetic", "1") / "model.json"
    original = model_json.read_bytes()
    try:
        model_json.write_bytes(original.replace(b"{", b"{ ", 1))
        other_unit = data["units"][next(i for i, y in enumerate(data["labels"]) if y == 0)]
        raw2 = json.dumps(other_unit, ensure_ascii=False, indent=2).encode()
        uid2 = _evidence(f, raw2, "application/json")
        st, b, _ = call(base, "POST", f"{route}/infer", tok["analyst"],
                        {"unit": other_unit, "inputRefs": [{"evidenceId": uid2, "evidenceVersion": "1"}]})
        assert st == 202
        job2 = json.loads(b)["jobId"]
        assert _drain(s.ml_execution) >= 1
        r2 = json.loads(call(base, "GET", f"/api/v1/ai/results/{job2}", tok["analyst"])[1])
        assert r2["native"]["result"]["state"] == "MODEL_UNAVAILABLE" and not r2["findings"]
        assert r2["jobState"] == "UNAVAILABLE"
    finally:
        model_json.write_bytes(original)


def test_nlp_admission_without_a_job_record_is_finished_failed_not_retried(v6):
    """An admission whose job record is missing must not block the queue: it ends FAILED, nothing is extracted."""
    f, s = v6, v6["s"]
    ref = str(uuid.uuid4())
    with s.db.tenant_tx(f["tenant"]) as t:
        out = s.admission.submit(t, job_kind="NLP_EXTRACT", job_ref=ref, idempotency_key=f"orphan:{ref}",
                                 request_sha256=hashlib.sha256(ref.encode()).digest(), input_bytes=10, actor="v6-test")
        assert out.decision == "QUEUED"
        admission_id = out.admission_id
    assert _drain(s.nlp_execution) >= 1
    with s.db.tenant_tx(f["tenant"]) as t:
        status = s.admission.status(t, admission_id)
        assert status["state"] == "FINISHED" and status["outcome"] == "FAILED"
        assert status["outcome_reason"] == "JOB_RECORD_MISSING"
        assert t.one("SELECT count(*) AS n FROM vt.nlp_result WHERE job_id=$1", ref)["n"] == 0
