"""P28 BCBCTI read-only observation and reconciliation (PRB-CL-12, PRB-CL-13).

The upstream is a labelled loopback TEST DOUBLE that serves the TAXII 2.1 status and manifest shapes recorded in
P04.02.02. It accepts GET only: any other method is counted and answered 405, and the tests assert that none
arrived (the read-only boundary).
"""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit, parse_qs

import pytest
import uvicorn

from conftest import make_settings
from test_http import PW, call, token
from veritrace import cli
from veritrace.api import create_app

TAXII = "application/taxii+json;version=2.1"


class Double:
    def __init__(self):
        self.status, self.manifest, self.non_get, self.requests = {}, {}, 0, []
        self.artifacts = {}  # content-addressed objects: token -> exact bytes served at /objects/{token}.json

    def serve(self):
        double = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, doc=None, media=TAXII):
                body = b"" if doc is None else json.dumps(doc).encode()
                self.send_response(code)
                if doc is not None:
                    self.send_header("Content-Type", media)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                u = urlsplit(self.path)
                double.requests.append(u.path)
                parts = u.path.strip("/").split("/")
                if parts[:2] == ["api", "status"] and len(parts) == 3:
                    doc = double.status.get(parts[2])
                    return self._send(200, doc) if doc else self._send(404)
                if parts[:2] == ["api", "collections"] and len(parts) == 4 and parts[3] == "manifest":
                    entries = double.manifest.get(parts[2])
                    return self._send(200, {"more": False, "objects": entries}) if entries is not None \
                        else self._send(404, {"title": "not found"})
                if parts[0] == "objects" and len(parts) == 2 and parts[1].endswith(".json"):
                    blob = double.artifacts.get(parts[1][:-5])
                    if blob is None:
                        return self._send(404)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(blob)))
                    self.end_headers()
                    return self.wfile.write(blob)
                return self._send(404)

            def _refuse(self):
                double.non_get += 1
                self._send(405)

            do_POST = do_PUT = do_DELETE = do_PATCH = _refuse  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_port}"


@pytest.fixture(scope="module")
def bcbcti(lab_env, double):
    up = Double()
    url = up.serve()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    settings = make_settings(lab_env, double, bind_port=port, bcbcti_base_url=url,
                             bcbcti_upstream_kind="TEST_DOUBLE", bcbcti_collections=["shared-intel"])
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_config=None))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(.05)
    yield {"base": f"http://127.0.0.1:{port}", "up": up}
    server.should_exit = True
    up.httpd.shutdown()


def _users(lab_env, base):
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    sfx = uuid.uuid4().hex[:8]
    out = {}
    for key, role in (("worker", "ACT-WORKER"), ("cti", "ACT-CTI"), ("analyst", "ACT-ANALYST")):
        name = f"p28-{key}-{sfx}"
        cli.create_principal(lab_env["owner"], tenant, name, name, [role], PW.format(t="t-alpha", u=name))
        out[key] = token(base, "t-alpha", name)
    return out


def test_prb_cl_12_status_is_observed_read_only_and_retained(lab_env, bcbcti):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    sid = str(uuid.uuid4())
    obj = f"indicator--{uuid.uuid4()}"
    up.status[sid] = {"id": sid, "status": "complete", "total_count": 1, "success_count": 1, "failure_count": 0,
                      "pending_count": 0, "successes": [{"id": obj, "version": "2026-12-01T00:00:00.000Z",
                                                         "x_bcbcti_registry_receipt_id": "rcpt-1"}],
                      "failures": [], "pendings": []}
    body = {"status_id": sid, "expected": [{"id": obj, "version": "2026-12-01T00:00:00.000Z"}]}
    assert call(base, "POST", "/api/v1/bcbcti/status-tracking", tok["analyst"], body)[0] in (403, 404)
    status, resp, _ = call(base, "POST", "/api/v1/bcbcti/status-tracking", tok["worker"], body)
    assert status == 200, (status, resp[:300])
    data = json.loads(resp)["data"]
    assert data["upstream_kind"] == "TEST_DOUBLE" and data["final"]["aggregate"] == "MANIFEST_PENDING"
    assert data["resend_performed"] is False and up.non_get == 0
    status, resp, _ = call(base, "GET", f"/api/v1/bcbcti/status-tracking/{data['tracking_id']}", tok["cti"])
    assert status == 200, resp[:200]
    obs = json.loads(resp)["data"]["observations"]
    assert len(obs) == data["polls"] and obs[-1]["upstream_kind"] == "TEST_DOUBLE"
    assert obs[-1]["aggregate"] == "MANIFEST_PENDING"
    missing = {"status_id": str(uuid.uuid4()), "expected": []}
    status, resp, _ = call(base, "POST", "/api/v1/bcbcti/status-tracking", tok["worker"], missing)
    assert status == 200 and json.loads(resp)["data"]["final"]["aggregate"] == "UNAVAILABLE"


def test_prb_cl_13_local_cti_version_reconciles_with_upstream_manifest(lab_env, bcbcti):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    sfx = uuid.uuid4().hex[:8]
    col, src = f"p28-col-{sfx}", f"p28-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": col, "name": "Local", "classification": "TLP:CLEAR"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": src, "name": "Feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    v = "2026-12-01T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": v,
            "modified": v, "name": "x", "pattern": "[domain-name:value = 'p28.invalid']", "pattern_type": "stix",
            "valid_from": v}
    route = f"/api/v1/cti/collections/{col}/objects?source_id={src}&assertion_kind=REPORTED_INDICATOR"
    status, resp, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(),
                           {"Content-Type": "application/taxii+json; version=2.1"})
    key = json.loads(resp)["data"]["items"][0]["key"]
    rec = f"/api/v1/cti/objects/{quote(key, safe='')}/bcbcti-reconciliation"
    up.manifest["shared-intel"] = [{"id": stix["id"], "version": v, "date_added": v,
                                    "x_bcbcti_registry_tar_id": "urn:tar:eip155.31337:0xabc",
                                    "x_bcbcti_registry_receipt_id": "rcpt-9", "x_bcbcti_registry_version_id": 1}]
    status, resp, _ = call(base, "POST", rec, tok["cti"], {"upstream_collection": "shared-intel"})
    assert status == 200, (status, resp[:300])
    data = json.loads(resp)["data"]
    assert data["manifest_completeness"] == "COMPLETE" and data["upstream_kind"] == "TEST_DOUBLE"
    assert data["binding"]["binding"] == "INDETERMINATE"  # a manifest entry is never a verified TAR binding
    assert data["binding"]["reason"] == "OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION"
    up.manifest["shared-intel"] = [{**up.manifest["shared-intel"][0], "version": "2026-12-02T00:00:00.000Z"}]
    data = json.loads(call(base, "POST", rec, tok["cti"], {"upstream_collection": "shared-intel"})[1])["data"]
    assert data["binding"]["binding"] == "MISSING" and data["binding"]["reason"] == "EXACT_VERSION_ABSENT"
    assert data["binding"]["substituted_latest"] is False
    status, resp, _ = call(base, "POST", rec, tok["cti"], {"upstream_collection": "not-in-profile"})
    assert status == 200 and json.loads(resp)["data"]["manifest_completeness"] == "BLOCKED"
    assert up.non_get == 0


def test_prb_cl_12_bcbcti_target_must_be_loopback_and_feature_off_when_unset(lab_env, double, http_app):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        make_settings(lab_env, double, bcbcti_base_url="http://203.0.113.5:8080")
    base = http_app["base"]   # the standard fixture has no BCBCTI configuration
    tok = _users(lab_env, base)
    status, body, _ = call(base, "POST", "/api/v1/bcbcti/status-tracking", tok["worker"],
                           {"status_id": str(uuid.uuid4()), "expected": []})
    assert status == 503 and json.loads(body)["error"]["detail"]["reason"] == "BCBCTI_NOT_CONFIGURED"


def test_prb_cl_21_reconciliation_verifies_the_content_addressed_artifact(lab_env, bcbcti):
    """BCBCTI_VERIFICATION_SPECIFICATION step 4: resolve the artifact, reproduce the canonical STIX checksum and
    compare it with the artifact hash; the artifact digest is reported separately from the outer TAR."""
    import base64
    import hashlib

    from veritrace_math import jcs

    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    sfx = uuid.uuid4().hex[:8]
    col, src = f"p28a-col-{sfx}", f"p28a-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": col, "name": "Local", "classification": "TLP:CLEAR"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": src, "name": "Feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    v = "2026-12-01T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": v,
            "modified": v, "name": "artifact", "pattern": "[domain-name:value = 'p28a.invalid']",
            "pattern_type": "stix", "valid_from": v}
    route = f"/api/v1/cti/collections/{col}/objects?source_id={src}&assertion_kind=REPORTED_INDICATOR"
    status, resp, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(),
                           {"Content-Type": "application/taxii+json; version=2.1"})
    key = json.loads(resp)["data"]["items"][0]["key"]
    canonical = jcs.canonicalize_value(stix)
    token_ = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode()
    up.manifest["shared-intel"] = [{"id": stix["id"], "version": v, "date_added": v,
                                       "x_bcbcti_registry_tar_id": "urn:tar:eip155.31337:0xdef",
                                       "x_bcbcti_registry_receipt_id": "rcpt-a", "x_bcbcti_registry_version_id": 1}]
    rec = f"/api/v1/cti/objects/{quote(key, safe='')}/bcbcti-reconciliation"

    def reconcile():
        status, resp, _ = call(base, "POST", rec, tok["cti"], {"upstream_collection": "shared-intel"})
        assert status == 200, (status, resp[:300])
        return json.loads(resp)["data"]

    # 1. Artifact absent upstream: the manifest entry alone never verifies the object content.
    data = reconcile()
    assert f"/objects/{token_}.json" in up.requests
    assert data["artifact"]["result"] == "UNAVAILABLE" and data["artifact"]["token"] == token_
    assert data["binding"]["binding"] == "INDETERMINATE"
    # 2. The exact canonical bytes are served: the artifact checksum reproduces the local STIX version.
    up.artifacts[token_] = canonical
    data = reconcile()
    assert data["artifact"]["result"] == "VALID" and data["artifact"]["reason"] == "CONTENT_ADDRESS_MATCH"
    assert data["artifact"]["stix_id"] == stix["id"] and data["artifact"]["stix_version"] == v
    assert data["binding"]["binding"] == "INDETERMINATE"      # TAR/chain binding still needs M12 (outer TAR separate)
    assert data["binding"]["tar_id"] == "urn:tar:eip155.31337:0xdef"
    # 3. Different bytes at the content address: the binding is blocked, never reported as pending.
    up.artifacts[token_] = canonical.replace(b"p28a.invalid", b"p28b.invalid")
    data = reconcile()
    assert data["artifact"]["result"] == "INVALID" and data["artifact"]["reason"] == "CONTENT_ADDRESS_MISMATCH"
    assert data["binding"]["binding"] == "BLOCKED" and data["binding"]["reason"] == "ARTIFACT_CONTENT_MISMATCH"
    assert up.non_get == 0
