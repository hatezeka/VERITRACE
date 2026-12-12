"""BCB-03 / BCB-04: a BCBCTI manifest entry's TAR is resolved through the integrated Registry and bound to the chain.

Before: reconciliation stopped at ``INDETERMINATE OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`` even when
the manifest named a real TAR (AUTH-06, 12 December 2026). The Getting Started guide (p.2 steps 5 and 6) asks to
resolve the per-entry TAR reference via the Registry and to verify the checksum against the TAR.

Here the BCBCTI upstream is the test module's TAXII double and the Registry and chain are the labelled Registry TEST
DOUBLE (``double`` fixture). Each TAR is created in that Registry exactly as genuine BCBCTI creates it (wrapper shape
recorded in docs/evidence/P04.02/RESULTS.json: ``@type`` ``stixBundle`` with one STIX ``artifact`` whose
``hashes.SHA-256`` is the Base64 SHA-256 of the RFC 8785 STIX object). Because the Registry is a TEST DOUBLE the best
possible result is VERIFIED_SIMULATED, never VERIFIED.
"""

from __future__ import annotations

import base64
import json
import urllib.request
import uuid
from urllib.parse import quote

from test_cloud_p28_bcbcti import Double, _users, bcbcti  # noqa: F401 - fixtures and helpers
from test_http import call
from veritrace_soc.common import digest

COLLECTION = "shared-intel"


def _ingest(base, tok):
    sfx = uuid.uuid4().hex[:8]
    col, src = f"b03-col-{sfx}", f"b03-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": col, "name": "Local", "classification": "TLP:CLEAR"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": src, "name": "Feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    v = "2026-12-12T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": v,
            "modified": v, "name": "b03", "pattern": "[domain-name:value = 'b03.invalid']", "pattern_type": "stix",
            "valid_from": v}
    route = f"/api/v1/cti/collections/{col}/objects?source_id={src}&assertion_kind=REPORTED_INDICATOR"
    status, resp, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(),
                           {"Content-Type": "application/taxii+json; version=2.1"})
    assert status in (200, 201, 202), resp[:300]
    item = json.loads(resp)["data"]["items"][0]
    return stix, item["key"], digest(stix).split(":", 1)[1]   # SHA-256 of the RFC 8785 object, as stored


def _wrapper(digest_hex: str, artifact_base: str = "http://127.0.0.1:18080") -> bytes:
    raw = bytes.fromhex(digest_hex)
    token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    doc = {"@context": "urn:tar:...", "@type": "stixBundle", "version": "2.1",
           "bundle": {"objects": [{"url": f"{artifact_base}/objects/{token}.json",
                                   "hashes": {"SHA-256": base64.b64encode(raw).decode()},
                                   "mime_type": "application/stix+json;version=2.1", "type": "artifact",
                                   "id": f"artifact--{uuid.uuid4()}"}],
                      "type": "bundle", "id": f"bundle--{uuid.uuid4()}"}}
    return json.dumps(doc, separators=(",", ":")).encode()


def _create_tar(double, body: bytes) -> dict:
    req = urllib.request.Request(double.registry_url + "/api/v1/TAR", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status == 201
        return json.loads(r.read())


def _entry(stix, tar_id, receipt, version_id=1):
    return {"id": stix["id"], "version": stix["modified"], "date_added": stix["modified"],
            "x_bcbcti_registry_tar_id": tar_id, "x_bcbcti_registry_receipt_id": receipt,
            "x_bcbcti_registry_version_id": version_id}


def _reconcile(base, tok, key):
    rec = f"/api/v1/cti/objects/{quote(key, safe='')}/bcbcti-reconciliation"
    status, resp, _ = call(base, "POST", rec, tok["cti"], {"upstream_collection": COLLECTION})
    assert status == 200, (status, resp[:400])
    return json.loads(resp)["data"]


def test_bcb03_tar_of_the_exact_object_is_bound_to_registry_and_chain(lab_env, bcbcti, double):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    stix, key, digest_hex = _ingest(base, tok)
    env = _create_tar(double, _wrapper(digest_hex))
    up.manifest[COLLECTION] = [_entry(stix, env["id"], env["receipt"])]
    data = _reconcile(base, tok, key)
    b = data["binding"]
    assert b["binding"] == "VERIFIED_SIMULATED", b          # TEST DOUBLE Registry: never VERIFIED
    assert b["reason"] == "M12_REGISTRY_AND_CHAIN_VERIFIED"
    m = b["m12"]
    assert m["classification"] == "VERIFIED_INTEGRITY" and m["upstream_kind"] == "TEST_DOUBLE"
    assert m["tar_id"] == env["id"] and m["registry_version"] == 1
    assert m["wrapper"]["profile_type"] == "stixBundle" and m["wrapper"]["object_references"] == 1
    assert m["payload_sha256"] == env["checksum"][2:].lower()
    assert m["chain"]["contract_identity"] == "MATCHES_PINNED_CODE"
    assert up.non_get == 0


def test_bcb03_tar_that_does_not_reference_the_object_fails(lab_env, bcbcti, double):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    stix, key, _digest = _ingest(base, tok)
    env = _create_tar(double, _wrapper("ab" * 32))           # a genuine TAR, but for some other object
    up.manifest[COLLECTION] = [_entry(stix, env["id"], env["receipt"])]
    b = _reconcile(base, tok, key)["binding"]
    assert b["binding"] == "FAILED" and b["reason"] == "TAR_DOES_NOT_REFERENCE_OBJECT", b
    assert b["m12"]["wrapper"]["object_references"] == 0


def test_bcb03_manifest_receipt_that_the_registry_does_not_confirm_fails(lab_env, bcbcti, double):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    stix, key, digest_hex = _ingest(base, tok)
    env = _create_tar(double, _wrapper(digest_hex))
    up.manifest[COLLECTION] = [_entry(stix, env["id"], str(uuid.uuid4()))]   # receipt not issued for this TAR
    b = _reconcile(base, tok, key)["binding"]
    assert b["binding"] == "FAILED" and b["reason"] == "REGISTRY_MISMATCH", b


def test_bcb03_unknown_tar_stays_indeterminate_never_verified(lab_env, bcbcti, double):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    stix, key, _digest = _ingest(base, tok)
    unknown = "urn:tar:eip155.31337:0x" + "12" * 20
    up.manifest[COLLECTION] = [_entry(stix, unknown, str(uuid.uuid4()))]
    b = _reconcile(base, tok, key)["binding"]
    assert b["binding"] == "INDETERMINATE" and b["reason"] == "OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION"
    assert b["m12"]["result"] == "INDETERMINATE" and b["m12"]["reason"] == "REGISTRY_TAR_NOT_FOUND"


def test_bcb03_tar_on_another_chain_or_later_version_is_not_judged(lab_env, bcbcti, double):
    base, up = bcbcti["base"], bcbcti["up"]
    tok = _users(lab_env, base)
    stix, key, digest_hex = _ingest(base, tok)
    env = _create_tar(double, _wrapper(digest_hex))
    other_chain = env["id"].replace("eip155.31337:", "eip155.127823:")
    up.manifest[COLLECTION] = [_entry(stix, other_chain, env["receipt"])]
    b = _reconcile(base, tok, key)["binding"]
    assert b["binding"] == "INDETERMINATE" and b["m12"]["reason"] == "TAR_CHAIN_NOT_CONFIGURED"
    up.manifest[COLLECTION] = [_entry(stix, env["id"], env["receipt"], version_id=2)]
    b = _reconcile(base, tok, key)["binding"]
    assert b["binding"] == "INDETERMINATE" and b["m12"]["reason"] == "TAR_UPDATE_VERSION_NOT_SUPPORTED"


def test_bcb03_wrapper_check_on_the_recorded_genuine_bcbcti_tar():
    """Offline, on genuine data recorded in P04.02 (genuine BCBCTI, Registry and Anvil, block 18): SHA-256 of the
    stored wrapper bytes is the on-chain checksum, and the wrapper's artifact hash is our RFC 8785 digest of the
    submitted object. A different digest is not referenced."""
    import hashlib
    from pathlib import Path

    from veritrace import bcbcti_m12
    from veritrace_soc.common import canonical

    ev = Path(__file__).resolve().parents[2] / "docs" / "evidence" / "P04.02"
    rec = json.loads((ev / "RESULTS.json").read_text())["commitment"]
    obj = json.loads((ev / "SYNTHETIC_FIXTURES.json").read_text())[0]["object"]
    wrapper = rec["wrapperUtf8"].encode()
    assert "0x" + hashlib.sha256(wrapper).hexdigest() == rec["tx"]["onchainChecksum"]
    ok = bcbcti_m12._wrapper_references(wrapper, hashlib.sha256(canonical(obj)).hexdigest())
    assert ok == {"profile_type": "stixBundle", "artifacts": 1, "object_references": 1, "problem": None}
    assert bcbcti_m12._wrapper_references(wrapper, "00" * 32)["object_references"] == 0
    dup = b'{"@type":"stixBundle","@type":"x","bundle":{"objects":[]}}'
    assert bcbcti_m12._wrapper_references(dup, "00" * 32)["problem"].startswith("wrapper is not strict JSON")
