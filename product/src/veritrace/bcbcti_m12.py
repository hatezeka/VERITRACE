"""BCB-03 / BCB-04: resolve a BCBCTI manifest entry's TAR via the integrated Registry and bind it to the chain.

Getting Started guide v1.1 p.2 step 5: read the collection manifest, extract the per-entry TAR reference and resolve it
via the integrated Registry; step 6: verify the checksum against the TAR and inspect its StixBundle profile.

Before this module, ``veritrace.bcbcti_observation.reconcile`` stopped at ``INDETERMINATE
OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`` even when the manifest named a real TAR (AUTH-06).

What is checked, read-only (GET routes of the Registry and whitelisted JSON-RPC reads only):

1. The manifest's TAR identifier is ``urn:tar:eip155.<chain>:<address>`` on the chain this laboratory is configured
   for, at Registry version 1 (a CREATE). Other chains and later versions are not judged (INDETERMINATE).
2. ``GET /api/v1/TAR/version/raw/{tar}:1`` returns the exact bytes the Registry stored for the TAR. Genuine BCBCTI
   sends a ``stixBundle`` wrapper (docs/evidence/P04.02/RESULTS.json); its one STIX ``artifact`` carries
   ``hashes.SHA-256`` = Base64(SHA-256(RFC 8785 STIX object)). That value must equal this tenant's stored object
   digest, otherwise the TAR is not about this object (FAILED).
3. The product's own MEC04 observation (``RegistryGateway.observe``, the same code that verifies VERITRACE's own
   commitments) then checks the Registry references (version raw, receipt, receipt raw) against the manifest's TAR id,
   version and receipt, and binds SHA-256 of those raw bytes to the chain: pinned genesis, pinned runtime and creation
   code, the ``Updated(0, checksum)`` event, ``getChecksum(0)``, receipt and transaction.

The Registry commitment is SHA-256 of the raw stored bytes, not of their RFC 8785 form: that is the observed genuine
behaviour (P04.02), so no canonicalization is applied to the wrapper. The artifact URL is not fetched for this binding
(it returned 404 on the genuine laboratory, AUTH-06); the object is linked by its content digest instead.

Result: VERIFIED only when the Registry and chain are genuine (GENUINE_LAB, no TEST DOUBLE signal) and the BCBCTI
upstream is genuine; VERIFIED_SIMULATED when every check passed against a TEST DOUBLE; FAILED on a contradiction;
INDETERMINATE when the evidence cannot be completed. A manifest entry alone never yields VERIFIED.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from urllib.parse import quote

from .registry import commitment as C
from .registry.gateway import RegistryGateway
from .registry.transport import fetch_raw, read_only

FAILED_CLASSES = C.INVALID_CLASSES | {C.ON_CHAIN_MISMATCH, C.UPSTREAM_IDENTITY_CONFLICT}
PROFILE_TYPES = ("stixBundle", "StixBundle")


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON member")
    return dict(pairs)


def _wrapper_references(raw: bytes, object_digest_hex: str) -> dict:
    """Inspect the stored stixBundle wrapper; count artifacts whose SHA-256 equals the object's digest."""
    out = {"profile_type": None, "artifacts": 0, "object_references": 0, "problem": None}
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError) as e:
        out["problem"] = f"wrapper is not strict JSON: {e}"
        return out
    if not isinstance(doc, dict):
        out["problem"] = "wrapper is not a JSON object"
        return out
    out["profile_type"] = doc.get("@type")
    objects = (doc.get("bundle") or {}).get("objects") if isinstance(doc.get("bundle"), dict) else None
    if not isinstance(objects, list):
        out["problem"] = "wrapper has no bundle.objects list"
        return out
    for o in objects:
        if not isinstance(o, dict) or o.get("type") != "artifact":
            continue
        out["artifacts"] += 1
        value = (o.get("hashes") or {}).get("SHA-256") if isinstance(o.get("hashes"), dict) else None
        try:
            raw_hash = base64.b64decode(value, validate=True) if isinstance(value, str) else b""
        except (binascii.Error, ValueError):
            raw_hash = b""
        if len(raw_hash) == 32 and raw_hash.hex() == object_digest_hex:
            out["object_references"] += 1
    return out


def bind(db, settings, binding: dict, object_digest: str, bcbcti_kind: str) -> dict:
    """Return the reconciliation ``binding`` with an ``m12`` record and, when decided, a new binding/reason."""
    tar_id, version, receipt = binding.get("tar_id"), binding.get("tar_version"), binding.get("receipt_id")
    m12: dict = {"tar_id": tar_id, "registry_version": version, "receipt_id": receipt, "result": "INDETERMINATE"}

    def undecided(reason: str, **extra) -> dict:
        m12.update(reason=reason, **extra)
        return {**binding, "m12": m12}

    if not settings.registry_base_url or not settings.rpc_url:
        return undecided("M12_NOT_CONFIGURED")
    try:
        chain_id, _address = C.parse_tar_id(tar_id or "")
    except ValueError:
        return undecided("TAR_ID_MALFORMED")
    if chain_id != settings.chain_id:
        return undecided("TAR_CHAIN_NOT_CONFIGURED", tar_chain_id=chain_id, configured_chain_id=settings.chain_id)
    if version != 1:
        return undecided("TAR_UPDATE_VERSION_NOT_SUPPORTED")
    digest_hex = (object_digest or "").split(":", 1)[-1]
    with read_only():
        raw = fetch_raw(settings.registry_base_url, f"/api/v1/TAR/version/raw/{quote(tar_id, safe='')}:{version}",
                        timeout=settings.registry_timeout_seconds)
        if raw.status == "NOT_FOUND":
            return undecided("REGISTRY_TAR_NOT_FOUND")
        if raw.status != "OK":
            return undecided("REGISTRY_UNAVAILABLE", registry_raw_status=raw.status)
        payload = raw.body
        m12["payload_sha256"] = hashlib.sha256(payload).hexdigest()
        wrapper = _wrapper_references(payload, digest_hex)
        m12["wrapper"] = wrapper
        envelope = {"id": tar_id, "version": version, "checksum": "0x" + m12["payload_sha256"], "receipt": receipt}
        obs = RegistryGateway(db, settings).observe(tar_id, version, payload, envelope=envelope)
    cls = obs["classification"]
    m12.update(classification=cls, upstream_kind=obs.get("upstream_kind"),
               registry={k: obs["registry"].get(k) for k in ("outcome", "problems", "receipt_route_matches",
                                                             "version_raw_matches_payload", "history_sha256")},
               chain={"contract_identity": obs.get("contract_identity"), "block_number": obs.get("block_number"),
                      "block_hash": obs.get("block_hash"), "chain_index": obs.get("chain_index"),
                      "code_sha256": obs.get("code_sha256"),
                      "classification": obs["binding"]["classification"]})
    if wrapper["problem"] or wrapper["profile_type"] not in PROFILE_TYPES:
        m12.update(result="FAILED", reason="TAR_PROFILE_NOT_STIX_BUNDLE")
        return {**binding, "binding": "FAILED", "reason": m12["reason"], "m12": m12}
    if wrapper["object_references"] == 0:
        m12.update(result="FAILED", reason="TAR_DOES_NOT_REFERENCE_OBJECT")
        return {**binding, "binding": "FAILED", "reason": m12["reason"], "m12": m12}
    if cls in FAILED_CLASSES:
        m12.update(result="FAILED", reason=cls)
        return {**binding, "binding": "FAILED", "reason": cls, "m12": m12}
    if cls != C.VERIFIED_INTEGRITY:
        return undecided(cls)
    genuine = obs.get("upstream_kind") == "GENUINE_LAB" and bcbcti_kind == "GENUINE_LAB"
    m12.update(result="VERIFIED" if genuine else "VERIFIED_SIMULATED", reason="M12_REGISTRY_AND_CHAIN_VERIFIED")
    return {**binding, "binding": m12["result"], "reason": m12["reason"], "m12": m12}
