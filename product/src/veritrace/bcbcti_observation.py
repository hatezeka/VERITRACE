"""P28 read-only BCBCTI observation and reconciliation (CAP-17-02; PRB-CL-12, PRB-CL-13).

Before: the product could only read observation rows that something else had inserted. The published read-only
adapter (``veritrace_soc.bcbcti``: bounded status polling, paged manifest reads, exact-version binding) was
never executed, and the product had no BCBCTI configuration. Here it runs through ``LoopbackHttpTransport``
(GET only, loopback only, no redirects): every status poll round is retained in
``vt.bcbcti_status_observation`` with the configured upstream kind, and a local CTI version can be reconciled
with the upstream manifest by exact (id, version). This module never sends anything upstream; the only write path is the separately authorized, approved and
write-once CAP-17-01 submission in ``veritrace.bcbcti_submission``.
A manifest entry is never a verified TAR binding; the entry's TAR is resolved and bound by ``bcbcti_m12`` (BCB-03).
"""

from __future__ import annotations

import uuid

from veritrace_soc import authz
from veritrace_soc import bcbcti as B

from . import bcbcti_m12
from .cti_records import CtiTransaction
from .cti_access import collection_scope
from .errors import BadRequest, DependencyUnavailable, NotVisible
from .soc_audit import SocAudit


def _profile(settings) -> B.BcbctiProfile:
    if not settings.bcbcti_base_url:
        raise DependencyUnavailable("BCBCTI is not configured for this laboratory.",
                                    detail={"reason": "BCBCTI_NOT_CONFIGURED"})
    return B.BcbctiProfile(base_url=settings.bcbcti_base_url.rstrip("/"), kind=settings.bcbcti_upstream_kind,
                           collection_ids=tuple(settings.bcbcti_collections))


def observe_status(db, settings, actor, status_id, expected, cid, *, transport=None):
    authz.require(actor, "bcbcti.status.execute")
    B.require_id(status_id, "status_id")
    if not isinstance(expected, list) or len(expected) > 100 or any(
            not isinstance(e, dict) or set(e) != {"id", "version"} or not all(isinstance(v, str) for v in e.values())
            for e in expected):
        raise BadRequest("expected must list up to 100 {id, version} objects.")
    profile = _profile(settings)
    result = B.poll_status(transport or B.LoopbackHttpTransport(), profile, status_id,
                           [(e["id"], e["version"]) for e in expected])
    tracking = str(uuid.uuid5(uuid.NAMESPACE_URL, f"veritrace:bcbcti-status:{actor.tenant_id}:{status_id}"))
    with db.tenant_tx(actor.tenant_id) as t:
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('bcbcti:' || $1::text, 0))", tracking)
        seq = t.one("SELECT coalesce(max(seq), 0) AS n FROM vt.bcbcti_status_observation WHERE tracking_id=$1",
                    tracking)["n"]
        for n, rnd in enumerate(result["rounds"], seq + 1):
            obs = rnd["observation"]
            t.run("INSERT INTO vt.bcbcti_status_observation (tenant_id,tracking_id,seq,status_id,upstream_kind,"
                  "http_status,response_sha256,aggregate,items,observed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                  actor.tenant_id, tracking, n, status_id, profile.kind, obs["status"], obs["response_sha256"],
                  rnd["aggregate"], {"items": rnd["items"], "unexpected": rnd["unexpected_items"],
                                     "reason": rnd.get("reason")}, obs["finished_at"])
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="bcbcti.status.observe",
                           resource_type="bcbcti_status", resource_id=tracking, outcome="SUCCESS", correlation_id=cid,
                           detail={"polls": result["polls"], "aggregate": result["final"]["aggregate"],
                                   "upstream_kind": profile.kind})
    return {"entity": "BCBCTI_STATUS_OBSERVATION", "tracking_id": tracking, "status_id": status_id,
            "upstream_kind": profile.kind, "polls": result["polls"],
            "final": {k: result["final"][k] for k in ("aggregate", "reason", "terminal", "items", "upstream_status")},
            "bounded_exhaustion": result["bounded_exhaustion"], "resend_performed": False}


def reconcile(db, settings, actor, key, upstream_collection, cid, *, transport=None):
    authz.require(actor, "bcbcti.read")
    authz.require(actor, "cti.read", resource_scoped=True)
    if len(key) > 450 or key.count("|") != 2:
        raise NotVisible()
    profile = _profile(settings)
    with db.tenant_tx(actor.tenant_id) as t:
        collection = key.split("|", 1)[0]
        collection_scope(t, actor, collection)
        record = CtiTransaction(t, actor.tenant_id, actor.principal_id, collection).get("cti_object", key)
        if record is None:
            raise NotVisible()
    transport = transport or B.LoopbackHttpTransport()
    manifest = B.read_manifest(transport, profile, upstream_collection)
    binding = B.bind_items(manifest, [{"stix_id": record["stix_id"], "version": record["version"],
                                       "object_digest": record["digest"]}])[0]
    if binding["binding"] == "MISSING" and binding["reason"] in ("NO_MANIFEST_ENTRY", "EXACT_VERSION_ABSENT"):
        binding = _pending_submission(db, actor, key, record, upstream_collection, binding)
    if binding["binding"] == "INDETERMINATE" and \
            binding["reason"] == "OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION":
        binding = bcbcti_m12.bind(db, settings, binding, record["digest"], profile.kind)  # BCB-03 / BCB-04
    artifact = None
    if manifest["completeness"] != "BLOCKED":
        artifact = _artifact(transport, profile, record)
        if artifact["result"] == "INVALID" and binding["binding"] not in ("MISSING", "BLOCKED"):
            binding = {**binding, "binding": "BLOCKED", "reason": "ARTIFACT_CONTENT_MISMATCH"}
    with db.tenant_tx(actor.tenant_id) as t:
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="bcbcti.reconcile",
                           resource_type="cti_object", resource_id=key, outcome="SUCCESS", correlation_id=cid,
                           detail={"upstream_collection": upstream_collection, "upstream_kind": profile.kind,
                                   "completeness": manifest["completeness"], "binding": binding["binding"],
                                   "binding_reason": binding.get("reason"),
                                   "m12": None if "m12" not in binding else {
                                       k: binding["m12"].get(k) for k in ("tar_id", "registry_version", "result",
                                                                          "reason", "classification",
                                                                          "payload_sha256", "upstream_kind")},
                                   "artifact": None if artifact is None else {k: artifact.get(k) for k in
                                                                              ("token", "result", "reason")},
                                   "pages": [p["response_sha256"] for p in manifest["pages"]]})
    return {"entity": "BCBCTI_RECONCILIATION", "key": key, "upstream_collection": upstream_collection,
            "upstream_kind": profile.kind, "manifest_completeness": manifest["completeness"],
            "manifest_reason": manifest["reason"], "pages": len(manifest["pages"]), "binding": binding,
            "artifact": artifact}


def _pending_submission(db, actor, key, record, upstream_collection, binding):
    """AUTH-05 (genuine BCBCTI, 11 December 2026): after an accepted submission the upstream keeps the object
    ``pending`` and out of its manifest until its reconciliation pass (Production default 5 minutes). Absence is
    then not evidence of loss: when this tenant's own write-once submission of this exact version to this upstream
    collection is still STATUS_PENDING, the binding is INDETERMINATE, never MISSING. Nothing else changes: a version
    never submitted, or one whose submission has any other state, stays MISSING."""
    with db.tenant_tx(actor.tenant_id) as t:
        row = t.one("SELECT s.intent_id, i.state FROM vt.cti_share_item i JOIN vt.cti_share s "
                    "ON s.tenant_id = i.tenant_id AND s.intent_id = i.intent_id "
                    "WHERE i.collection_id = $1 AND i.stix_id = $2 AND i.version = $3 AND s.target_collection = $4 "
                    "AND s.external_writes = 1 AND i.state = 'STATUS_PENDING' "
                    "ORDER BY s.created_at DESC LIMIT 1",
                    key.split("|", 1)[0], record["stix_id"], record["version"], upstream_collection)
    if row is None:
        return binding
    return {**binding, "binding": "INDETERMINATE", "reason": "UPSTREAM_SUBMISSION_PENDING",
            "submission": {"intent_id": str(row["intent_id"]), "state": row["state"]}}


def _artifact(transport, profile, record):
    """PRB-CL-21 (BCBCTI_VERIFICATION_SPECIFICATION step 4): the content address of the exact local version is
    base64url(SHA-256(RFC 8785 STIX)), i.e. the stored object digest. Read it, reproduce the checksum and confirm
    the identity and version. This is the object artifact digest; the outer TAR digest and chain reference remain
    the M12 binding and are never inferred from it."""
    import base64

    raw = bytes.fromhex(record["digest"].split(":", 1)[1])
    token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    out = {"token": token, "object_digest": record["digest"], **B.verify_artifact(transport, profile, token)}
    if out["result"] == "VALID" and (out.get("stix_id"), out.get("stix_version")) != (record["stix_id"],
                                                                                    record["version"]):
        out.update(result="INVALID", reason="ARTIFACT_IDENTITY_MISMATCH")
    out["scope"] = "OBJECT_ARTIFACT_ONLY_OUTER_TAR_AND_CHAIN_NOT_VERIFIED"
    return out
