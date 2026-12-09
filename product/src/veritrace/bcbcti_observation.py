"""P28 read-only BCBCTI observation and reconciliation (CAP-17-02; PRB-CL-12, PRB-CL-13).

Before: the product could only read observation rows that something else had inserted. The published read-only
adapter (``veritrace_soc.bcbcti``: bounded status polling, paged manifest reads, exact-version binding) was
never executed, and the product had no BCBCTI configuration. Here it runs through ``LoopbackHttpTransport``
(GET only, loopback only, no redirects): every status poll round is retained in
``vt.bcbcti_status_observation`` with the configured upstream kind, and a local CTI version can be reconciled
with the upstream manifest by exact (id, version). Nothing is ever sent upstream: there is no POST path.
A manifest entry is never a verified TAR binding; that remains M12 Registry and chain verification.
"""

from __future__ import annotations

import uuid

from veritrace_soc import authz
from veritrace_soc import bcbcti as B

from .cti_records import CtiTransaction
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
        scope = t.one("SELECT classification, created_by FROM vt.cti_collection WHERE collection_id=$1", collection)
        if scope is None or (scope["classification"] != "TLP:CLEAR" and str(scope["created_by"]) != actor.principal_id):
            raise NotVisible()
        record = CtiTransaction(t, actor.tenant_id, actor.principal_id, collection).get("cti_object", key)
        if record is None:
            raise NotVisible()
    manifest = B.read_manifest(transport or B.LoopbackHttpTransport(), profile, upstream_collection)
    binding = B.bind_items(manifest, [{"stix_id": record["stix_id"], "version": record["version"],
                                       "object_digest": record["digest"]}])[0]
    with db.tenant_tx(actor.tenant_id) as t:
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="bcbcti.reconcile",
                           resource_type="cti_object", resource_id=key, outcome="SUCCESS", correlation_id=cid,
                           detail={"upstream_collection": upstream_collection, "upstream_kind": profile.kind,
                                   "completeness": manifest["completeness"], "binding": binding["binding"],
                                   "pages": [p["response_sha256"] for p in manifest["pages"]]})
    return {"entity": "BCBCTI_RECONCILIATION", "key": key, "upstream_collection": upstream_collection,
            "upstream_kind": profile.kind, "manifest_completeness": manifest["completeness"],
            "manifest_reason": manifest["reason"], "pages": len(manifest["pages"]), "binding": binding}
