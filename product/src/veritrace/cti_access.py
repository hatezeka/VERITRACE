"""Collection audience and TLP governance for private CTI (CAP-17-03; PRB-CL-16..18).

One visibility rule for every CTI read path (versions, matches, reconciliation, activation):

* ``TLP:CLEAR`` collections are visible to the tenant.
* Any other collection is visible to its creator, and — except ``TLP:RED`` — to a principal holding an ``ACTIVE``
  ``vt.cti_audience_grant`` that was decided by a different principal (no self-approval).
* ``TLP:RED`` is never opened by an audience grant. FIRST TLP 2.0 restricts RED to individual recipients that the
  information source authorized for a stated use; the canonical grant contract (migration 0009) records neither the
  source authorization nor the permitted use, so no grant can carry that authority. Activation of a RED version
  therefore remains inactive with an explicit BLOCKED outcome until the contract proposal in
  ``docs/handoff/CODEX_TLP_RED_CONTRACT_PROPOSAL.md`` is decided by the integration owner.

Classifications are never downgraded here. Tenant membership, administrator privileges and reviewer roles alone
never open a restricted collection.
"""

from __future__ import annotations

import uuid

from veritrace_soc import authz

from .errors import BadRequest, Forbidden, NotVisible, StateNotReady
from .soc_audit import SocAudit

RED = "TLP:RED"
CLEAR = "TLP:CLEAR"
RED_GRANT_REASON = "TLP_RED_SOURCE_AUTHORIZATION_CONTRACT_ABSENT"
RED_ACTIVATION_REASON = "TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER"
GRANT_LIST_BOUND = 1_000

# SQL predicate over a collection alias ``c`` for the viewer bound at ``$n``; used by scans that must not
# disclose restricted intelligence (matches and derived projections).
VISIBLE_SQL = ("(c.classification = 'TLP:CLEAR' OR c.created_by::text = {p} OR (c.classification <> 'TLP:RED' "
               "AND EXISTS (SELECT 1 FROM vt.cti_audience_grant g WHERE g.tenant_id = c.tenant_id "
               "AND g.collection_id = c.collection_id AND g.audience_id = {p} AND g.state = 'ACTIVE' "
               "AND g.decided_by::text <> {p})))")


def visible_sql(placeholder):
    return VISIBLE_SQL.format(p=placeholder)


def audit_visibility_sql():
    """SQL for projecting an audit row from alias a with the live viewer audience."""
    return ("CASE WHEN a.action = 'cti.match.read' AND a.resource_id = '*' THEN $7::boolean "
            "WHEN a.action LIKE 'cti.%' OR a.action = 'bcbcti.reconcile' THEN "
            "CASE WHEN a.resource_type = 'intel_match' THEN $7::boolean ELSE $6::boolean END "
            "AND (a.action <> 'bcbcti.reconcile' OR $8::boolean) "
            "AND EXISTS (SELECT 1 FROM vt.cti_collection c WHERE c.tenant_id=a.tenant_id AND "
            + visible_sql("$5") + " AND ("
            "(a.resource_type='intel_match' AND EXISTS (SELECT 1 FROM vt.soc_intel_match m "
            "WHERE (m.tenant_id,m.collection_id)=(c.tenant_id,c.collection_id) AND m.match_id::text=a.resource_id)) OR "
            "(a.resource_type='cti_audience_grant' AND (a.detail->>'collection_id'=c.collection_id OR "
            "EXISTS (SELECT 1 FROM vt.cti_audience_grant g WHERE (g.tenant_id,g.collection_id)=(c.tenant_id,c.collection_id) "
            "AND g.grant_id::text=a.resource_id))) OR "
            "(a.resource_type='cti_collection' AND a.resource_id=c.collection_id) OR "
            "(a.action IN ('cti.collection.create','cti.receive') AND a.resource_id=c.collection_id) OR "
            "(a.resource_type IN ('cti','cti_object') AND a.action NOT IN ('cti.source.register','cti.staleness') "
            "AND length(a.resource_id)-length(replace(a.resource_id,'|',''))=2 "
            "AND split_part(a.resource_id,'|',1)=c.collection_id))) "
            "WHEN a.action LIKE 'bcbcti.%' THEN $8::boolean ELSE true END")


def collection_scope(t, actor, collection):
    """Return the collection row when ``actor`` may see it; otherwise NotVisible (no existence disclosure)."""
    row = t.one("SELECT c.collection_id, c.classification, c.created_by FROM vt.cti_collection c "
                "WHERE c.collection_id = $1 AND " + visible_sql("$2"), collection, actor.principal_id)
    if row is None:
        raise NotVisible()
    return row


def activation_readiness(t, collection):
    """Explicit controlled outcome for versions that no independent reviewer may activate."""
    row = t.one("SELECT classification FROM vt.cti_collection WHERE collection_id=$1", collection)
    if row is not None and row["classification"] == RED:
        return {"outcome": "BLOCKED", "reason": RED_ACTIVATION_REASON}
    return None


# ------------------------------------------------------------------ audience grants (CAP-17-03)
def _view(row):
    return {"entity": "CTI_AUDIENCE_GRANT", "grant_id": str(row["grant_id"]), "collection_id": row["collection_id"],
            "audience_id": row["audience_id"], "state": row["state"], "requested_by": str(row["requested_by"]),
            "decided_by": str(row["decided_by"]) if row["decided_by"] else None, "revision": row["revision"]}


def _history(t, actor, grant_id, seq, from_state, to_state, reason):
    t.run("INSERT INTO vt.soc_lifecycle_history (tenant_id,entity,entity_key,seq,at,actor,from_state,to_state,reason)"
          " VALUES ($1,'AUDIENCE',$2,$3,now(),$4,$5,$6,$7)", actor.tenant_id, grant_id, seq, actor.principal_id,
          from_state, to_state, reason)


def _refuse(db, actor, action, resource, cid, refusal, outcome=None):
    with db.tenant_tx(actor.tenant_id) as t:
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                           resource_type="cti_audience_grant", resource_id=resource,
                           outcome=outcome or ("DENIED" if isinstance(refusal, (Forbidden, NotVisible)) else "REFUSED"),
                           correlation_id=cid, detail={"reason": (refusal.detail or {}).get("reason") or refusal.code})


def request_grant(db, actor, collection, body, cid):
    authz.require(actor, "bcbcti.audience.request")
    if set(body) != {"audience_id"} or not isinstance(body["audience_id"], str):
        raise BadRequest("Supply audience_id (a principal of this tenant) only.")
    try:
        audience = str(uuid.UUID(body["audience_id"]))
    except ValueError:
        raise BadRequest("audience_id must be a principal identifier.") from None
    try:
        with db.tenant_tx(actor.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended('cti:' || $1::text, 0))", actor.tenant_id)
            scope = t.one("SELECT classification, created_by FROM vt.cti_collection WHERE collection_id=$1",
                          collection)
            # Only the collection owner may ask; a grantee or an administrator cannot redistribute onward.
            if scope is None or str(scope["created_by"]) != actor.principal_id:
                raise NotVisible()
            if scope["classification"] == RED:
                raise StateNotReady(detail={"reason": RED_GRANT_REASON})
            if scope["classification"] == CLEAR:
                raise StateNotReady(detail={"reason": "AUDIENCE_GRANT_NOT_APPLICABLE_TLP_CLEAR"})
            if audience == actor.principal_id or t.one(
                    "SELECT 1 FROM vt.membership WHERE principal_id=$1", audience) is None:
                raise BadRequest("audience_id must be another principal of this tenant.",
                                 detail={"reason": "AUDIENCE_NOT_ELIGIBLE"})
            if t.one("SELECT 1 FROM vt.cti_audience_grant WHERE collection_id=$1 AND audience_id=$2 "
                     "AND state IN ('PENDING','ACTIVE')", collection, audience):
                raise StateNotReady(detail={"reason": "AUDIENCE_GRANT_ALREADY_OPEN"})
            grant_id = str(uuid.uuid4())
            t.run("INSERT INTO vt.cti_audience_grant (tenant_id,grant_id,collection_id,audience_id,state,requested_by)"
                  " VALUES ($1,$2,$3,$4,'PENDING',$5)", actor.tenant_id, grant_id, collection, audience,
                  actor.principal_id)
            _history(t, actor, grant_id, 1, None, "PENDING", "requested")
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id,
                               action="cti.audience.request", resource_type="cti_audience_grant",
                               resource_id=grant_id, outcome="SUCCESS", correlation_id=cid,
                               detail={"collection_id": collection, "classification": scope["classification"]})
            return _view(t.one("SELECT * FROM vt.cti_audience_grant WHERE grant_id=$1", grant_id))
    except StateNotReady as refusal:
        _refuse(db, actor, "cti.audience.request", collection, cid, refusal,
                "BLOCKED" if (refusal.detail or {}).get("reason") == RED_GRANT_REASON else None)
        raise
    except (Forbidden, NotVisible) as refusal:
        _refuse(db, actor, "cti.audience.request", collection, cid, refusal)
        raise


TRANSITIONS = {"approve": ("PENDING", "ACTIVE"), "decline": ("PENDING", "DECLINED"), "revoke": ("ACTIVE", "REVOKED")}


def decide_grant(db, actor, grant_id, action, body, cid):
    if action not in TRANSITIONS:
        raise NotVisible()
    if set(body) != {"expected_revision"} or not isinstance(body["expected_revision"], int) \
            or isinstance(body["expected_revision"], bool):
        raise BadRequest("Supply expected_revision only.")
    try:
        with db.tenant_tx(actor.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended('cti:' || $1::text, 0))", actor.tenant_id)
            row = t.one("SELECT g.*, c.classification FROM vt.cti_audience_grant g JOIN vt.cti_collection c "
                        "USING (tenant_id, collection_id) WHERE g.grant_id=$1", grant_id)
            if row is None:
                raise NotVisible()
            owner = str(row["requested_by"]) == actor.principal_id
            if action == "revoke" and owner:
                authz.require(actor, "bcbcti.audience.request")  # the owner may always withdraw what it asked for
            else:
                authz.require(actor, "bcbcti.audience.approve")
            if action != "revoke" and actor.principal_id in (str(row["requested_by"]), row["audience_id"]):
                raise Forbidden(detail={"reason": "SELF_APPROVAL_PROHIBITED"})
            if action == "approve" and row["classification"] == RED:
                raise StateNotReady(detail={"reason": RED_GRANT_REASON})
            source, target = TRANSITIONS[action]
            if row["state"] != source:
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{row['state']}_TO_{target}"})
            decided_by = row["decided_by"] if action == "revoke" else actor.principal_id
            changed = t.run("UPDATE vt.cti_audience_grant SET state=$2, decided_by=$3, revision=revision+1 "
                            "WHERE grant_id=$1 AND revision=$4", grant_id, target, decided_by,
                            body["expected_revision"])
            if changed != 1:
                raise StateNotReady(detail={"reason": "STALE_REVISION"})
            seq = t.one("SELECT count(*) AS n FROM vt.soc_lifecycle_history WHERE entity='AUDIENCE' AND entity_key=$1",
                        grant_id)["n"] + 1
            _history(t, actor, grant_id, seq, source, target, action)
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id,
                               action=f"cti.audience.{action}", resource_type="cti_audience_grant",
                               resource_id=grant_id, outcome="SUCCESS", correlation_id=cid,
                               detail={"collection_id": row["collection_id"], "to": target})
            return _view(t.one("SELECT * FROM vt.cti_audience_grant WHERE grant_id=$1", grant_id))
    except (Forbidden, NotVisible, StateNotReady) as refusal:
        _refuse(db, actor, f"cti.audience.{action}", grant_id, cid, refusal)
        raise


def list_grants(db, actor, collection, cid):
    authz.require(actor, "bcbcti.audience.read")
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        if t.one("SELECT 1 FROM vt.cti_collection WHERE collection_id=$1", collection) is None:
            raise NotVisible()
        rows = t.q("SELECT * FROM vt.cti_audience_grant WHERE collection_id=$1 ORDER BY grant_id LIMIT $2",
                   collection, GRANT_LIST_BOUND)
    with db.tenant_tx(actor.tenant_id) as t:
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="cti.audience.read",
                           resource_type="cti_collection", resource_id=collection, outcome="SUCCESS",
                           correlation_id=cid)
    return {"items": [_view(r) for r in rows]}
