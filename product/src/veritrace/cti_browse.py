"""CTI browsing and observable search under the collection audience rule (DASH-07, CAP-16-01 read; PRB-CL-28).

The product exposed only an exact-key read of one CTI version. These reads reuse the library operations
(``CtiService.list`` and ``CtiService.versions``) over the durable repository, and add an observable search over
the durable observable index. Every read applies ``cti_access``: a collection outside the caller's audience is
invisible (uniform 404), and the observable search silently omits it, so its existence is not disclosed. Audit
records the search by value digest, never the value itself.
"""

from __future__ import annotations

from veritrace_soc import authz
from veritrace_soc.common import digest
from veritrace_soc.observables import OBSERVABLE_TYPES, normalize

from .cti_access import collection_scope, visible_sql
from .cti_matching import _services
from .errors import BadRequest, NotVisible
from .soc_audit import DeferredAudit

SEARCH_BOUND = 1_000


def _audit(db, actor, action, resource, cid, detail):
    # PRB-CL-29: appended after the REPEATABLE READ snapshot, in its own READ COMMITTED transaction.
    audit = DeferredAudit()
    audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                 resource_type="cti_object", resource_id=resource, outcome="SUCCESS", correlation_id=cid,
                 detail=detail)
    audit.flush(db, actor.tenant_id)


def list_objects(db, actor, collection, *, state=None, limit=50, cursor=None, cid="-"):
    authz.require(actor, "cti.read")
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        collection_scope(t, actor, collection)
        cti, _ = _services(t, actor, collection=collection)
        page = cti.list(actor, collection_id=collection, state=state, limit=limit, cursor=cursor)
    _audit(db, actor, "cti.object.list", collection, cid, {"returned": len(page["items"]), "state": state})
    return page


def object_versions(db, actor, collection, stix_id, cid="-"):
    authz.require(actor, "cti.read", resource_scoped=True)
    if not isinstance(stix_id, str) or not 0 < len(stix_id) <= 300:
        raise NotVisible()
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        collection_scope(t, actor, collection)
        cti, _ = _services(t, actor, collection=collection)
        rows = cti.versions(actor, collection, stix_id)
    _audit(db, actor, "cti.object.versions", f"{collection}|{stix_id}", cid, {"returned": len(rows)})
    return rows


def search_observable(db, actor, obs_type, value, cid="-"):
    """Where does this observable occur in intelligence the caller may see? Exact normalized equality only."""
    authz.require(actor, "cti.read")
    if obs_type not in OBSERVABLE_TYPES:
        raise BadRequest("Unsupported observable type.", detail={"reason": "UNSUPPORTED_OBSERVABLE_TYPE"})
    norm, check = normalize(obs_type, value)
    if norm is None:
        raise BadRequest("The observable value is not valid for its type.",
                         detail={"reason": ",".join(check.get("reasons") or ["INVALID_OBSERVABLE"])})
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        rows = t.q(
            "SELECT o.collection_id, o.stix_id, o.version, x.state, x.assertion_kind FROM vt.cti_observable o "
            "JOIN vt.cti_object x USING (tenant_id, collection_id, stix_id, version) "
            "JOIN vt.cti_collection c ON c.tenant_id = o.tenant_id AND c.collection_id = o.collection_id "
            "WHERE o.obs_type = $1 AND o.value = $2 AND " + visible_sql("$3") +
            " ORDER BY o.collection_id, o.stix_id, o.version LIMIT $4",
            obs_type, norm, actor.principal_id, SEARCH_BOUND + 1)
    _audit(db, actor, "cti.observable.search", "*", cid,
           {"type": obs_type, "value_digest": digest({"t": obs_type, "v": norm}), "returned": min(len(rows), SEARCH_BOUND)})
    items = [{"key": f"{r['collection_id']}|{r['stix_id']}|{r['version']}", "collection_id": r["collection_id"],
              "stix_id": r["stix_id"], "version": r["version"], "state": r["state"],
              "assertion_kind": r["assertion_kind"]} for r in rows[:SEARCH_BOUND]]
    return {"items": items, "truncated": len(rows) > SEARCH_BOUND,
            "observable": {"type": obs_type, "normalized": norm}}
