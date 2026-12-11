"""CAP-17-01 BCBCTI product submission: prepare -> approve -> dispatch once -> track (SM-11).

Before: the product could not submit anything to BCBCTI. ``vt.cti_share`` existed but was never written, its
CHECK forbade every external write, and the only genuine submission (P04.02.02) was made by a laboratory script
outside the product's authorization, audit and tenant boundary.

Flow and controls:

* **prepare** (``bcbcti.share.request``, ACT-CTI): one exact local version. Only an ``ACTIVE`` version of a
  ``TLP:CLEAR`` collection the requester can see, admitted again as STIX 2.1 with an unchanged RFC 8785 digest,
  for an upstream collection in the verified profile. ``TLP:RED`` is never submitted. The envelope
  ``{"objects":[object]}`` is frozen as RFC 8785 bytes. One intent per exact object version.
* **approve** (``bcbcti.share.approve``, ACT-CUSTODIAN or ACT-ORG-ADMIN): a different principal re-checks the
  frozen bytes and the live object. With writes disabled (the default) the approval is recorded and the intent is
  BLOCKED ``GENUINE_WRITE_NOT_AUTHORIZED``. With writes enabled it becomes QUEUED and carries the configured
  owner authorization text.
* **dispatch** (``bcbcti.share.execute``, ACT-WORKER or ACT-INTEGRATION): write-ahead. ``external_writes`` is set
  to 1 and committed BEFORE the single POST, so a crash, a timeout or a second call can never resend (the
  database refuses a second increment). The POST goes to ``{base}/api/collections/{id}/objects`` (CTI01) with
  the TAXII 2.1 media type, on loopback only, with no redirects and no proxy.
* **track** (``bcbcti.status.execute``): the existing read-only status polling (``bcbcti_observation``),
  folded into the intent state. Reconciliation of the exact version with the upstream manifest stays the
  existing read-only route.

A status success is ``MANIFEST_PENDING``, never ``VERIFIED``: a verified TAR binding still needs M12 Registry and
chain verification.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import ipaddress
import urllib.error
import urllib.parse
import urllib.request
import uuid

from veritrace_soc import authz
from veritrace_soc import bcbcti as B
from veritrace_soc.common import bytes_digest, canonical, iso, system_clock
from veritrace_soc.stix import admit_object

from .cti_access import CLEAR, RED, collection_scope
from .cti_records import CtiTransaction
from .errors import BadRequest, Conflict, Forbidden, NotVisible
from .soc_audit import SocAudit

FROZEN = ("PREPARED", "QUEUED")
_ORDER = {"STATUS_PENDING": 1, "PARTIAL": 2, "MANIFEST_PENDING": 3, "REJECTED": 3, "AMBIGUOUS": 3}


# ----------------------------------------------------------------------------------------- write transport
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # refuse every redirect (no off-host following)
        return None


class LoopbackSubmitTransport:
    """POST-only client for CTI01 on the isolated laboratory. Non-loopback targets are refused."""

    def __init__(self, *, max_bytes: int = 1024 * 1024, clock=system_clock):
        self.max_bytes, self.clock = max_bytes, clock
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    def post(self, url: str, body: bytes, *, timeout_s: float) -> B.HttpObservation:
        u = urllib.parse.urlsplit(url)
        host = u.hostname or ""
        try:
            loop = host in B.LOOPBACK or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loop = False
        if u.scheme != "http" or not loop:
            raise BadRequest("BCBCTI submission target must be a loopback http URL.")
        started = iso(self.clock())
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": B.TAXII_MEDIA, "Accept": B.TAXII_MEDIA})
        try:
            with self._opener.open(req, timeout=timeout_s) as r:
                data = r.read(self.max_bytes + 1)
                status, headers = r.status, {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            data = e.read(self.max_bytes + 1)
            status, headers = e.code, {k.lower(): v for k, v in e.headers.items()}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return B.HttpObservation("POST", url, None, {}, b"", started, iso(self.clock()), type(e).__name__)
        if len(data) > self.max_bytes:
            return B.HttpObservation("POST", url, status, headers, b"", started, iso(self.clock()),
                                     "RESPONSE_TOO_LARGE")
        return B.HttpObservation("POST", url, status, headers, data, started, iso(self.clock()))


# ----------------------------------------------------------------------------------------- helpers
def _profile(settings) -> B.BcbctiProfile:
    from .bcbcti_observation import _profile as profile
    return profile(settings)


def _audit(t, actor, action, rid, outcome, cid, detail=None):
    SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                       resource_type="cti_share", resource_id=str(rid), outcome=outcome, correlation_id=cid,
                       detail=detail)


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise NotVisible() from None


def _load(t, actor, intent_id, *, lock=False):
    row = t.one("SELECT * FROM vt.cti_share WHERE intent_id = $1" + (" FOR UPDATE" if lock else ""), intent_id)
    if row is None:
        raise NotVisible()
    items = t.q("SELECT stix_id, version, collection_id, object_digest, local_class, state, reason "
                "FROM vt.cti_share_item WHERE intent_id = $1 ORDER BY stix_id, version", intent_id)
    for it in items:                       # the intent is only as visible as the collection it was drawn from
        collection_scope(t, actor, it["collection_id"])
    return row, items


def view(row, items) -> dict:
    return {"entity": "BCBCTI_SUBMISSION", "intent_id": str(row["intent_id"]),
            "target_collection": row["target_collection"], "upstream_kind": row["upstream_kind"],
            "upstream_commit": row["upstream_commit"], "audience": list(row["audience"]),
            "envelope_digest": row["envelope_digest"], "state": row["state"], "reason": row["reason"],
            "requested_by": str(row["requested_by"]),
            "approved_by": str(row["approved_by"]) if row["approved_by"] else None,
            "write_authorization": row["write_authorization"], "external_writes": row["external_writes"],
            "status_id": row["status_id"],
            "dispatch": None if row["dispatched_at"] is None else {
                "dispatched_at": iso(row["dispatched_at"]), "http_status": row["dispatch_http_status"],
                "response_sha256": row["dispatch_response_sha256"], "reason": row["dispatch_reason"]},
            "created_at": iso(row["created_at"]), "revision": row["revision"],
            "items": [dict(it) for it in items],
            "verification": "A BCBCTI status success is never a verified TAR binding (M12 Registry and chain "
                            "verification is separate)."}


def _set_state(t, intent_id, state, reason, revision, **cols):
    sets = ["state = $2", "reason = $3", "revision = revision + 1"]
    args = [intent_id, state, reason]
    for k, v in cols.items():
        args.append(v)
        sets.append(f"{k} = ${len(args)}")
    args.append(revision)
    n = t.one(f"UPDATE vt.cti_share SET {', '.join(sets)} WHERE intent_id = $1 AND revision = ${len(args)} "
              "RETURNING revision", *args)
    if n is None:
        raise Conflict("the submission changed concurrently")


def _set_items(t, intent_id, states: dict):
    for (stix_id, version), (state, reason) in states.items():
        t.run("UPDATE vt.cti_share_item SET state = $3, reason = $4 WHERE intent_id = $1 AND stix_id = $2 "
              "AND version = $5", intent_id, stix_id, state, reason, version)


# ----------------------------------------------------------------------------------------- prepare
def prepare(db, settings, actor, key, upstream_collection, cid) -> tuple[dict, bool]:
    authz.require(actor, "bcbcti.share.request")
    authz.require(actor, "cti.read", resource_scoped=True)
    if not isinstance(upstream_collection, str) or not upstream_collection or len(upstream_collection) > 200:
        raise BadRequest("Supply upstream_collection.")
    if len(key) > 450 or key.count("|") != 2:
        raise NotVisible()
    profile = _profile(settings)
    collection = key.split("|", 1)[0]
    with db.tenant_tx(actor.tenant_id) as t:
        col = collection_scope(t, actor, collection)
        rec = CtiTransaction(t, actor.tenant_id, actor.principal_id, collection).get("cti_object", key)
        if rec is None:
            raise NotVisible()
        existing = t.one("SELECT i.intent_id FROM vt.cti_share_item i WHERE i.stix_id = $1 AND i.version = $2 "
                         "AND i.object_digest = $3 AND i.local_class = 'ADMISSIBLE'",
                         rec["stix_id"], rec["version"], rec["digest"])
        if existing is not None:
            row, items = _load(t, actor, existing["intent_id"])
            return view(row, items), False
        adm = admit_object(rec["object"])
        if col["classification"] == RED:
            reason = "TLP_RED_NEVER_SUBMITTED"
        elif col["classification"] != CLEAR:
            reason = "TLP_NOT_CLEAR"
        elif rec["state"] != "ACTIVE":
            reason = f"LOCAL_STATE_{rec['state']}"
        elif not adm.ok or adm.digest != rec["digest"]:
            reason = "STIX_ADMISSION_FAILED"
        elif upstream_collection not in profile.collection_ids:
            reason = "COLLECTION_NOT_IN_VERIFIED_PROFILE"
        else:
            reason = None
        envelope = canonical({"objects": [rec["object"]]}) if reason is None else None
        intent_id = str(uuid.uuid4())
        state = "PREPARED" if reason is None else "BLOCKED"
        t.run("INSERT INTO vt.cti_share (tenant_id, intent_id, target_collection, upstream_kind, upstream_commit, "
              "audience, envelope, envelope_digest, state, reason, requested_by) "
              "VALUES ($1,$2,$3,$4,$5,ARRAY[$6::text],$7,$8,$9,$10,$11)",
              actor.tenant_id, intent_id, upstream_collection, profile.kind, B.PINNED_UPSTREAM["commit"],
              f"bcbcti:{upstream_collection}", envelope, bytes_digest(envelope) if envelope else None, state,
              None if reason is None else (reason if reason.startswith("TLP_") else "NO_ADMISSIBLE_ITEMS"),
              actor.principal_id)
        t.run("INSERT INTO vt.cti_share_item (tenant_id, intent_id, stix_id, version, collection_id, object_digest, "
              "local_class, state, reason) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
              actor.tenant_id, intent_id, rec["stix_id"], rec["version"], collection, rec["digest"],
              "ADMISSIBLE" if reason is None else "BLOCKED", state, reason)
        _audit(t, actor, "bcbcti.share.prepare", intent_id, state, cid,
               {"key": key, "upstream_collection": upstream_collection, "reason": reason,
                "envelope_digest": bytes_digest(envelope) if envelope else None})
        row, items = _load(t, actor, intent_id)
        return view(row, items), True


# ----------------------------------------------------------------------------------------- approve
def approve(db, settings, actor, intent_id, reason, expected_revision, cid) -> dict:
    authz.require(actor, "bcbcti.share.approve", resource_scoped=True)
    intent_id = _uuid(intent_id)
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise BadRequest("Supply a reason (1-1000 characters).")
    if not isinstance(expected_revision, int) or isinstance(expected_revision, bool):
        raise BadRequest("Supply expected_revision.")
    with db.tenant_tx(actor.tenant_id) as t:
        row, items = _load(t, actor, intent_id, lock=True)
        if row["revision"] != expected_revision:
            raise Conflict("the submission changed; reload it")
        if row["state"] != "PREPARED":
            raise Conflict(f"the submission is {row['state']}, not PREPARED")
        if str(row["requested_by"]) == str(actor.principal_id):
            _audit(t, actor, "bcbcti.share.approve", intent_id, "DENIED", cid, {"reason": "SEPARATION_OF_DUTIES"})
            denied = True
        else:
            denied = False
    if denied:
        raise Forbidden("The requester cannot approve their own submission.",
                        detail={"reason": "SEPARATION_OF_DUTIES"})
    with db.tenant_tx(actor.tenant_id) as t:
        row, items = _load(t, actor, intent_id, lock=True)
        if hashlib.sha256(bytes(row["envelope"])).hexdigest() != row["envelope_digest"].split(":", 1)[1]:
            raise Conflict("the frozen payload changed")
        for it in items:
            cur = t.one("SELECT o.state, o.digest, c.classification FROM vt.cti_object o JOIN vt.cti_collection c "
                        "USING (tenant_id, collection_id) WHERE (o.collection_id, o.stix_id, o.version) = ($1,$2,$3)",
                        it["collection_id"], it["stix_id"], it["version"])
            if cur is None or cur["state"] != "ACTIVE" or cur["digest"] != it["object_digest"] \
                    or cur["classification"] != CLEAR:
                raise Conflict("the object version is no longer ACTIVE, unchanged and TLP:CLEAR")
        if settings.bcbcti_write_enabled:
            state, why, auth = "QUEUED", None, settings.bcbcti_write_authorization
        else:
            state, why, auth = "BLOCKED", "GENUINE_WRITE_NOT_AUTHORIZED", None
        _set_state(t, intent_id, state, why, row["revision"], approved_by=actor.principal_id,
                   write_authorization=auth)
        if state == "BLOCKED":
            _set_items(t, intent_id, {(i["stix_id"], i["version"]): ("BLOCKED", why) for i in items})
        _audit(t, actor, "bcbcti.share.approve", intent_id, state, cid, {"reason": reason, "hold": why})
        row, items = _load(t, actor, intent_id)
        return view(row, items)


# ----------------------------------------------------------------------------------------- dispatch
def _classify_dispatch(obs: B.HttpObservation, expected):
    if obs.status in (200, 202):
        # CTI01 answers 202 with a StatusResource (P04.02 observed 202; the OpenAPI says 200).
        c = B.classify_status(dataclasses.replace(obs, status=200), expected)
        if c["aggregate"] in _ORDER and c["aggregate"] != "AMBIGUOUS":
            return c["aggregate"], c.get("reason"), c["items"], (c.get("upstream_status") or {}).get("id")
        return "AMBIGUOUS", c.get("reason") or "MALFORMED_STATUS", c["items"], None
    if obs.error is not None or obs.status is None:
        return "AMBIGUOUS", "DISPATCH_OUTCOME_UNKNOWN_NO_RESEND", {}, None
    disp, reason = B.classify_http_failure(obs)
    if obs.status == 400:
        return "REJECTED", reason, {}, None
    return "AMBIGUOUS", f"DISPATCH_{reason}_NO_RESEND", {}, None


def dispatch(db, settings, actor, intent_id, cid, *, transport=None) -> dict:
    authz.require(actor, "bcbcti.share.execute", resource_scoped=True)
    intent_id = _uuid(intent_id)
    profile = _profile(settings)
    with db.tenant_tx(actor.tenant_id) as t:
        row, items = _load(t, actor, intent_id, lock=True)
        if row["external_writes"]:
            _audit(t, actor, "bcbcti.share.dispatch", intent_id, "REFUSED", cid, {"reason": "ALREADY_DISPATCHED"})
            refusal = "the submission was already dispatched once; it is never resent"
        elif row["state"] != "QUEUED":
            refusal = f"the submission is {row['state']}, not QUEUED"
        elif not settings.bcbcti_write_enabled:
            refusal = "BCBCTI writes are not enabled in this configuration"
        elif row["upstream_kind"] != profile.kind:
            refusal = "the configured upstream kind differs from the approved intent"
        elif str(actor.principal_id) in (str(row["requested_by"]), str(row["approved_by"])):
            refusal = "the requester or approver cannot execute the submission"
        else:
            refusal = None
            envelope = bytes(row["envelope"])
            if bytes_digest(envelope) != row["envelope_digest"]:
                refusal = "the frozen payload changed"
        if refusal is None:
            # Write-ahead: the single permitted write is counted and committed before the request is sent.
            _set_state(t, intent_id, "QUEUED", None, row["revision"], external_writes=1,
                       dispatched_at=dt.datetime.now(dt.timezone.utc))
            _audit(t, actor, "bcbcti.share.dispatch", intent_id, "STARTED", cid,
                   {"target_collection": row["target_collection"], "upstream_kind": profile.kind,
                    "envelope_digest": row["envelope_digest"]})
    if refusal is not None:
        raise Conflict(refusal)
    url = f"{profile.base_url}/api/collections/{urllib.parse.quote(row['target_collection'], safe='')}/objects"
    obs = (transport or LoopbackSubmitTransport()).post(url, envelope, timeout_s=settings.bcbcti_timeout_seconds)
    expected = [(i["stix_id"], i["version"]) for i in items]
    state, reason, per_item, status_id = _classify_dispatch(obs, expected)
    with db.tenant_tx(actor.tenant_id) as t:
        cur, _ = _load(t, actor, intent_id, lock=True)
        item_states = {}
        for k in expected:
            s = per_item.get(f"{k[0]}|{k[1]}")
            item_states[k] = (s["state"], s["reason"]) if s else (state, reason)
        _set_state(t, intent_id, state, reason, cur["revision"], status_id=status_id,
                   dispatch_http_status=obs.status, dispatch_response_sha256=obs.response_sha256,
                   dispatch_reason=obs.error or reason)
        _set_items(t, intent_id, item_states)
        _audit(t, actor, "bcbcti.share.dispatch", intent_id, state, cid,
               {"http_status": obs.status, "error": obs.error, "status_id": status_id,
                "response_sha256": obs.response_sha256, "upstream_kind": profile.kind})
        row, items = _load(t, actor, intent_id)
        return view(row, items)


# ----------------------------------------------------------------------------------------- track
def track(db, settings, actor, intent_id, cid, *, transport=None) -> dict:
    from .bcbcti_observation import observe_status

    authz.require(actor, "bcbcti.status.execute")
    intent_id = _uuid(intent_id)
    with db.tenant_tx(actor.tenant_id) as t:
        row, items = _load(t, actor, intent_id)
    if not row["status_id"]:
        raise Conflict("no upstream status ID was recorded for this submission")
    expected = [{"id": i["stix_id"], "version": i["version"]} for i in items]
    obs = observe_status(db, settings, actor, row["status_id"], expected, cid, transport=transport)
    final = obs["final"]
    with db.tenant_tx(actor.tenant_id) as t:
        cur, items = _load(t, actor, intent_id, lock=True)
        agg = final["aggregate"]
        if agg in _ORDER and _ORDER[agg] >= _ORDER.get(cur["state"], 0) and agg != cur["state"]:
            _set_state(t, intent_id, agg, final.get("reason"), cur["revision"])
            _set_items(t, intent_id, {(i["stix_id"], i["version"]):
                                      ((final["items"].get(f"{i['stix_id']}|{i['version']}") or {}).get("state", agg),
                                       (final["items"].get(f"{i['stix_id']}|{i['version']}") or {}).get("reason"))
                                      for i in items})
        _audit(t, actor, "bcbcti.share.track", intent_id, agg, cid,
               {"tracking_id": obs["tracking_id"], "polls": obs["polls"]})
        row, items = _load(t, actor, intent_id)
        out = view(row, items)
        out["tracking_id"] = obs["tracking_id"]
        return out


def read(db, actor, intent_id, cid) -> dict:
    authz.require(actor, "bcbcti.read", resource_scoped=True)
    intent_id = _uuid(intent_id)
    with db.tenant_tx(actor.tenant_id) as t:
        row, items = _load(t, actor, intent_id)
        _audit(t, actor, "bcbcti.share.read", intent_id, "SUCCESS", cid)
        return view(row, items)
