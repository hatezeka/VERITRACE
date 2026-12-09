"""SM-08 alert listing and lifecycle actions over the durable detection repository (P25, CAP-14-01).

Fixes PRB-CL-02/03 (no listing route, no lifecycle route) on top of the PRB-CL-01/04 persistence corrections in
``soc_detection``. Every reference in an action is resolved against stored data before the engine sees it: EVENT
and EVIDENCE through ``exact_trigger`` (revision and digest), DETECTION by identity and input digest. Refused
actions are audited in their own transaction, because the engine's in-transaction refusal audit is rolled back
with the refusal.
"""

from __future__ import annotations

import uuid

from veritrace_soc.common import digest
from veritrace_soc.model import EvidenceKind, EvidenceRef

from .errors import BadRequest, Forbidden, NotVisible, StateNotReady
from .soc_audit import DeferredAudit, SocAudit
from .soc_detection import detection_services
from .soc_incidents import exact_trigger

ACTIONS = {
    "triage": ("triage", {"category", "priority", "reason", "scope_evidence"}),
    "escalate": ("escalate", {"incident_id", "reason"}),
    "close": ("close", {"disposition", "reason", "incident_disposition_ref"}),
    "reopen": ("reopen", {"grounds", "reason"}),
    "retriage": ("retriage", {"reason"}),
}
_REF_LISTS = {"scope_evidence", "grounds"}


def _exact_ref(t, actor, document):
    ref = EvidenceRef.parse(document)
    if ref.kind != EvidenceKind.DETECTION:
        return exact_trigger(t, actor, document)
    try:
        identity = str(uuid.UUID(ref.ref_id))
    except ValueError as error:
        raise NotVisible() from error
    row = t.one("SELECT inputs FROM vt.soc_detection WHERE detection_id=$1", identity)
    if row is None:
        raise NotVisible()
    if ref.digest != digest(row["inputs"]):
        raise BadRequest("The detection digest differs from the stored detection.")
    return EvidenceRef(EvidenceKind.DETECTION, identity, None, ref.digest).to_dict()


def alert_action(db, actor, alert_id, action, body, cid):
    if action not in ACTIONS:
        raise NotVisible()
    method, allowed = ACTIONS[action]
    if set(body) - allowed - {"expected_revision"}:
        raise BadRequest("Unsupported fields for this alert action.", detail={"reason": "UNSUPPORTED_FIELD"})
    revision = body.get("expected_revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        raise BadRequest("expected_revision is required.", detail={"reason": "EXPECTED_REVISION_REQUIRED"})
    try:
        with db.tenant_tx(actor.tenant_id) as t:
            kwargs = {}
            for name in allowed & set(body):
                value = body[name]
                if name in _REF_LISTS:
                    if not isinstance(value, list) or len(value) > 100:
                        raise BadRequest("References must be a list of at most 100 exact references.")
                    value = [_exact_ref(t, actor, doc) for doc in value]
                elif name == "incident_id":
                    try:
                        value = str(uuid.UUID(str(value)))
                    except ValueError as error:
                        raise NotVisible() from error
                kwargs[name] = value
            _rules, _detector, alerts = detection_services(t, actor.tenant_id, cid, writing=True)
            return getattr(alerts, method)(actor, alert_id, expected_revision=revision, correlation_id=cid, **kwargs)
    except (Forbidden, StateNotReady, NotVisible) as refusal:
        with db.tenant_tx(actor.tenant_id) as t:
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id,
                               action=f"soc.alert.{action}", resource_type="soc_alert", resource_id=alert_id,
                               outcome="DENIED" if isinstance(refusal, (Forbidden, NotVisible)) else "REFUSED",
                               correlation_id=cid,
                               detail={"reason": (refusal.detail or {}).get("reason") or refusal.code})
        raise


LIST_FIELDS = ("alert_id", "rule_id", "rule_version", "family", "state", "severity", "occurrences", "first_seen",
               "last_seen", "incident_id", "revision")


def list_alerts(db, actor, state, limit, cursor, cid):
    audit = DeferredAudit()  # PRB-CL-29
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        _rules, _detector, alerts = detection_services(t, actor.tenant_id, cid)
        page = alerts.list(actor, state=state, limit=limit, cursor=cursor)
        audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.alert.list",
                     resource_type="soc_alert", resource_id="*", outcome="SUCCESS", correlation_id=cid,
                     detail={"returned": len(page["items"]), "state": state})
    audit.flush(db, actor.tenant_id)
    return {"items": [{k: a.get(k) for k in LIST_FIELDS} for a in page["items"]], "next_cursor": page["next_cursor"]}
