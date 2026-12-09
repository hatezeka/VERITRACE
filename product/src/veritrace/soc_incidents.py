"""Durable incident opening and reads with exact evidence references."""

import re
import uuid

from veritrace_soc import authz
from veritrace_soc.common import iso
from veritrace_soc.store import StaleRevision
from veritrace_soc.incidents import IncidentService
from veritrace_soc.model import EvidenceKind, EvidenceRef

from . import permissions
from .errors import BadRequest, Forbidden, NotVisible, StateNotReady
from .soc_audit import SocAudit
from .soc_detection import DetectionRepository, DetectionTransaction


def exact_trigger(t, actor, document):
    ref = EvidenceRef.parse(document)
    if not ref.version or not re.fullmatch(r"[1-9][0-9]{0,9}", ref.version) or int(ref.version) > 2**31 - 1:
        raise BadRequest("An exact trigger revision is required.")
    try:
        identity = str(uuid.UUID(ref.ref_id))
    except ValueError as error:
        raise NotVisible() from error
    if ref.kind == EvidenceKind.EVENT:
        authz.require(actor, "soc.event.read", resource_scoped=True)
        expected = t.one("SELECT digest FROM vt.soc_event WHERE event_id=$1 AND event_revision=$2",
                         identity, int(ref.version))
        owner = "SOC-CTI.01"
    elif ref.kind == EvidenceKind.EVIDENCE:
        permissions.require(actor.roles, "evidence.read", resource_scoped=True)
        expected = t.one("SELECT 'sha256:' || encode(raw_sha256,'hex') AS digest FROM vt.evidence "
                         "WHERE evidence_id=$1 AND version=$2 AND state='PUBLISHED'", identity, int(ref.version))
        owner = "MEC03"
    else:
        raise BadRequest("The trigger must identify a published evidence version or normalized event revision.")
    if expected is None:
        raise NotVisible()
    if ref.digest != expected["digest"]:
        raise BadRequest("The trigger digest differs from the stored revision.")
    return EvidenceRef(ref.kind, identity, ref.version, ref.digest, owner=owner, note=ref.note).to_dict()


_SCAN_BOUND = 10_000


def _uuid_list(value) -> list[str]:
    """uuid[] arrives as an array literal from the laboratory driver."""
    if value is None:
        return []
    if isinstance(value, str):
        inner = value.strip("{}")
        return [x.strip('"') for x in inner.split(",")] if inner else []
    return [str(x) for x in value]


def _opt(v):
    return str(v) if v is not None else None


def _finding(f):
    return {"finding_id": str(f["finding_id"]), "version": f["version"], "statement": f["statement"],
            "basis": f["basis"], "evidence": f["evidence"], "uncertainty": f["uncertainty"],
            "author": str(f["author"]), "created_at": iso(f["created_at"]), "review_status": f["review_status"],
            "reviewed_by": _opt(f["reviewed_by"]), "digest": f["digest"]}


def _decision(d):
    return {"decision_id": str(d["decision_id"]), "case_revision": d["case_revision"],
            "disposition": d["disposition"], "reason": d["reason"], "by": str(d["decided_by"]),
            "submitted_by": str(d["submitted_by"]), "at": iso(d["decided_at"]), "findings": list(d["findings"])}


def _handoff(h):
    return {"handoff_id": str(h["handoff_id"]), "recipient": h["recipient"], "purpose": h["purpose"],
            "evidence": h["evidence"], "requested_by": str(h["requested_by"]), "requested_at": iso(h["requested_at"]),
            "state": h["state"], "decided_by": _opt(h["decided_by"]), "decision_reason": h["decision_reason"]}


class IncidentTransaction(DetectionTransaction):
    def get(self, table, key):
        if table != "incident":
            return super().get(table, key)
        row = self.tx.one("SELECT * FROM vt.soc_incident WHERE incident_id=$1", key)
        if row is None:
            return None
        evidence = self.tx.q(
            "SELECT kind,ref_id,ref_version,digest,owner,note FROM vt.soc_incident_evidence "
            "WHERE incident_id=$1 ORDER BY added_at,kind,ref_id,ref_version", key,
        )
        linked = self.tx.q(
            "SELECT alert_id FROM vt.soc_incident_alert WHERE incident_id=$1 "
            "UNION SELECT alert_id FROM vt.soc_alert WHERE incident_id=$1 ORDER BY alert_id", key,
        )
        history = self.tx.q(
            "SELECT at,actor,from_state,to_state,reason,detail FROM vt.soc_lifecycle_history "
            "WHERE entity='INCIDENT' AND entity_key=$1 ORDER BY seq", key,
        )
        return {
            **row, "incident_id": str(row["incident_id"]), "owner": str(row["owner"]),
            "assignees": _uuid_list(row["assignees"]), "created_at": iso(row["created_at"]),
            "submitted_by": str(row["submitted_by"]) if row["submitted_by"] else None,
            "alert_ids": [str(item["alert_id"]) for item in linked],
            "evidence": [EvidenceRef(EvidenceKind(item["kind"]), item["ref_id"], item["ref_version"] or None,
                                     item["digest"], owner=item["owner"], note=item["note"]).to_dict()
                         for item in evidence],
            "findings": [_finding(f) for f in self.tx.q(
                "SELECT * FROM vt.soc_incident_finding WHERE incident_id=$1 ORDER BY created_at, finding_id, version",
                key)],
            "decisions": [_decision(d) for d in self.tx.q(
                "SELECT * FROM vt.soc_incident_decision WHERE incident_id=$1 ORDER BY decided_at, decision_id", key)],
            "handoffs": [_handoff(h) for h in self.tx.q(
                "SELECT * FROM vt.soc_incident_handoff WHERE incident_id=$1 ORDER BY requested_at, handoff_id", key)],
            "history": [{"at": iso(item["at"]), "actor": str(item["actor"]), "from": item["from_state"],
                         "to": item["to_state"], "reason": item["reason"], **item["detail"]} for item in history],
        }

    def scan(self, table, predicate):
        if table != "incident":
            return super().scan(table, predicate)
        rows = self.tx.q("SELECT incident_id,title,state,case_revision,owner,assignees,submitted_by,created_at,revision "
                         "FROM vt.soc_incident ORDER BY created_at, incident_id LIMIT $1", _SCAN_BOUND)
        out = [{**r, "incident_id": str(r["incident_id"]), "owner": str(r["owner"]),
                "assignees": _uuid_list(r["assignees"]), "created_at": iso(r["created_at"]),
                "submitted_by": str(r["submitted_by"]) if r["submitted_by"] else None} for r in rows]
        return [r for r in out if predicate(r)]

    def update(self, table, key, record, *, expected_revision):
        """Persist one SM-09 step: the case row, then only the appended evidence, findings, decisions and handoffs
        (all append-only tables), finding review marks and handoff decisions, and the new history entries."""
        if table != "incident":
            return super().update(table, key, record, expected_revision=expected_revision)
        old = self.require(table, key)
        changed = self.tx.run(
            "UPDATE vt.soc_incident SET state=$2,case_revision=$3,assignees=$4,submitted_by=$5,hold=$6,"
            "revision=revision+1 WHERE incident_id=$1 AND revision=$7",
            key, record["state"], record["case_revision"], tuple(record["assignees"]), record["submitted_by"],
            record["hold"], expected_revision,
        )
        if changed != 1:
            raise StaleRevision(detail={"reason": "STALE_REVISION"})
        actor = record["history"][-1]["actor"] if record["history"] else record["owner"]
        seen = {(e["kind"], e["ref_id"], e.get("version") or "") for e in old["evidence"]}
        for ref in record["evidence"]:
            if (ref["kind"], ref["ref_id"], ref.get("version") or "") not in seen:
                self.tx.run(
                    "INSERT INTO vt.soc_incident_evidence (tenant_id,incident_id,kind,ref_id,ref_version,digest,owner,"
                    "added_by,note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", self.tenant, key, ref["kind"], ref["ref_id"],
                    ref.get("version") or "", ref.get("digest"), ref.get("owner") or "SOC-CTI.01", actor,
                    ref.get("note"),
                )
        old_findings = {(f["finding_id"], f["version"]): f for f in old["findings"]}
        for f in record["findings"]:
            prior = old_findings.get((f["finding_id"], f["version"]))
            if prior is None:
                self.tx.run(
                    "INSERT INTO vt.soc_incident_finding (tenant_id,incident_id,finding_id,version,statement,basis,"
                    "evidence,uncertainty,author,created_at,review_status,reviewed_by,digest) VALUES "
                    "($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)", self.tenant, key, f["finding_id"], f["version"],
                    f["statement"], f["basis"], f["evidence"], f["uncertainty"], f["author"], f["created_at"],
                    f["review_status"], f.get("reviewed_by"), f["digest"],
                )
            elif prior["review_status"] != f["review_status"]:
                self.tx.run("UPDATE vt.soc_incident_finding SET review_status=$4, reviewed_by=$5 "
                            "WHERE incident_id=$1 AND finding_id=$2 AND version=$3",
                            key, f["finding_id"], f["version"], f["review_status"], f.get("reviewed_by"))
        old_decisions = {d["decision_id"] for d in old["decisions"]}
        for d in record["decisions"]:
            if d["decision_id"] not in old_decisions:
                self.tx.run(
                    "INSERT INTO vt.soc_incident_decision (tenant_id,incident_id,decision_id,case_revision,disposition,"
                    "reason,decided_by,submitted_by,decided_at,findings) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                    self.tenant, key, d["decision_id"], d["case_revision"], d["disposition"], d["reason"], d["by"],
                    old["submitted_by"], d["at"], tuple(d["findings"]),
                )
        old_handoffs = {h["handoff_id"]: h for h in old["handoffs"]}
        for h in record["handoffs"]:
            prior = old_handoffs.get(h["handoff_id"])
            if prior is None:
                self.tx.run(
                    "INSERT INTO vt.soc_incident_handoff (tenant_id,incident_id,handoff_id,recipient,purpose,evidence,"
                    "requested_by,requested_at,state) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", self.tenant, key,
                    h["handoff_id"], h["recipient"], h["purpose"], h["evidence"], h["requested_by"],
                    h["requested_at"], h["state"],
                )
            elif prior["state"] != h["state"]:
                self.tx.run("UPDATE vt.soc_incident_handoff SET state=$3,decided_by=$4,decision_reason=$5,"
                            "revision=revision+1 WHERE incident_id=$1 AND handoff_id=$2",
                            key, h["handoff_id"], h["state"], h["decided_by"], h.get("decision_reason"))
        for index, entry in enumerate(record["history"][len(old["history"]):], len(old["history"]) + 1):
            self._history("INCIDENT", key, index, entry)
        return self.require(table, key)

    def enqueue(self, kind, subject_id, payload_digest=None):
        if kind != "INCIDENT_HANDOFF_REQUEST":
            raise ValueError("Unsupported incident work kind")
        # Queued for MEC05 custody.request; no worker in this product performs the release (request only).
        self.tx.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) VALUES ($1,$2,$3,$4,'QUEUED') "
                    "ON CONFLICT (tenant_id, kind, subject_id) DO NOTHING",
                    str(uuid.uuid4()), self.tenant, kind, str(uuid.uuid5(uuid.NAMESPACE_URL, f"{kind}:{subject_id}")))

    def insert(self, table, key, record):
        if table != "incident":
            return super().insert(table, key, record)
        self.tx.run(
            "INSERT INTO vt.soc_incident (tenant_id,incident_id,title,state,owner,created_at) "
            "VALUES ($1,$2,$3,'OPEN',$4,$5)", self.tenant, key, record["title"], record["owner"], record["created_at"],
        )
        for ref in record["evidence"]:
            self.tx.run(
                "INSERT INTO vt.soc_incident_evidence (tenant_id,incident_id,kind,ref_id,ref_version,digest,owner,added_by,note) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", self.tenant, key, ref["kind"], ref["ref_id"],
                ref["version"], ref["digest"], ref["owner"], record["owner"], ref.get("note"),
            )
        for alert_id in record["alert_ids"]:
            self.tx.run("INSERT INTO vt.soc_incident_alert (tenant_id,incident_id,alert_id) VALUES ($1,$2,$3)",
                        self.tenant, key, alert_id)
        self._history("INCIDENT", key, 1, record["history"][0])


def open_incident(db, actor, title, triggers, alerts, cid):
    if alerts:
        authz.require(actor, "soc.alert.read", resource_scoped=True)
    with db.tenant_tx(actor.tenant_id) as t:
        refs = {}
        for document in triggers:
            ref = exact_trigger(t, actor, document)
            identity = ref["kind"], ref["ref_id"], ref["version"]
            if identity in refs:
                raise BadRequest("The trigger contains a repeated evidence revision.")
            refs[identity] = ref
        engine = IncidentService(DetectionRepository(IncidentTransaction(t, actor.tenant_id)), SocAudit(t))
        return engine.open(actor, title=title, trigger=list(refs.values()), alert_ids=alerts, correlation_id=cid)


def read_incident(db, actor, identity, cid):
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        audit = SocAudit(t)
        engine = IncidentService(DetectionRepository(IncidentTransaction(t, actor.tenant_id)), audit)
        record = engine.get(actor, identity)
        audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="incident.read",
                     resource_type="incident", resource_id=identity, outcome="SUCCESS", correlation_id=cid)
        return record


# ---------------------------------------------------------------------- SM-09 lifecycle and listing (P25)
ACTIONS = {
    # action: (engine method, body fields beyond expected_revision; references are exact and digest-checked)
    "triage": ("triage", {"assignees", "reason"}),
    "investigate": ("start_investigation", {"reason"}),
    "evidence": ("add_evidence", {"refs"}),
    "finding": ("add_finding", {"statement", "basis", "evidence", "uncertainty_reasons", "supersedes"}),
    "review": ("submit_review", {"reason"}),
    "hold": ("hold", {"hold_reason", "reason"}),
    "resume": ("resume", {"to", "reason"}),
    "return": ("return_for_changes", {"reason"}),
    "close": ("close", {"disposition", "reason"}),
    "reopen": ("reopen", {"grounds", "reason"}),
    "resume-after-reopen": ("resume_after_reopen", {"reason"}),
    "handoff": ("request_handoff", {"recipient", "purpose", "evidence"}),
    "handoff-decision": ("decide_handoff", {"handoff_id", "approve", "reason"}),
}
_REF_FIELDS = {"refs", "evidence", "grounds"}


def incident_action(db, actor, identity, action, body, cid):
    if action not in ACTIONS:
        raise NotVisible()
    method, allowed = ACTIONS[action]
    if set(body) - allowed - {"expected_revision"}:
        raise BadRequest("Unsupported fields for this incident action.", detail={"reason": "UNSUPPORTED_FIELD"})
    revision = body.get("expected_revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        raise BadRequest("expected_revision is required.", detail={"reason": "EXPECTED_REVISION_REQUIRED"})
    try:
        return _incident_action(db, actor, identity, action, method, allowed, body, revision, cid)
    except (Forbidden, StateNotReady, NotVisible) as refusal:
        # The engine's own refusal audit is part of the rolled-back transaction; record the refusal durably
        # (SC-19: refused separation-of-duties and state transitions are audited with a non-SUCCESS outcome).
        with db.tenant_tx(actor.tenant_id) as t:
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id,
                               action=f"incident.{action}", resource_type="incident", resource_id=identity,
                               outcome="DENIED" if isinstance(refusal, (Forbidden, NotVisible)) else "REFUSED",
                               correlation_id=cid,
                               detail={"reason": (refusal.detail or {}).get("reason") or refusal.code})
        raise


def _incident_action(db, actor, identity, action, method, allowed, body, revision, cid):
    with db.tenant_tx(actor.tenant_id) as t:
        kwargs = {}
        for name in allowed & set(body):
            value = body[name]
            if name in _REF_FIELDS:
                if not isinstance(value, list) or len(value) > 100:
                    raise BadRequest("References must be a list of at most 100 exact references.")
                value = [exact_trigger(t, actor, doc) for doc in value]
            kwargs[name] = value
        if action == "handoff-decision":
            handoff_id = str(uuid.UUID(str(kwargs.pop("handoff_id", ""))))
            if not isinstance(kwargs.get("approve"), bool):
                raise BadRequest("approve must be true or false.")
            args = (handoff_id,)
        else:
            args = ()
        engine = IncidentService(DetectionRepository(IncidentTransaction(t, actor.tenant_id)), SocAudit(t))
        return getattr(engine, method)(actor, identity, *args, expected_revision=revision, correlation_id=cid,
                                       **kwargs)


def list_incidents(db, actor, state, limit, cursor, cid):
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        audit = SocAudit(t)
        engine = IncidentService(DetectionRepository(IncidentTransaction(t, actor.tenant_id)), audit)
        page = engine.list(actor, state=state, limit=limit, cursor=cursor)
        audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="incident.list",
                     resource_type="incident", resource_id="*", outcome="SUCCESS", correlation_id=cid,
                     detail={"returned": len(page["items"]), "state": state})
        return page
