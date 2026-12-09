"""Durable incident opening and reads with exact evidence references."""

import re
import uuid

from veritrace_soc import authz
from veritrace_soc.common import iso
from veritrace_soc.incidents import IncidentService
from veritrace_soc.model import EvidenceKind, EvidenceRef

from . import permissions
from .errors import BadRequest, NotVisible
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
            "assignees": [str(identity) for identity in row["assignees"]], "created_at": iso(row["created_at"]),
            "alert_ids": [str(item["alert_id"]) for item in linked],
            "evidence": [EvidenceRef(EvidenceKind(item["kind"]), item["ref_id"], item["ref_version"] or None,
                                     item["digest"], owner=item["owner"], note=item["note"]).to_dict()
                         for item in evidence],
            "findings": self.tx.q("SELECT * FROM vt.soc_incident_finding WHERE incident_id=$1 ORDER BY created_at", key),
            "decisions": self.tx.q("SELECT * FROM vt.soc_incident_decision WHERE incident_id=$1 ORDER BY decided_at", key),
            "handoffs": self.tx.q("SELECT * FROM vt.soc_incident_handoff WHERE incident_id=$1 ORDER BY requested_at", key),
            "history": [{"at": iso(item["at"]), "actor": str(item["actor"]), "from": item["from_state"],
                         "to": item["to_state"], "reason": item["reason"], **item["detail"]} for item in history],
        }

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
