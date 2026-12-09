"""PostgreSQL repository for the published SOC rules and correlation services."""

from contextlib import contextmanager

from veritrace_soc import alerts, detection
from veritrace_soc.common import digest, iso
from veritrace_soc.model import Actor, EvidenceKind, EvidenceRef
from veritrace_soc.store import StaleRevision

from .errors import DependencyUnavailable, NotVisible
from .soc_audit import SocAudit
from .soc_events import EVENT_ROWS, event_record


def rule_record(row):
    return {**row, "tenant_id": str(row["tenant_id"]), "prepared_by": str(row["prepared_by"]),
            "approved_by": str(row["approved_by"]) if row["approved_by"] else None,
            "prepared_at": iso(row["prepared_at"])}


class DetectionRepository:
    """The published service's transactions share the enclosing product transaction."""

    def __init__(self, transaction):
        self.bound = transaction

    @contextmanager
    def transaction(self, tenant):
        if tenant != self.bound.tenant:
            raise ValueError("SOC detection repository tenant changed")
        yield self.bound

    def read(self, tenant, table, key):
        with self.transaction(tenant) as t:
            return t.get(table, key)

    def scan(self, tenant, table, predicate):
        with self.transaction(tenant) as t:
            return t.scan(table, predicate)


ALERT_SCAN_BOUND = 10_000
WINDOW_EVENT_BOUND = 50_000


class DetectionTransaction:
    def __init__(self, tx, tenant, *, event_window=None):
        self.tx, self.tenant, self.event_window = tx, tenant, event_window

    def scan(self, table, predicate):
        if table == "event":
            # PRB-CL-06: window evaluation reads current events of one bounded window (index soc_event_window).
            if self.event_window is None:
                raise ValueError("Event scans require an evaluation window")
            start, end = self.event_window
            rows = self.tx.q(EVENT_ROWS + " WHERE e.state='CURRENT' AND e.effective_time >= $1 AND "
                             "e.effective_time < $2 ORDER BY e.effective_time, e.event_id LIMIT $3",
                             start, end, WINDOW_EVENT_BOUND + 1)
            if len(rows) > WINDOW_EVENT_BOUND:
                raise DependencyUnavailable("The window holds more events than one evaluation may read.",
                                            detail={"reason": "WINDOW_EVENT_BOUND_EXCEEDED"})
            return [r for r in (event_record(row) for row in rows) if predicate(r)]
        if table == "source_profile":
            rows = self.tx.q("SELECT profile, state FROM vt.soc_source_profile WHERE state='ACTIVE'")
            return [r for r in ({"profile": row["profile"], "state": row["state"]} for row in rows) if predicate(r)]
        if table == "alert":  # PRB-CL-02: bounded listing projection (no detection or history joins)
            rows = self.tx.q(
                "SELECT alert_id,rule_id,rule_version,family,state,severity,occurrences,first_seen,last_seen,"
                "incident_id,revision FROM vt.soc_alert ORDER BY last_seen, alert_id LIMIT $1", ALERT_SCAN_BOUND)
            out = [{**r, "alert_id": str(r["alert_id"]), "first_seen": iso(r["first_seen"]),
                    "last_seen": iso(r["last_seen"]),
                    "incident_id": str(r["incident_id"]) if r["incident_id"] else None} for r in rows]
            return [r for r in out if predicate(r)]
        if table != "rule":
            raise ValueError("Unsupported detection scan")
        return [rule_record(row) for row in self.tx.q("SELECT * FROM vt.soc_rule") if predicate(row)]

    def require(self, table, key):
        row = self.get(table, key)
        if row is None:
            raise NotVisible()
        return row

    def get(self, table, key):
        if table == "rule":
            rule_id, version = key.rsplit("@", 1)
            row = self.tx.one("SELECT * FROM vt.soc_rule WHERE rule_id=$1 AND version=$2", rule_id, int(version))
            return None if row is None else rule_record(row)
        if table == "detection":
            row = self.tx.one("SELECT * FROM vt.soc_detection WHERE detection_id=$1", key)
            if row is None:
                return None
            return {**row, "detection_id": str(row["detection_id"]), "tenant_id": str(row["tenant_id"]),
                    "evaluator": str(row["evaluator"]), "builtin": row["rule_version"] == 0,
                    "window": {"start": iso(row["window_start"]), "end": iso(row["window_end"])},
                    "event_time": iso(row["event_time"]), "evaluated_at": iso(row["evaluated_at"])}
        if table == "evaluation":
            event_id, revision = key.split("#")
            return self.tx.one("SELECT rules FROM vt.soc_evaluation WHERE event_id=$1 AND event_revision=$2",
                               event_id, int(revision))
        if table == "alert":
            return self._alert(key)
        raise ValueError("Unsupported detection record")

    def _alert(self, key):
        row = self.tx.one(
            "SELECT a.*, r.digest AS rule_digest FROM vt.soc_alert a LEFT JOIN vt.soc_rule r "
            "ON (a.tenant_id,a.rule_id,a.rule_version)=(r.tenant_id,r.rule_id,r.version) WHERE a.alert_id=$1", key,
        )
        if row is None:
            return None
        related = self.tx.q(
            "SELECT ad.role, d.detection_id, d.inputs FROM vt.soc_alert_detection ad JOIN vt.soc_detection d "
            "USING (tenant_id,detection_id) WHERE ad.alert_id=$1 ORDER BY ad.attached_at,d.detection_id", key,
        )
        attached, candidates, events = [], [], []
        for item in related:
            ref = EvidenceRef(EvidenceKind.DETECTION, str(item["detection_id"]), None, digest(item["inputs"])).to_dict()
            if item["role"] == "REOPEN_CANDIDATE":
                candidates.append(ref)
            else:
                attached.append(ref)
                events.extend(event for event in item["inputs"] if event not in events)
        history = self.tx.q(
            "SELECT at, actor, from_state, to_state, reason, detail FROM vt.soc_lifecycle_history "
            "WHERE entity='ALERT' AND entity_key=$1 ORDER BY seq", key,
        )
        return {**row, "alert_id": str(row["alert_id"]), "tenant_id": str(row["tenant_id"]),
                "incident_id": str(row["incident_id"]) if row["incident_id"] else None,
                "first_seen": iso(row["first_seen"]), "last_seen": iso(row["last_seen"]),
                "created_at": iso(row["created_at"]), "detections": attached, "events": events,
                "reopen_candidates": candidates,
                "rule": {name: row[name] for name in ("rule_id", "rule_version", "rule_digest", "family")},
                "history": [{"at": iso(item["at"]), "actor": str(item["actor"]), "from": item["from_state"],
                             "to": item["to_state"], "reason": item["reason"], **item["detail"]} for item in history]}

    def insert(self, table, key, record):
        if table == "rule":
            r = record
            self.tx.run(
                "INSERT INTO vt.soc_rule (tenant_id,rule_id,version,definition,digest,state,quarantine_reasons,"
                "prepared_by,prepared_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                self.tenant, r["rule_id"], r["version"], r["definition"], r["digest"], r["state"],
                tuple(r["quarantine_reasons"]), r["prepared_by"], r["prepared_at"],
            )
        elif table == "detection":
            d = record
            self.tx.run(
                "INSERT INTO vt.soc_detection (tenant_id,detection_id,rule_id,rule_version,rule_digest,family,outcome,"
                "reason,missing_fields,inputs,group_values,window_start,window_end,severity,severity_basis,uncertainty,"
                "coverage,explanation,evaluated_at,evaluator,event_time,dedup_values) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)",
                self.tenant, key, d["rule_id"], d["rule_version"], d["rule_digest"], d["family"], d["outcome"],
                d["reason"], tuple(d["missing_fields"]), d["inputs"], d["group"], d["window"]["start"], d["window"]["end"],
                d["severity"], d["severity_basis"], d["uncertainty"], d["coverage"], d["explanation"],
                d["evaluated_at"], d["evaluator"], d["event_time"], d["dedup_values"],
            )
        elif table == "evaluation":
            event_id, revision = key.split("#")
            self.tx.run(
                "INSERT INTO vt.soc_evaluation (tenant_id,event_id,event_revision,rules,evaluated_at) "
                "VALUES ($1,$2,$3,$4,$5)", self.tenant, event_id, int(revision), record["rules"], record["evaluated_at"],
            )
        elif table == "alert":
            a, rule = record, record["rule"]
            self.tx.run(
                "INSERT INTO vt.soc_alert (tenant_id,alert_id,dedup_key,rule_id,rule_version,family,state,severity,"
                "severity_basis,uncertainty,occurrences,first_seen,last_seen,created_at) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                self.tenant, key, a["dedup_key"], rule["rule_id"], rule["rule_version"], rule["family"],
                a["state"], a["severity"], a["severity_basis"], a["uncertainty"], a["occurrences"],
                a["first_seen"], a["last_seen"], a["created_at"],
            )
            self._attachments(key, a)
            self._history("ALERT", key, 1, a["history"][0])
        else:
            raise ValueError("Unsupported detection insert")

    def update(self, table, key, record, *, expected_revision):
        if table == "rule":
            old = self.require(table, key)
            changed = self.tx.run(
                "UPDATE vt.soc_rule SET state=$3,approved_by=$4,history=$5,revision=revision+1 "
                "WHERE rule_id=$1 AND version=$2 AND revision=$6",
                record["rule_id"], record["version"], record["state"], record["approved_by"], record["history"],
                expected_revision,
            )
            entity = "RULE"
        elif table == "alert":
            old = self.require(table, key)
            # PRB-CL-01: persist the SM-08 lifecycle fields too. Before, only correlation fields were written, so a
            # triaged, escalated or closed alert kept state OPEN while its history recorded the transition.
            changed = self.tx.run(
                "UPDATE vt.soc_alert SET severity=$2,severity_basis=$3,uncertainty=$4,occurrences=$5,first_seen=$6,"
                "last_seen=$7,state=$9,triage=$10,disposition=$11,incident_id=$12,revision=revision+1 "
                "WHERE alert_id=$1 AND revision=$8",
                key, record["severity"], record["severity_basis"], record["uncertainty"], record["occurrences"],
                record["first_seen"], record["last_seen"], expected_revision, record["state"], record.get("triage"),
                record.get("disposition"), record.get("incident_id"),
            )
            entity = "ALERT"
        else:
            raise ValueError("Unsupported detection update")
        if changed != 1:
            raise StaleRevision(detail={"reason": "STALE_REVISION"})
        if table == "alert":
            self._attachments(key, record)
            if record.get("incident_id") and record.get("incident_id") != old.get("incident_id"):
                self.tx.run("INSERT INTO vt.soc_incident_alert (tenant_id,incident_id,alert_id) VALUES ($1,$2,$3) "
                            "ON CONFLICT DO NOTHING", self.tenant, record["incident_id"], key)
        for index, entry in enumerate(record["history"][len(old["history"]):], len(old["history"]) + 1):
            self._history(entity, key, index, entry)
        return self.require(table, key)

    def _attachments(self, alert_id, record):
        for role, items in (("ATTACHED", record["detections"]), ("REOPEN_CANDIDATE", record["reopen_candidates"])):
            for item in items:
                self.tx.run(
                    "INSERT INTO vt.soc_alert_detection (tenant_id,alert_id,detection_id,role) "
                    "VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id,alert_id,detection_id) DO NOTHING",
                    self.tenant, alert_id, item["ref_id"], role,
                )

    def _history(self, entity, key, sequence, row):
        detail = {name: value for name, value in row.items() if name not in ("at", "actor", "from", "to", "reason")}
        self.tx.run(
            "INSERT INTO vt.soc_lifecycle_history (tenant_id,entity,entity_key,seq,at,actor,from_state,to_state,reason,detail)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            self.tenant, entity, key, sequence, row["at"], row["actor"], row["from"], row["to"], row["reason"], detail,
        )


def _engine_h_coverage(t, tenant):
    """Coverage from the verified Engine H replay (soc_gaps); None when no stream is configured, so the
    detector reports NOT_OBSERVABLE and never turns missing coverage into a negative."""
    from .soc_gaps import GapJournal

    if not t.one("SELECT 1 AS configured FROM vt.soc_stream LIMIT 1"):
        return None
    boundary = GapJournal(t, tenant).boundary
    return None if boundary is None else boundary.coverage


def detection_services(t, tenant, correlation_id, *, writing=False, event_window=None):
    if writing:
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('soc-detection:' || $1::text, 0))", tenant)
    repo = DetectionRepository(DetectionTransaction(t, tenant, event_window=event_window))
    audit = SocAudit(t)
    # PRB-CL-04: escalation needs a tenant-scoped incident lookup; without it every escalation was NotVisible.
    exists = lambda actor, incident_id: t.one(  # noqa: E731
        "SELECT 1 AS ok FROM vt.soc_incident WHERE incident_id=$1", incident_id) is not None
    rules = detection.RuleService(repo, audit)
    alert_service = alerts.AlertService(repo, audit, incident_exists=exists)
    detector = detection.DetectionService(
        repo, audit, rules, coverage=_engine_h_coverage(t, tenant) if event_window else None,
        on_detection=lambda actor, record: alert_service.correlate(
            actor, record, correlation_id=correlation_id,
        ),
    )
    return rules, detector, alert_service


def evaluate_claimed_event(db, job, worker_id, system_principal, correlation_id):
    tenant = str(job["tenant_id"])
    with db.tenant_tx(tenant) as t:
        alive = ("SELECT 1 AS ok FROM vt.work WHERE work_id=$1 AND fence=$2 AND lease_owner=$3 "
                 "AND state='RUNNING' AND lease_expires > clock_timestamp()")
        fence = job["work_id"], job["fence"], worker_id
        if t.one(alive + " FOR UPDATE", *fence) is None:
            raise RuntimeError("SOC evaluation lease expired before execution")
        _rules, detector, _alerts = detection_services(t, tenant, correlation_id, writing=True)
        row = t.one(EVENT_ROWS + " WHERE e.work_subject_id=$1", job["subject_id"])
        if row is None:
            return "HOLD", "SOC_EVENT_REVISION_UNAVAILABLE"
        current = t.one("SELECT rules FROM vt.soc_evaluation WHERE event_id=$1 AND event_revision=$2",
                        row["event_id"], row["event_revision"])
        if current is None:
            worker = Actor(system_principal, tenant, ("ACT-WORKER",))
            detector.evaluate_event(worker, event_record(row), correlation_id=correlation_id)
            # PRB-CL-09: correlate the new revision with active intelligence in the same transaction.
            from .cti_matching import correlate_event_revision
            correlate_event_revision(t, worker, event_record(row), correlation_id)
        if t.one(alive, *fence) is None:
            raise RuntimeError("SOC evaluation lease expired before completion")
        return "COMPLETED", None


def evaluate_rule_window(db, actor, rule_id, version, start, end, correlation_id):
    """PRB-CL-06: run one aggregate rule over [start, end) on durable events, in one writing transaction."""
    with db.tenant_tx(actor.tenant_id) as t:
        _rules, detector, _alerts = detection_services(t, actor.tenant_id, correlation_id, writing=True,
                                                       event_window=(start, end))
        out = detector.evaluate_window(actor, rule_id, version, start, end, correlation_id=correlation_id)
    return {
        "entity": "WINDOW_EVALUATION", "rule": out["rule"], "window": out["window"], "groups": out["groups"],
        "window_without_groups": out["window_without_groups"], "coverage": out["coverage"],
        "unknown_inputs": out["unknown_inputs"],
        "detections": [{"detection_id": d["detection_id"], "outcome": d["outcome"], "count": d.get("count"),
                        "threshold": d.get("threshold")} for d in out["detections"]],
        "alerts": [{"outcome": a["outcome"], "alert_id": a["alert"]["alert_id"], "state": a["alert"]["state"],
                    "occurrences": a["alert"]["occurrences"]} for a in out["alerts"]],
    }
