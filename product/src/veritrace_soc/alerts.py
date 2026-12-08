"""Alert correlation, deduplication and SM-08 lifecycle (ENT-ALERT; CAP-14-01, US-M14-001).

Dedup key: tenant + rule id + rule version + dedup key-field values + dedup window bucket. A detection whose
key matches a non-closed alert attaches its references only (no second alert, no second escalation). A
matching detection after closure is attached as a *reopen candidate*; reopening is a human decision.
"""

from __future__ import annotations

from typing import Callable

from veritrace.errors import NotVisible, StateNotReady

from . import authz
from .audit import AuditSink
from .common import ValidationFailed, digest, iso, require_enum, require_text, stable_id, system_clock
from .detection import dedup_bucket
from .model import SEVERITY_ORDER, Actor, EvidenceKind, EvidenceRef, Severity, Uncertainty
from .store import MemoryRepository, page, expect_revision

STATES = ("OPEN", "TRIAGED", "ESCALATED", "CLOSED", "REOPENED")
TRANSITIONS = {"OPEN": {"TRIAGED"}, "TRIAGED": {"ESCALATED", "CLOSED"}, "ESCALATED": {"CLOSED"},
               "CLOSED": {"REOPENED"}, "REOPENED": {"TRIAGED"}}
CATEGORIES = ("AUTHENTICATION", "PRIVILEGE", "CONFIGURATION", "MALWARE", "NETWORK", "DATA_INTEGRITY",
              "EVIDENCE_TRUST", "THREAT_INTELLIGENCE", "OTHER")
PRIORITIES = ("P1", "P2", "P3", "P4")
DISPOSITIONS = ("TRUE_POSITIVE_RESOLVED", "BENIGN_TRUE_POSITIVE", "FALSE_POSITIVE", "DUPLICATE",
                "INSUFFICIENT_EVIDENCE", "ESCALATED_INCIDENT_RESOLVED")


def dedup_key(tenant_id: str, det: dict, window_seconds: int) -> str:
    return digest({"tenant": tenant_id, "rule": det["rule_id"], "version": det["rule_version"],
                   "values": {k: det["dedup_values"][k] for k in sorted(det["dedup_values"])},
                   "bucket": dedup_bucket(det["event_time"], window_seconds)})


class AlertService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, *, clock=system_clock,
                 incident_exists: Callable[[Actor, str], bool] | None = None,
                 builtin_dedup_window_s: int = 3600):
        self.repo, self.audit, self.clock = repo, audit, clock
        self.incident_exists = incident_exists
        self.builtin_window = builtin_dedup_window_s

    def _audit(self, actor, action, aid, outcome, cid, detail=None):
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                          resource_type="alert", resource_id=aid, outcome=outcome, correlation_id=cid, detail=detail)

    # ------------------------------------------------------------------ correlation (worker)
    def correlate(self, actor: Actor, det: dict, *, correlation_id: str = "-") -> dict:
        authz.require(actor, "soc.alert.execute")
        if det["tenant_id"] != actor.tenant_id or det["outcome"] != "MATCHED":
            raise ValidationFailed(["NOT_A_MATCHED_DETECTION_IN_SCOPE"])
        window = self.builtin_window
        if det["rule_version"]:
            rule = self.repo.read(actor.tenant_id, "rule", f"{det['rule_id']}@{det['rule_version']}")
            window = rule["definition"]["dedup"]["window_seconds"]
        key = dedup_key(actor.tenant_id, det, window)
        alert_id = stable_id("alert", key)
        dref = EvidenceRef(EvidenceKind.DETECTION, det["detection_id"], None, digest(det["inputs"])).to_dict()
        now = iso(self.clock())
        with self.repo.transaction(actor.tenant_id) as tx:
            a = tx.get("alert", alert_id)
            if a is None:
                a = {"alert_id": alert_id, "tenant_id": actor.tenant_id, "dedup_key": key,
                     "rule": {"rule_id": det["rule_id"], "rule_version": det["rule_version"],
                              "rule_digest": det["rule_digest"], "family": det["family"]},
                     "state": "OPEN", "severity": det["severity"], "severity_basis": det["severity_basis"],
                     "uncertainty": det["uncertainty"], "detections": [dref],
                     "events": [i for i in det["inputs"]], "occurrences": 1, "first_seen": det["event_time"],
                     "last_seen": det["event_time"], "triage": None, "disposition": None, "incident_id": None,
                     "reopen_candidates": [], "history": [{"at": now, "actor": actor.principal_id, "from": None,
                                                           "to": "OPEN", "reason": "DETECTION_MATCHED",
                                                           "detection": det["detection_id"]}],
                     "created_at": now}
                tx.insert("alert", alert_id, a)
                outcome = "CREATED"
            elif any(x["ref_id"] == det["detection_id"] for x in a["detections"] + a["reopen_candidates"]):
                outcome = "DUPLICATE_DETECTION"
            elif a["state"] == "CLOSED":
                a["reopen_candidates"].append(dref)
                tx.update("alert", alert_id, a, expected_revision=a["revision"])
                outcome = "REOPEN_CANDIDATE"
            else:
                a["detections"].append(dref)
                for i in det["inputs"]:
                    if i not in a["events"]:
                        a["events"].append(i)
                a["occurrences"] += 1
                a["last_seen"] = max(a["last_seen"], det["event_time"])
                a["first_seen"] = min(a["first_seen"], det["event_time"])
                if SEVERITY_ORDER[Severity(det["severity"])] > SEVERITY_ORDER[Severity(a["severity"])]:
                    a["severity"], a["severity_basis"] = det["severity"], det["severity_basis"]
                a["uncertainty"] = Uncertainty.from_reasons(a["uncertainty"]["reasons"]
                                                            + det["uncertainty"]["reasons"]).to_dict()
                tx.update("alert", alert_id, a, expected_revision=a["revision"])
                outcome = "ATTACHED"
            a = tx.get("alert", alert_id)
        self._audit(actor, "soc.alert.correlate", alert_id, outcome, correlation_id,
                    {"detection": det["detection_id"]})
        return {"outcome": outcome, "alert": a}

    # ------------------------------------------------------------------ SM-08 lifecycle (human)
    def _transition(self, actor: Actor, alert_id: str, to: str, *, expected_revision: int, reason: str,
                    correlation_id: str, mutate=None) -> dict:
        authz.require(actor, "soc.alert.triage", resource_scoped=True)
        require_text(reason, "reason", max_len=2000)
        with self.repo.transaction(actor.tenant_id) as tx:
            a = tx.require("alert", alert_id)
            expect_revision(a, expected_revision)
            if to not in TRANSITIONS.get(a["state"], set()):
                self._audit(actor, f"soc.alert.{to.lower()}", alert_id, "REFUSED", correlation_id,
                            {"reason": f"INVALID_TRANSITION_{a['state']}_TO_{to}"})
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{a['state']}_TO_{to}"})
            entry = {"at": iso(self.clock()), "actor": actor.principal_id, "from": a["state"], "to": to,
                     "reason": reason}
            if mutate:
                mutate(a, entry)
            a["history"].append(entry)
            a["state"] = to
            out = tx.update("alert", alert_id, a, expected_revision=expected_revision)
        self._audit(actor, f"soc.alert.{to.lower()}", alert_id, "SUCCESS", correlation_id)
        return out

    def triage(self, actor: Actor, alert_id: str, *, category: str, priority: str, reason: str,
               scope_evidence: list[dict], expected_revision: int, correlation_id: str) -> dict:
        require_enum(category, CATEGORIES, "category")
        require_enum(priority, PRIORITIES, "priority")
        refs = [EvidenceRef.parse(x).to_dict() for x in scope_evidence]
        if not refs:
            raise ValidationFailed(["SCOPE_EVIDENCE_REQUIRED"])

        def m(a, entry):
            a["triage"] = {"category": category, "priority": priority, "scope_evidence": refs,
                           "by": actor.principal_id, "at": entry["at"]}
        return self._transition(actor, alert_id, "TRIAGED", expected_revision=expected_revision, reason=reason,
                                correlation_id=correlation_id, mutate=m)

    def escalate(self, actor: Actor, alert_id: str, *, incident_id: str, reason: str, expected_revision: int,
                 correlation_id: str) -> dict:
        authz.require(actor, "soc.alert.triage", resource_scoped=True)
        if self.incident_exists is None or not self.incident_exists(actor, incident_id):
            raise NotVisible()

        def m(a, entry):
            a["incident_id"] = incident_id
            entry["incident_id"] = incident_id
        return self._transition(actor, alert_id, "ESCALATED", expected_revision=expected_revision, reason=reason,
                                correlation_id=correlation_id, mutate=m)

    def close(self, actor: Actor, alert_id: str, *, disposition: str, reason: str, expected_revision: int,
              correlation_id: str, incident_disposition_ref: dict | None = None) -> dict:
        authz.require(actor, "soc.alert.triage", resource_scoped=True)
        require_enum(disposition, DISPOSITIONS, "disposition")
        cur = self.repo.read(actor.tenant_id, "alert", alert_id)
        if cur is not None and cur["state"] == "ESCALATED":
            if incident_disposition_ref is None:
                raise ValidationFailed(["INCIDENT_DISPOSITION_REQUIRED"])
            ref = EvidenceRef.parse(incident_disposition_ref)
            if ref.ref_id != cur["incident_id"]:
                raise ValidationFailed(["INCIDENT_DISPOSITION_MISMATCH"])

        def m(a, entry):
            a["disposition"] = {"value": disposition, "reason": reason, "by": actor.principal_id, "at": entry["at"],
                                "incident_disposition": incident_disposition_ref}
        return self._transition(actor, alert_id, "CLOSED", expected_revision=expected_revision, reason=reason,
                                correlation_id=correlation_id, mutate=m)

    def reopen(self, actor: Actor, alert_id: str, *, grounds: list[dict], reason: str, expected_revision: int,
               correlation_id: str) -> dict:
        refs = [EvidenceRef.parse(x).to_dict() for x in grounds]
        if not refs:
            raise ValidationFailed(["REOPEN_GROUNDS_REQUIRED"])

        def m(a, entry):
            entry["grounds"] = refs
            entry["previous_disposition"] = a["disposition"]
            a["disposition"] = None
            for r in refs:
                if r["kind"] == "DETECTION" and r not in a["detections"]:
                    a["detections"].append(r)
        return self._transition(actor, alert_id, "REOPENED", expected_revision=expected_revision, reason=reason,
                                correlation_id=correlation_id, mutate=m)

    def retriage(self, actor: Actor, alert_id: str, *, reason: str, expected_revision: int, correlation_id: str):
        return self._transition(actor, alert_id, "TRIAGED", expected_revision=expected_revision, reason=reason,
                                correlation_id=correlation_id)

    # ------------------------------------------------------------------ reads
    def get(self, actor: Actor, alert_id: str) -> dict:
        authz.require(actor, "soc.alert.read", resource_scoped=True)
        a = self.repo.read(actor.tenant_id, "alert", alert_id)
        if a is None:
            raise NotVisible()
        return a

    def list(self, actor: Actor, *, state: str | None = None, limit: int = 50, cursor: str | None = None) -> dict:
        authz.require(actor, "soc.alert.read")
        if state is not None:
            require_enum(state, STATES, "state")
        rows = self.repo.scan(actor.tenant_id, "alert", lambda a: state is None or a["state"] == state)
        items, nxt = page(rows, sort_key=lambda a: (a["last_seen"], a["alert_id"]), limit=limit, cursor=cursor,
                          cursor_key=lambda a: a["alert_id"])
        return {"items": items, "next_cursor": nxt}
