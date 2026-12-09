"""Incident lifecycle, findings and controlled handoff requests (ENT-INCIDENT; M15, SM-09; CAP-15-01/02).

Incident decisions are human-attributed and separate from deterministic proofs. Evidence is referenced by
exact identity and version (MEC03 evidence, MEC05 forensic examinations, custody actions and provenance
nodes); this module never copies or releases evidence bytes. A handoff request is an attributable *request*
that still needs custodial approval; it produces an outbox intent for MEC05 custody and releases nothing.
"""

from __future__ import annotations

from veritrace.errors import Forbidden, NotVisible, StateNotReady

from . import authz
from .audit import AuditSink
from .common import ValidationFailed, digest, iso, new_id, require_enum, require_id, require_text, system_clock
from .model import Actor, EvidenceRef, Uncertainty
from .store import MemoryRepository, page, expect_revision

STATES = ("OPEN", "TRIAGE", "INVESTIGATING", "REVIEW", "HOLD", "CLOSED", "REOPENED")
TRANSITIONS = {
    "OPEN": {"TRIAGE"}, "TRIAGE": {"INVESTIGATING"}, "INVESTIGATING": {"REVIEW", "HOLD"},
    "REVIEW": {"CLOSED", "INVESTIGATING", "HOLD"}, "HOLD": {"INVESTIGATING", "REVIEW"},
    "CLOSED": {"REOPENED"}, "REOPENED": {"INVESTIGATING"},
}
FINDING_BASIS = ("OBSERVED", "DETERMINISTIC_RESULT", "INFERRED", "HUMAN_CONCLUSION")
DISPOSITIONS = ("CONFIRMED_INCIDENT", "NOT_AN_INCIDENT", "UNDETERMINED_INSUFFICIENT_EVIDENCE", "DUPLICATE_CASE")
HOLD_REASONS = ("AWAITING_EVIDENCE", "AWAITING_APPROVAL", "AWAITING_EXTERNAL_DEPENDENCY")


class IncidentService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, clock=system_clock):
        self.repo, self.audit, self.clock = repo, audit, clock

    def _audit(self, actor, action, iid, outcome, cid, detail=None):
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                          resource_type="incident", resource_id=iid, outcome=outcome, correlation_id=cid,
                          detail=detail)

    def exists(self, actor: Actor, incident_id: str) -> bool:
        return authz.allowed(actor.roles, "incident.read") and \
            self.repo.read(actor.tenant_id, "incident", incident_id) is not None

    def open(self, actor: Actor, *, title: str, trigger: list[dict], correlation_id: str,
             alert_ids: list[str] | None = None) -> dict:
        authz.require(actor, "incident.open")
        require_text(title, "title", max_len=300)
        refs = [EvidenceRef.parse(x).to_dict() for x in trigger]
        if not refs:
            raise ValidationFailed(["ATTRIBUTABLE_TRIGGER_REQUIRED"])
        for aid in alert_ids or []:
            if self.repo.read(actor.tenant_id, "alert", require_id(aid, "alert_id")) is None:
                raise NotVisible()
        iid = new_id()
        now = iso(self.clock())
        rec = {"incident_id": iid, "tenant_id": actor.tenant_id, "title": title, "state": "OPEN",
               "case_revision": 1, "owner": actor.principal_id, "assignees": [], "trigger": refs,
               "alert_ids": sorted(set(alert_ids or [])), "evidence": list(refs), "findings": [],
               "decisions": [], "handoffs": [], "submitted_by": None, "hold": None,
               "history": [{"at": now, "actor": actor.principal_id, "from": None, "to": "OPEN",
                            "reason": "OPENED"}], "created_at": now}
        with self.repo.transaction(actor.tenant_id) as tx:
            tx.insert("incident", iid, rec)
        self._audit(actor, "incident.open", iid, "SUCCESS", correlation_id)
        return self.repo.read(actor.tenant_id, "incident", iid)

    def _move(self, actor: Actor, iid: str, to: str, *, op: str, reason: str, expected_revision: int,
              correlation_id: str, mutate=None) -> dict:
        authz.require(actor, op, resource_scoped=True)
        require_text(reason, "reason", max_len=2000)
        with self.repo.transaction(actor.tenant_id) as tx:
            inc = tx.require("incident", iid)
            expect_revision(inc, expected_revision)
            if to not in TRANSITIONS[inc["state"]]:
                self._audit(actor, f"incident.{to.lower()}", iid, "REFUSED", correlation_id,
                            {"reason": f"INVALID_TRANSITION_{inc['state']}_TO_{to}"})
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{inc['state']}_TO_{to}"})
            entry = {"at": iso(self.clock()), "actor": actor.principal_id, "from": inc["state"], "to": to,
                     "reason": reason}
            if mutate:
                mutate(inc, entry)
            inc["history"].append(entry)
            inc["state"] = to
            out = tx.update("incident", iid, inc, expected_revision=expected_revision)
        self._audit(actor, f"incident.{to.lower()}", iid, "SUCCESS", correlation_id)
        return out

    def triage(self, actor, iid, *, assignees: list[str], reason, expected_revision, correlation_id):
        if not assignees:
            raise ValidationFailed(["ASSIGNEE_REQUIRED"])
        assignees = [require_id(a, "assignee") for a in assignees]

        def m(inc, entry):
            inc["assignees"] = sorted(set(assignees))
            entry["assignees"] = inc["assignees"]
        return self._move(actor, iid, "TRIAGE", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def start_investigation(self, actor, iid, *, reason, expected_revision, correlation_id):
        def m(inc, entry):
            if not inc["evidence"] and not inc["alert_ids"]:
                raise ValidationFailed(["CASE_SCOPE_EMPTY"])
            inc["hold"] = None
        return self._move(actor, iid, "INVESTIGATING", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def add_evidence(self, actor, iid, *, refs: list[dict], expected_revision, correlation_id) -> dict:
        authz.require(actor, "incident.manage", resource_scoped=True)
        parsed = [EvidenceRef.parse(x).to_dict() for x in refs]
        with self.repo.transaction(actor.tenant_id) as tx:
            inc = tx.require("incident", iid)
            if inc["state"] in ("CLOSED",):
                raise StateNotReady(detail={"reason": "CASE_CLOSED_REOPEN_FIRST"})
            for r in parsed:
                if r not in inc["evidence"]:
                    inc["evidence"].append(r)
            out = tx.update("incident", iid, inc, expected_revision=expected_revision)
        self._audit(actor, "incident.evidence.add", iid, "SUCCESS", correlation_id, {"count": len(parsed)})
        return out

    def add_finding(self, actor: Actor, iid: str, *, statement: str, basis: str, evidence: list[dict],
                    uncertainty_reasons: list[str], expected_revision: int, correlation_id: str,
                    supersedes: str | None = None) -> dict:
        """Append a versioned finding. Evidence references are exact versions; uncertainty is explicit."""
        authz.require(actor, "incident.finding.prepare", resource_scoped=True)
        require_text(statement, "statement", max_len=4000)
        require_enum(basis, FINDING_BASIS, "basis")
        refs = [EvidenceRef.parse(x).to_dict() for x in evidence]
        if basis != "HUMAN_CONCLUSION" and not refs:
            raise ValidationFailed(["FINDING_EVIDENCE_REQUIRED"])
        unc = Uncertainty.from_reasons(uncertainty_reasons).to_dict()
        with self.repo.transaction(actor.tenant_id) as tx:
            inc = tx.require("incident", iid)
            if inc["state"] not in ("INVESTIGATING",):
                raise StateNotReady(detail={"reason": "FINDINGS_ONLY_WHILE_INVESTIGATING"})
            fid, version = new_id(), 1
            if supersedes is not None:
                prior = [f for f in inc["findings"] if f["finding_id"] == supersedes]
                if not prior:
                    raise NotVisible()
                fid, version = supersedes, max(f["version"] for f in prior) + 1
            finding = {"finding_id": fid, "version": version, "statement": statement, "basis": basis,
                       "evidence": refs, "uncertainty": unc, "author": actor.principal_id,
                       "created_at": iso(self.clock()), "review_status": "UNREVIEWED"}
            finding["digest"] = digest({k: finding[k] for k in ("finding_id", "version", "statement", "basis",
                                                               "evidence", "uncertainty", "author")})
            inc["findings"].append(finding)
            for r in refs:
                if r not in inc["evidence"]:
                    inc["evidence"].append(r)
            out = tx.update("incident", iid, inc, expected_revision=expected_revision)
        self._audit(actor, "incident.finding.add", iid, "SUCCESS", correlation_id,
                    {"finding": fid, "version": version})
        return out

    def submit_review(self, actor, iid, *, reason, expected_revision, correlation_id):
        def m(inc, entry):
            if not inc["findings"]:
                raise ValidationFailed(["FINDINGS_REQUIRED_FOR_REVIEW"])
            inc["submitted_by"] = actor.principal_id
            entry["findings"] = [f"{f['finding_id']}:{f['version']}" for f in inc["findings"]]
        return self._move(actor, iid, "REVIEW", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def hold(self, actor, iid, *, hold_reason: str, reason, expected_revision, correlation_id):
        require_enum(hold_reason, HOLD_REASONS, "hold_reason")

        def m(inc, entry):
            inc["hold"] = {"reason": hold_reason, "from": inc["state"], "at": entry["at"]}
        return self._move(actor, iid, "HOLD", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def resume(self, actor, iid, *, to: str, reason, expected_revision, correlation_id):
        require_enum(to, ("INVESTIGATING", "REVIEW"), "resume_to")
        cur = self.get(actor, iid)
        if cur["state"] != "HOLD":
            raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{cur['state']}_TO_{to}"})
        if to == "REVIEW" and (cur["hold"] or {}).get("from") != "REVIEW":
            raise StateNotReady(detail={"reason": "RESUME_TO_REVIEW_ONLY_FROM_REVIEW_HOLD"})

        def m(inc, entry):
            entry["hold"] = inc["hold"]
            inc["hold"] = None
        return self._move(actor, iid, to, op="incident.manage", reason=reason, expected_revision=expected_revision,
                          correlation_id=correlation_id, mutate=m)

    def return_for_changes(self, actor, iid, *, reason, expected_revision, correlation_id):
        return self._move(actor, iid, "INVESTIGATING", op="incident.close.approve", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id)

    def close(self, actor: Actor, iid: str, *, disposition: str, reason: str, expected_revision: int,
              correlation_id: str) -> dict:
        """REVIEW -> CLOSED by a distinct reviewer. Evidence and custody remain preserved."""
        require_enum(disposition, DISPOSITIONS, "disposition")

        def m(inc, entry):
            if inc["submitted_by"] == actor.principal_id:
                self._audit(actor, "incident.closed", iid, "DENIED", correlation_id,
                            {"reason": "SEPARATION_OF_DUTIES"})
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            for f in inc["findings"]:
                if f["review_status"] == "UNREVIEWED":
                    f["review_status"] = "REVIEWED"
                    f["reviewed_by"] = actor.principal_id
            decision = {"decision_id": new_id(), "case_revision": inc["case_revision"], "disposition": disposition,
                        "reason": reason, "by": actor.principal_id, "at": entry["at"],
                        "findings": [f"{f['finding_id']}:{f['version']}" for f in inc["findings"]],
                        "evidence": list(inc["evidence"])}
            inc["decisions"].append(decision)
            entry["decision_id"] = decision["decision_id"]
        return self._move(actor, iid, "CLOSED", op="incident.close.approve", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def reopen(self, actor: Actor, iid: str, *, grounds: list[dict], reason: str, expected_revision: int,
               correlation_id: str) -> dict:
        refs = [EvidenceRef.parse(x).to_dict() for x in grounds]
        if not refs:
            raise ValidationFailed(["REOPEN_GROUNDS_REQUIRED"])

        def m(inc, entry):
            inc["case_revision"] += 1
            entry["grounds"] = refs
            entry["previous_decision"] = inc["decisions"][-1]["decision_id"] if inc["decisions"] else None
            inc["submitted_by"] = None
            for r in refs:
                if r not in inc["evidence"]:
                    inc["evidence"].append(r)
        return self._move(actor, iid, "REOPENED", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id, mutate=m)

    def resume_after_reopen(self, actor, iid, *, reason, expected_revision, correlation_id):
        return self._move(actor, iid, "INVESTIGATING", op="incident.manage", reason=reason,
                          expected_revision=expected_revision, correlation_id=correlation_id)

    # ----------------------------------------------------------------- handoff (request only)
    def request_handoff(self, actor: Actor, iid: str, *, recipient: str, purpose: str, evidence: list[dict],
                        expected_revision: int, correlation_id: str) -> dict:
        authz.require(actor, "incident.finding.prepare", resource_scoped=True)
        require_id(recipient, "recipient")
        require_text(purpose, "purpose", max_len=1000)
        refs = [EvidenceRef.parse(x).to_dict() for x in evidence]
        if not refs:
            raise ValidationFailed(["HANDOFF_SCOPE_REQUIRED"])
        with self.repo.transaction(actor.tenant_id) as tx:
            inc = tx.require("incident", iid)
            if any(r not in inc["evidence"] for r in refs):
                raise ValidationFailed(["HANDOFF_OUTSIDE_CASE_EVIDENCE"])
            h = {"handoff_id": new_id(), "recipient": recipient, "purpose": purpose, "evidence": refs,
                 "requested_by": actor.principal_id, "requested_at": iso(self.clock()),
                 "state": "PENDING_CUSTODIAL_APPROVAL", "decided_by": None, "released": False}
            inc["handoffs"].append(h)
            out = tx.update("incident", iid, inc, expected_revision=expected_revision)
        self._audit(actor, "incident.handoff.request", iid, "SUCCESS", correlation_id, {"handoff": h["handoff_id"]})
        return out

    def decide_handoff(self, actor: Actor, iid: str, handoff_id: str, *, approve: bool, reason: str,
                       expected_revision: int, correlation_id: str) -> dict:
        """Custodian review. Approval only queues an INCIDENT_HANDOFF_REQUEST intent for MEC05 custody.request."""
        authz.require(actor, "incident.handoff.review", resource_scoped=True)
        require_text(reason, "reason", max_len=1000)
        with self.repo.transaction(actor.tenant_id) as tx:
            inc = tx.require("incident", iid)
            hs = [h for h in inc["handoffs"] if h["handoff_id"] == handoff_id]
            if not hs:
                raise NotVisible()
            h = hs[0]
            if h["state"] != "PENDING_CUSTODIAL_APPROVAL":
                raise StateNotReady(detail={"reason": "HANDOFF_ALREADY_DECIDED"})
            if h["requested_by"] == actor.principal_id:
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            if h["recipient"] == actor.principal_id:  # PRB-CL-19: the recipient never approves its own release
                raise Forbidden(detail={"reason": "SELF_APPROVAL_PROHIBITED"})
            h["state"] = "APPROVED_PENDING_CUSTODY_TRANSFER" if approve else "DECLINED"
            h["decided_by"], h["decision_reason"] = actor.principal_id, reason
            out = tx.update("incident", iid, inc, expected_revision=expected_revision)
            if approve:
                tx.enqueue("INCIDENT_HANDOFF_REQUEST", f"{iid}:{handoff_id}", digest(h["evidence"]))
        self._audit(actor, "incident.handoff.decide", iid, h["state"], correlation_id, {"handoff": handoff_id})
        return out

    # ----------------------------------------------------------------- reads
    def get(self, actor: Actor, iid: str) -> dict:
        authz.require(actor, "incident.read", resource_scoped=True)
        inc = self.repo.read(actor.tenant_id, "incident", iid)
        if inc is None:
            raise NotVisible()
        return inc

    def list(self, actor: Actor, *, state: str | None = None, limit: int = 50, cursor: str | None = None) -> dict:
        authz.require(actor, "incident.read")
        if state is not None:
            require_enum(state, STATES, "state")
        rows = self.repo.scan(actor.tenant_id, "incident", lambda i: state is None or i["state"] == state)
        items, nxt = page(rows, sort_key=lambda i: (i["created_at"], i["incident_id"]), limit=limit, cursor=cursor,
                          cursor_key=lambda i: i["incident_id"])
        return {"items": items, "next_cursor": nxt}
