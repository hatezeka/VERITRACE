"""Rule lifecycle and deterministic detection evaluation (M13; CAP-13-02, US-M13-002).

Rule lifecycle: DRAFT -> APPROVED -> ACTIVE -> DISABLED | SUPERSEDED; an invalid definition is stored as
QUARANTINED and can never be approved. Definitions are immutable per (rule_id, version). The approver must be
a different principal from the preparer.

A *detection* is one rule evaluation result with its exact inputs. It is not an alert (M14 owns alerts) and
not an incident (M15). NOT_MATCHED and NOT_APPLICABLE outcomes are kept as per-event evaluation summaries so
a reviewer can reproduce why a rule did not apply.
"""

from __future__ import annotations

import datetime as dt
from typing import Callable

from veritrace.errors import Forbidden, NotVisible, StateNotReady

from . import authz
from .audit import AuditSink
from .common import ValidationFailed, iso, parse_rfc3339, require_aware, require_text, stable_id, system_clock, to_ms
from .model import Actor, EvidenceKind, EvidenceRef, Uncertainty
from .rules import definition_digest, evaluate_event, group_value, validate_definition
from .store import MemoryRepository, expect_revision

RULE_TRANSITIONS = {"DRAFT": {"APPROVED"}, "APPROVED": {"ACTIVE"}, "ACTIVE": {"DISABLED", "SUPERSEDED"},
                    "DISABLED": set(), "SUPERSEDED": set(), "QUARANTINED": set()}

CoverageFn = Callable[[str, str, dt.datetime, dt.datetime], dict]


def event_ref(ev: dict) -> dict:
    return EvidenceRef(EvidenceKind.EVENT, ev["event_id"], str(ev["event_revision"]), ev["digest"]).to_dict()


class RuleService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, clock=system_clock):
        self.repo, self.audit, self.clock = repo, audit, clock

    def _audit(self, actor, action, rid, outcome, cid, detail=None):
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                          resource_type="rule", resource_id=rid, outcome=outcome, correlation_id=cid, detail=detail)

    def prepare(self, actor: Actor, definition: dict, *, correlation_id: str) -> dict:
        authz.require(actor, "soc.rule.prepare")
        canon, reasons = validate_definition(definition)
        rid = canon.get("rule_id") if isinstance(canon, dict) else None
        ver = canon.get("version") if isinstance(canon, dict) else None
        if not isinstance(rid, str) or not isinstance(ver, int) or isinstance(ver, bool) or reasons and (
                "INVALID_RULE_ID" in reasons or "INVALID_RULE_VERSION" in reasons):
            self._audit(actor, "soc.rule.prepare", None, "REJECTED", correlation_id, {"reason": ",".join(reasons)})
            raise ValidationFailed(reasons or ["INVALID_RULE_IDENTITY"])
        key = f"{rid}@{ver}"
        dig = definition_digest(canon)
        rec = {"rule_id": rid, "version": ver, "definition": canon, "digest": dig,
               "state": "QUARANTINED" if reasons else "DRAFT", "quarantine_reasons": reasons,
               "prepared_by": actor.principal_id, "approved_by": None, "prepared_at": iso(self.clock()),
               "history": []}
        with self.repo.transaction(actor.tenant_id) as tx:
            cur = tx.get("rule", key)
            if cur is not None:
                if cur["digest"] != dig:
                    raise ValidationFailed(["RULE_VERSION_IMMUTABLE"])
                return cur
            tx.insert("rule", key, rec)
        self._audit(actor, "soc.rule.prepare", key, rec["state"], correlation_id,
                    {"digest": dig, "reason": ",".join(reasons)} if reasons else {"digest": dig})
        return self.repo.read(actor.tenant_id, "rule", key)

    def _move(self, actor: Actor, op: str, rule_id: str, version: int, to: str, expected_revision: int,
              reason: str | None, correlation_id: str) -> dict:
        authz.require(actor, op, resource_scoped=False)
        key = f"{rule_id}@{version}"
        with self.repo.transaction(actor.tenant_id) as tx:
            r = tx.require("rule", key)
            expect_revision(r, expected_revision)
            if to not in RULE_TRANSITIONS[r["state"]]:
                self._audit(actor, f"soc.rule.{to.lower()}", key, "REFUSED", correlation_id,
                            {"reason": f"INVALID_TRANSITION_{r['state']}_TO_{to}"})
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{r['state']}_TO_{to}"})
            if to == "APPROVED" and r["prepared_by"] == actor.principal_id:
                self._audit(actor, "soc.rule.approved", key, "DENIED", correlation_id,
                            {"reason": "SEPARATION_OF_DUTIES"})
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            if to == "ACTIVE":
                for other in tx.scan("rule", lambda x: x["rule_id"] == rule_id and x["state"] == "ACTIVE"):
                    other["history"].append({"at": iso(self.clock()), "actor": actor.principal_id,
                                             "from": "ACTIVE", "to": "SUPERSEDED", "reason": f"superseded by {key}"})
                    other["state"] = "SUPERSEDED"
                    tx.update("rule", f"{rule_id}@{other['version']}", other, expected_revision=other["revision"])
            r["history"].append({"at": iso(self.clock()), "actor": actor.principal_id, "from": r["state"], "to": to,
                                 "reason": reason})
            if to == "APPROVED":
                r["approved_by"] = actor.principal_id
            r["state"] = to
            out = tx.update("rule", key, r, expected_revision=expected_revision)
        self._audit(actor, f"soc.rule.{to.lower()}", key, "SUCCESS", correlation_id)
        return out

    def approve(self, actor, rule_id, version, *, expected_revision, correlation_id):
        return self._move(actor, "soc.rule.approve", rule_id, version, "APPROVED", expected_revision, None,
                          correlation_id)

    def activate(self, actor, rule_id, version, *, expected_revision, correlation_id):
        return self._move(actor, "soc.rule.approve", rule_id, version, "ACTIVE", expected_revision, None,
                          correlation_id)

    def disable(self, actor, rule_id, version, *, reason, expected_revision, correlation_id):
        require_text(reason, "reason", max_len=500)
        return self._move(actor, "soc.rule.approve", rule_id, version, "DISABLED", expected_revision, reason,
                          correlation_id)

    def active(self, tenant_id: str) -> list[dict]:
        return sorted(self.repo.scan(tenant_id, "rule", lambda r: r["state"] == "ACTIVE"),
                      key=lambda r: (r["rule_id"], r["version"]))

    def get(self, actor: Actor, rule_id: str, version: int) -> dict:
        authz.require(actor, "soc.rule.read", resource_scoped=True)
        r = self.repo.read(actor.tenant_id, "rule", f"{rule_id}@{version}")
        if r is None:
            raise NotVisible()
        return r


class DetectionService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, rules: RuleService, *,
                 coverage: CoverageFn | None = None, on_detection: Callable[[Actor, dict], object] | None = None,
                 clock=system_clock):
        self.repo, self.audit, self.rules, self.coverage = repo, audit, rules, coverage
        self.on_detection, self.clock = on_detection, clock

    def _store(self, actor: Actor, det: dict) -> tuple[dict, bool]:
        with self.repo.transaction(actor.tenant_id) as tx:
            cur = tx.get("detection", det["detection_id"])
            if cur is not None:
                return cur, False
            tx.insert("detection", det["detection_id"], det)
            return tx.get("detection", det["detection_id"]), True

    def evaluate_event(self, actor: Actor, event: dict, *, correlation_id: str) -> dict:
        """Evaluate every ACTIVE single-event rule against one exact event revision (worker operation)."""
        authz.require(actor, "soc.detect.execute")
        if event.get("tenant_id") != actor.tenant_id:
            raise NotVisible()
        now = iso(self.clock())
        summary, created = {}, []
        for rule in self.rules.active(actor.tenant_id):
            d = rule["definition"]
            if d.get("aggregate") is not None:
                continue
            ev = evaluate_event(d, event)
            summary[f"{rule['rule_id']}@{rule['version']}"] = {"outcome": ev.outcome, "reason": ev.reason,
                                                                "missing_fields": list(ev.missing_fields)}
            if ev.outcome not in ("MATCHED", "MISSING_FIELDS", "INDETERMINATE"):
                continue
            reasons = list(event["uncertainty"]["reasons"])
            if ev.outcome != "MATCHED":
                reasons.append("MISSING_FIELDS")
            det = {
                "detection_id": stable_id("detection", actor.tenant_id, rule["rule_id"], rule["version"],
                                          event["event_id"], event["event_revision"], event["digest"]),
                "tenant_id": actor.tenant_id, "rule_id": rule["rule_id"], "rule_version": rule["version"],
                "rule_digest": rule["digest"], "family": d["family"], "outcome": ev.outcome,
                "reason": ev.reason, "missing_fields": list(ev.missing_fields),
                "inputs": [event_ref(event)], "group": None,
                "window": {"start": event["times"]["effective_time"], "end": event["times"]["effective_time"]},
                "event_time": event["times"]["effective_time"],
                "dedup_values": {k: group_value(event, k) for k in d["dedup"]["key_fields"]},
                "severity": d["severity"], "severity_basis": f"rule:{d['severity_basis']}",
                "uncertainty": Uncertainty.from_reasons(reasons).to_dict(),
                "coverage": None, "evaluated_at": now, "evaluator": actor.principal_id,
                "explanation": f"{d['title']} -> {ev.outcome}",
            }
            stored, new = self._store(actor, det)
            if new:
                created.append(stored)
        key = f"{event['event_id']}#{event['event_revision']}"
        with self.repo.transaction(actor.tenant_id) as tx:
            if tx.get("evaluation", key) is None:
                tx.insert("evaluation", key, {"event": event_ref(event), "evaluated_at": now, "rules": summary})
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.detect.event",
                          resource_type="event", resource_id=event["event_id"], outcome="SUCCESS",
                          correlation_id=correlation_id, detail={"rules": len(summary), "detections": len(created)})
        alerts = []
        for det in created:
            if det["outcome"] == "MATCHED" and self.on_detection is not None:
                alerts.append(self.on_detection(actor, det))
        return {"summary": summary, "detections": created, "alerts": alerts}

    def evaluate_window(self, actor: Actor, rule_id: str, version: int, start: dt.datetime, end: dt.datetime, *,
                        correlation_id: str) -> dict:
        """Aggregate rule over [start, end). Negatives require COMPLETE coverage of every in-scope source."""
        authz.require(actor, "soc.detect.execute")
        start, end = require_aware(start, "start"), require_aware(end, "end")
        rule = self.repo.read(actor.tenant_id, "rule", f"{rule_id}@{version}")
        if rule is None:
            raise NotVisible()
        if rule["state"] != "ACTIVE":
            raise StateNotReady(detail={"reason": "RULE_NOT_ACTIVE"})
        d = rule["definition"]
        agg = d.get("aggregate")
        if agg is None:
            raise ValidationFailed(["RULE_NOT_AGGREGATE"])
        if not start < end or (end - start).total_seconds() > agg["window_seconds"]:
            raise ValidationFailed(["WINDOW_EXCEEDS_RULE_WINDOW"])
        s, e = iso(start), iso(end)
        events = self.repo.scan(actor.tenant_id, "event", lambda r: r["state"] == "CURRENT"
                                and s <= r["times"]["effective_time"] < e)
        srcs = d.get("scope", {}).get("source_ids") or sorted(
            {p["profile"]["source_id"] for p in self.repo.scan(actor.tenant_id, "source_profile",
                                                                lambda r: r["state"] == "ACTIVE")})
        coverage = {sid: (self.coverage(actor.tenant_id, sid, start, end) if self.coverage
                          else {"status": "NOT_OBSERVABLE", "reason": "NO_COVERAGE_PROVIDER"}) for sid in srcs}
        complete = all(c["status"] == "COMPLETE" for c in coverage.values())
        groups: dict[str, dict] = {}
        unknown_inputs = []
        for ev in sorted(events, key=lambda r: (r["times"]["effective_time"], r["event_id"])):
            r = evaluate_event(d, ev)
            if r.outcome == "NOT_APPLICABLE" or r.outcome == "NOT_MATCHED":
                continue
            gvals = {g: group_value(ev, g) for g in agg.get("group_by", [])}
            if r.outcome != "MATCHED" or any(v is None for v in gvals.values()):
                unknown_inputs.append(event_ref(ev))
                continue
            gk = stable_id("group", *[f"{k}={gvals[k]}" for k in sorted(gvals)])
            g = groups.setdefault(gk, {"values": gvals, "events": [], "distinct": set(), "reasons": set()})
            g["events"].append(ev)
            df = agg.get("distinct_field")
            g["distinct"].add(group_value(ev, df) if df else f"{ev['event_id']}#{ev['event_revision']}")
            g["reasons"].update(ev["uncertainty"]["reasons"])
        now = iso(self.clock())
        results, created = [], []
        for gk, g in sorted(groups.items()):
            count = len({x for x in g["distinct"] if x is not None})
            if count >= agg["threshold"]:
                outcome = "MATCHED"
            elif unknown_inputs or not complete:
                outcome = "INDETERMINATE"
            else:
                outcome = "NOT_MATCHED"
            reasons = set(g["reasons"])
            if not complete:
                reasons.add("COVERAGE_INCOMPLETE")
            if unknown_inputs:
                reasons.add("MISSING_FIELDS")
            det = {
                "detection_id": stable_id("detection-window", actor.tenant_id, rule_id, version, s, e, gk,
                                          *sorted(f"{x['event_id']}#{x['event_revision']}" for x in g["events"])),
                "tenant_id": actor.tenant_id, "rule_id": rule_id, "rule_version": version,
                "rule_digest": rule["digest"], "family": d["family"], "outcome": outcome, "reason": None,
                "missing_fields": [], "inputs": [event_ref(x) for x in g["events"]], "group": g["values"],
                "count": count, "threshold": agg["threshold"], "window": {"start": s, "end": e},
                "event_time": s,
                "dedup_values": {k: (g["values"].get(k) if k in g["values"] else None)
                                 for k in d["dedup"]["key_fields"]},
                "severity": d["severity"], "severity_basis": f"rule:{d['severity_basis']}",
                "uncertainty": Uncertainty.from_reasons(reasons).to_dict(), "coverage": coverage,
                "evaluated_at": now, "evaluator": actor.principal_id,
                "explanation": f"{count} distinct of threshold {agg['threshold']} in window",
            }
            results.append({"group": g["values"], "outcome": outcome, "count": count})
            if outcome in ("MATCHED", "INDETERMINATE"):
                stored, new = self._store(actor, det)
                if new:
                    created.append(stored)
        if groups:
            window_negative = None
        elif unknown_inputs or not complete:
            window_negative = "INDETERMINATE"
        else:
            window_negative = "NOT_MATCHED"
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.detect.window",
                          resource_type="rule", resource_id=f"{rule_id}@{version}", outcome="SUCCESS",
                          correlation_id=correlation_id,
                          detail={"groups": len(groups), "coverage_complete": complete})
        alerts = [self.on_detection(actor, x) for x in created
                  if x["outcome"] == "MATCHED" and self.on_detection is not None]
        return {"rule": f"{rule_id}@{version}", "window": {"start": s, "end": e}, "groups": results,
                "window_without_groups": window_negative, "coverage": coverage,
                "unknown_inputs": unknown_inputs, "detections": created, "alerts": alerts}

    def record_signal(self, actor: Actor, *, rule_id: str, family: str, severity: str, severity_basis: str,
                      inputs: list[dict], dedup_values: dict, event_time: str, uncertainty: Uncertainty,
                      explanation: str, correlation_id: str) -> tuple[dict, object]:
        """Built-in detections produced by Engine H or CTI matching (rule_version 0 = built-in, not tenant DSL)."""
        authz.require(actor, "soc.detect.execute")
        if parse_rfc3339(event_time) is None:
            raise ValidationFailed(["INVALID_EVENT_TIME"])
        det = {
            "detection_id": stable_id("detection-builtin", actor.tenant_id, rule_id,
                                      *sorted(f"{i['kind']}:{i['ref_id']}:{i.get('version')}" for i in inputs)),
            "tenant_id": actor.tenant_id, "rule_id": rule_id, "rule_version": 0, "rule_digest": None,
            "family": family, "outcome": "MATCHED", "reason": None, "missing_fields": [], "inputs": inputs,
            "group": None, "window": {"start": event_time, "end": event_time}, "event_time": event_time,
            "dedup_values": dedup_values, "severity": severity, "severity_basis": severity_basis,
            "uncertainty": uncertainty.to_dict(), "coverage": None, "evaluated_at": iso(self.clock()),
            "evaluator": actor.principal_id, "explanation": explanation, "builtin": True,
        }
        stored, new = self._store(actor, det)
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.detect.signal",
                          resource_type="detection", resource_id=stored["detection_id"],
                          outcome="CREATED" if new else "DUPLICATE", correlation_id=correlation_id)
        alert = self.on_detection(actor, stored) if new and self.on_detection is not None else None
        return stored, alert

    def get(self, actor: Actor, detection_id: str) -> dict:
        authz.require(actor, "soc.detection.read", resource_scoped=True)
        d = self.repo.read(actor.tenant_id, "detection", detection_id)
        if d is None:
            raise NotVisible()
        return d


def dedup_bucket(event_time: str, window_seconds: int) -> int:
    t = parse_rfc3339(event_time)
    return to_ms(t) // (window_seconds * 1000)
