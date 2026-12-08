"""Event-to-intelligence correlation (M16; CAP-16-03, US-M16-003).

An *intelligence match* is its own entity: exact event revision x exact CTI version x observable, with a
classification. It is not a detection, not an alert and not a confirmed incident; a RELEVANT_ACTIVE match is
offered to M13 as a built-in CONTEXT detection with CTI_SOURCE_CLAIM uncertainty. Joins are constrained by
tenant (index partition), observable type, exact version state and validity window at *event* time.
"""

from __future__ import annotations

import datetime as dt
from typing import Callable

from veritrace.errors import NotVisible

from . import authz
from .audit import AuditSink
from .common import digest, iso, require_aware, stable_id, system_clock
from .cti import CtiService
from .detection import event_ref
from .model import Actor, EvidenceKind, EvidenceRef, Uncertainty
from .observables import event_field_observable, normalize
from .stix import ts_key
from .store import MemoryRepository, page

CLASSES = ("RELEVANT_ACTIVE", "PARTIAL_PATTERN_TERM", "OUT_OF_VALIDITY_WINDOW", "STALE_AT_EVALUATION",
           "REVOKED_EXCLUDED")


class MatchService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, cti: CtiService, *,
                 on_relevant: Callable[[Actor, dict, dict, dict], object] | None = None, clock=system_clock):
        self.repo, self.audit, self.cti, self.on_relevant, self.clock = repo, audit, cti, on_relevant, clock

    def _classify(self, rec: dict, obs: dict, event_time: str) -> str:
        if rec["state"] == "REVOKED":
            return "REVOKED_EXCLUDED"
        if rec["state"] == "STALE":
            return "STALE_AT_EVALUATION"
        ek = ts_key(event_time)
        vf, vu = rec["valid_from"], rec["valid_until"]
        if (vf is not None and ek < ts_key(vf)) or (vu is not None and ek >= ts_key(vu)):
            return "OUT_OF_VALIDITY_WINDOW"
        return "PARTIAL_PATTERN_TERM" if obs.get("conjunctive") else "RELEVANT_ACTIVE"

    def correlate_event(self, actor: Actor, event: dict, *, correlation_id: str = "-") -> list[dict]:
        authz.require(actor, "cti.correlate.execute")
        if event.get("tenant_id") != actor.tenant_id:
            raise NotVisible()
        et = event["times"]["effective_time"]
        made = []
        for field in sorted(event["fields"]):
            value = event["fields"][field]
            otype = event_field_observable(field, value)
            if otype is None or value is None:
                continue
            norm, _ = normalize(otype, value)
            if norm is None:
                continue
            for key in sorted(self.cti.candidates(actor.tenant_id, otype, norm)):
                rec = self.repo.read(actor.tenant_id, "cti_object", key)
                if rec is None or rec["tenant_id"] != actor.tenant_id:
                    continue
                obs = next(o for o in rec["observables"] if (o["type"], o["value"]) == (otype, norm))
                cls = self._classify(rec, obs, et)
                reasons = ["CTI_SOURCE_CLAIM"] + (["TIMING_UNQUALIFIED"]
                                                  if event["times"]["clock_quality"] != "SYNCHRONIZED" else [])
                m = {
                    "match_id": stable_id("match", actor.tenant_id, event["event_id"], event["event_revision"],
                                          rec["stix_id"], rec["version"], otype, norm),
                    "tenant_id": actor.tenant_id, "classification": cls, "event": event_ref(event),
                    "event_field": field, "event_time": et, "event_time_basis": event["times"]["effective_basis"],
                    "cti": self.cti.cti_ref(rec), "collection_id": rec["collection_id"],
                    "observable": {"type": otype, "value": norm, "sco_id": obs["sco_id"],
                                   "value_digest": digest({"t": otype, "v": norm})},
                    "assertion_kind": rec["assertion_kind"], "disposition_claim": rec["disposition_claim"],
                    "producer_confidence": rec["producer_confidence"], "source_id": rec["source_id"],
                    "validity": {"valid_from": rec["valid_from"], "valid_until": rec["valid_until"]},
                    "uncertainty": Uncertainty.from_reasons(reasons).to_dict(),
                    "explanation": (f"Exact {otype} equality between event field {field} and {rec['stix_id']} "
                                    f"version {rec['version']} ({cls}). An indicator match is context for "
                                    "triage, not proof of compromise."),
                    "not_proof_of_compromise": True, "evaluated_at": iso(self.clock()),
                }
                with self.repo.transaction(actor.tenant_id) as tx:
                    new = tx.get("intel_match", m["match_id"]) is None
                    if new:
                        tx.insert("intel_match", m["match_id"], m)
                if new:
                    made.append(m)
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="cti.correlate.event",
                          resource_type="event", resource_id=event["event_id"], outcome="SUCCESS",
                          correlation_id=correlation_id, detail={"matches": len(made)})
        for m in made:
            if m["classification"] in ("RELEVANT_ACTIVE", "PARTIAL_PATTERN_TERM") and self.on_relevant is not None:
                self.on_relevant(actor, m, event, {})
        return made

    def correlate_indicator(self, actor: Actor, key: str, *, start: dt.datetime, end: dt.datetime,
                            correlation_id: str = "-") -> list[dict]:
        """Retrospective correlation of one activated CTI version over a bounded event window."""
        authz.require(actor, "cti.correlate.execute")
        start, end = require_aware(start, "start"), require_aware(end, "end")
        rec = self.repo.read(actor.tenant_id, "cti_object", key)
        if rec is None:
            raise NotVisible()
        s, e = iso(start), iso(end)
        wanted = {(o["type"], o["value"]) for o in rec["observables"]}
        out = []
        for ev in self.repo.scan(actor.tenant_id, "event", lambda r: r["state"] == "CURRENT"
                                 and s <= r["times"]["effective_time"] < e):
            hit = False
            for f, v in ev["fields"].items():
                t = event_field_observable(f, v)
                if t and v is not None and (t, normalize(t, v)[0]) in wanted:
                    hit = True
                    break
            if hit:
                out += self.correlate_event(actor, ev, correlation_id=correlation_id)
        return [m for m in out if m["cti"]["ref_id"] == rec["stix_id"]]

    def get(self, actor: Actor, match_id: str) -> dict:
        authz.require(actor, "cti.match.read", resource_scoped=True)
        m = self.repo.read(actor.tenant_id, "intel_match", match_id)
        if m is None:
            raise NotVisible()
        return m

    def list(self, actor: Actor, *, classification: str | None = None, limit: int = 50,
             cursor: str | None = None) -> dict:
        authz.require(actor, "cti.match.read")
        rows = self.repo.scan(actor.tenant_id, "intel_match",
                              lambda m: classification is None or m["classification"] == classification)
        items, nxt = page(rows, sort_key=lambda m: (m["event_time"], m["match_id"]), limit=limit, cursor=cursor,
                          cursor_key=lambda m: m["match_id"])
        return {"items": items, "next_cursor": nxt}


def match_ref(m: dict) -> dict:
    return EvidenceRef(EvidenceKind.INTELLIGENCE_MATCH, m["match_id"], None, digest(m["cti"])).to_dict()
