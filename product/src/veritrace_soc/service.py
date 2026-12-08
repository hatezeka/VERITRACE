"""Reference composition of the SOC-CTI.01 services (laboratory wiring; Master Engineering owns production).

Wiring, in-process and synchronous for the reference implementation. Each step also leaves the durable
outbox intent (SM-14) the production worker would consume:

  event ingest --(SOC_DETECT_EVALUATE)--> rule evaluation --> detection --> alert correlation (dedup)
           \\--> Engine H observation (sequence streams)          \\--> CTI correlation --> intelligence match
                                                                         --> built-in CONTEXT detection --> alert
  gap evaluation (SOC_GAP_EVALUATE) --> CONFIRMED_OBSERVABLE / UNKNOWN --> built-in EVIDENCE_TRUST detection
"""

from __future__ import annotations

import datetime as dt

from veritrace_c02 import gaps as H

from .alerts import AlertService
from .audit import AuditSink, MemoryAudit
from .bcbcti import ShareService
from .common import system_clock
from .cti import CtiService
from .detection import DetectionService, RuleService
from .events import EventService
from .incidents import IncidentService
from .matching import MatchService, match_ref
from .missing import MissingEvidenceBoundary
from .model import Actor, EvidenceKind, EvidenceRef, Uncertainty
from .store import MemoryRepository


class SocCti:
    def __init__(self, *, repo: MemoryRepository | None = None, audit: AuditSink | None = None, clock=system_clock,
                 max_open_gaps_per_epoch: int = 10_000):
        self.clock = clock
        self.repo = repo or MemoryRepository(clock)
        self.audit = audit or MemoryAudit(clock)
        self.gaps = MissingEvidenceBoundary(self.audit, max_open_gaps_per_epoch=max_open_gaps_per_epoch)
        self.rules = RuleService(self.repo, self.audit, clock)
        self.incidents = IncidentService(self.repo, self.audit, clock)
        self.alerts = AlertService(self.repo, self.audit, clock=clock, incident_exists=self.incidents.exists)
        self.detections = DetectionService(self.repo, self.audit, self.rules, coverage=self.gaps.coverage,
                                           on_detection=self._alert_from_detection, clock=clock)
        self.cti = CtiService(self.repo, self.audit, clock)
        self.matches = MatchService(self.repo, self.audit, self.cti, on_relevant=self._signal_from_match, clock=clock)
        self.shares = ShareService(self.repo, self.audit, self.cti, clock)
        self.events = EventService(self.repo, self.audit, sequence_hook=self._observe_sequence,
                                   coverage=self.gaps.coverage, on_event=self._after_event)

    # -------------------------------------------------------------- hooks
    def _observe_sequence(self, actor: Actor, ev: dict) -> dict | None:
        st = ev["stream"]
        key = H.StreamKey(actor.tenant_id, ev["attribution"]["source_id"], st["stream_id"])
        epoch = st.get("epoch") or self.gaps.current_epoch(key.tenant, key.source, key.stream) or "unregistered-epoch"
        return self.gaps.observe(actor, source_id=key.source, stream_id=key.stream, epoch=epoch,
                                 sequence=st["sequence"], evidence_id=f"{ev['event_id']}",
                                 digest_hex=ev["raw"]["digest"][7:],
                                 receipt_time=dt.datetime.fromisoformat(ev["times"]["receipt_time"].replace("Z",
                                                                                                         "+00:00")),
                                 observation_id=ev["observation_id"])

    def _after_event(self, actor: Actor, ev: dict) -> None:
        self.detections.evaluate_event(actor, ev, correlation_id=f"ingest:{ev['event_id']}")
        self.matches.correlate_event(actor, ev, correlation_id=f"ingest:{ev['event_id']}")

    def _alert_from_detection(self, actor: Actor, det: dict):
        return self.alerts.correlate(actor, det, correlation_id=f"detection:{det['detection_id']}")

    def _signal_from_match(self, actor: Actor, m: dict, ev: dict, _ctx: dict):
        partial = m["classification"] == "PARTIAL_PATTERN_TERM"
        return self.detections.record_signal(
            actor, rule_id="builtin.context.cti-match", family="CONTEXT",
            severity="LOW" if partial else "MEDIUM",
            severity_basis="builtin: CTI match is triage context; not derived from producer confidence",
            inputs=[m["event"], m["cti"], match_ref(m)],
            dedup_values={"stix_id": m["cti"]["ref_id"], "observable": m["observable"]["value_digest"]},
            event_time=m["event_time"], uncertainty=Uncertainty.from_reasons(m["uncertainty"]["reasons"]),
            explanation=m["explanation"], correlation_id=f"match:{m['match_id']}")

    # -------------------------------------------------------------- P26 evaluation driver
    def evaluate_gaps(self, actor: Actor, now: dt.datetime) -> dict:
        trans = self.gaps.evaluate(actor, now)
        signals = []
        scopes = self.gaps.scopes_of(actor.tenant_id, [t["gap_id"] for t in trans])
        for t in trans:
            sig = MissingEvidenceBoundary.signal_for(t, scopes.get(t["gap_id"], {"source_id": "?", "stream_id": "?",
                                                                                 "epoch": "?"}))
            if sig is None:
                continue
            det, alert = self.detections.record_signal(
                actor, rule_id=sig["rule_id"], family="EVIDENCE_TRUST", severity=sig["severity"],
                severity_basis=sig["severity_basis"],
                inputs=[EvidenceRef(EvidenceKind.GAP, t["gap_id"], t["to"]).to_dict()],
                dedup_values={"gap": t["gap_id"], "state": t["to"]},
                event_time=now.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                uncertainty=sig["uncertainty"], explanation=sig["explanation"], correlation_id=f"gap:{t['gap_id']}")
            signals.append({"transition": t, "detection_id": det["detection_id"],
                            "alert": alert["alert"]["alert_id"] if alert else None})
        return {"transitions": trans, "signals": signals}
