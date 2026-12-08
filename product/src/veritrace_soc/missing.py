"""P26 boundary to the qualified Engine H (veritrace_c02.gaps, byte-identical vendor of C02@abc5b7a).

The boundary adds tenant enforcement, authorization, audit and a SOC vocabulary; it never re-implements
SM-06. Engine H decides gap state. This module only *classifies* its outputs so that delayed, missing,
reordered, duplicated, conflicting and unavailable observations stay distinguishable:

* only CONFIRMED_OBSERVABLE is reported as missing evidence, and only for instrumented expectations;
* an absent or late heartbeat is a telemetry-health signal (COLLECTOR_SILENT / HEALTH_UNKNOWN). Engine H
  never creates or confirms a gap from a heartbeat, and this boundary never upgrades one to evidence loss;
* an observation outside an authenticated epoch or approved stream profile is UNAVAILABLE (held, no
  inference), never in-order and never missing.

Times are integer milliseconds since the Unix epoch (Engine H takes caller-defined integer time units).
Grace windows, heartbeat cadence, clock qualification and gap capacity are explicit inputs (PD-03/PD-08 open).
"""

from __future__ import annotations

import datetime as dt
import threading
from dataclasses import dataclass

from veritrace.errors import NotVisible
from veritrace_c02 import gaps as H
from veritrace_c02.common import Interval, ValidationError

from . import authz
from .audit import AuditSink
from .common import ValidationFailed, iso, require_id, require_text, to_ms
from .model import Actor, EvidenceKind, EvidenceRef, Uncertainty

ARRIVAL_CLASS: dict[H.Arrival, str] = {
    H.Arrival.ACCEPTED_FIRST: "IN_ORDER",
    H.Arrival.ACCEPTED_IN_ORDER: "IN_ORDER",
    H.Arrival.ACCEPTED_GAP_OPENED: "GAP_OPENED",              # expectation pending, NOT missing
    H.Arrival.ACCEPTED_BELOW_FIRST_OBSERVED: "REORDERED",
    H.Arrival.ACCEPTED_OUT_OF_ORDER: "REORDERED",             # filled a pending hole before its deadline
    H.Arrival.ACCEPTED_LATE_AFTER_DEADLINE: "DELAYED",
    H.Arrival.ACCEPTED_LATE_REOPENED: "DELAYED",              # premature confirmation reopened
    H.Arrival.ACCEPTED_LATE_UNKNOWN: "DELAYED",
    H.Arrival.ACCEPTED_LATE_CLOSED_SCOPE: "DELAYED",
    H.Arrival.ACCEPTED_IN_COARSE_RANGE: "DELAYED",
    H.Arrival.ACCEPTED_UNSEQUENCED: "UNSEQUENCED",            # completeness not observable
    H.Arrival.DUPLICATE: "DUPLICATED",
    H.Arrival.CONFLICT_SEQUENCE: "CONFLICT",
    H.Arrival.CONFLICT_IDENTITY: "CONFLICT",
    H.Arrival.REJECTED_INVALID: "REJECTED",
    H.Arrival.REJECTED_BEFORE_EPOCH_START: "REJECTED",
    H.Arrival.UNKNOWN_EPOCH: "UNAVAILABLE",
    H.Arrival.UNKNOWN_STREAM: "UNAVAILABLE",
}
assert set(ARRIVAL_CLASS) == set(H.Arrival), "every Engine H arrival must have a SOC classification"

GAP_CLASS: dict[H.GapState, str] = {
    H.GapState.PENDING: "AWAITING_WITHIN_OR_BEFORE_GRACE",
    H.GapState.DELAYED_RESOLVED: "DELAYED_RESOLVED",
    H.GapState.CONFIRMED_OBSERVABLE: "MISSING_CONFIRMED_OBSERVABLE",
    H.GapState.UNKNOWN: "UNAVAILABLE_UNKNOWN",
    H.GapState.REOPENED: "REOPENED_PREMATURE_CONFIRMATION",
    H.GapState.CLOSED_SCOPE: "CLOSED_SCOPE_UNOBSERVABLE",
}


@dataclass(frozen=True)
class StreamConfig:
    tenant_id: str
    source_id: str
    stream_id: str
    profile_version: str
    contiguous: bool
    heartbeat: tuple[int, int, int] | None      # (interval_ms, slack_ms, clock_uncertainty_ms) or None
    grace: H.FixedGracePolicy | H.AdaptiveGracePolicy
    clock_qualified: bool


class MissingEvidenceBoundary:
    """One Engine H instance; tenants are isolated by StreamKey and by actor-tenant enforcement here."""

    def __init__(self, audit: AuditSink, *, max_open_gaps_per_epoch: int):
        self.audit = audit
        self.engine = H.MissingEvidenceDetector(max_open_gaps_per_epoch=max_open_gaps_per_epoch)
        self._cfg: dict[H.StreamKey, StreamConfig] = {}
        self._history: dict[H.StreamKey, list[H.DelaySample]] = {}
        self._latest_authenticated: dict[H.StreamKey, str] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------ configuration
    def configure_stream(self, actor: Actor, cfg: StreamConfig, *, correlation_id: str) -> None:
        authz.require(actor, "soc.gap.adjudicate")
        if cfg.tenant_id != actor.tenant_id:
            raise ValidationFailed(["TENANT_MISMATCH"])
        try:
            key = H.StreamKey(cfg.tenant_id, cfg.source_id, cfg.stream_id)
            sem = H.SequenceSemantics.CONTIGUOUS if cfg.contiguous else H.SequenceSemantics.UNSEQUENCED
            with self._lock:
                self.engine.register_profile(H.StreamProfile(key, sem, cfg.profile_version))
                if cfg.heartbeat is not None and key not in self._cfg:
                    self.engine.register_heartbeat_policy(key, H.HeartbeatPolicy(*cfg.heartbeat))
                self._cfg[key] = cfg
        except ValidationError as e:
            raise ValidationFailed(["ENGINE_H_CONFIGURATION_REJECTED"], str(e)) from None
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.configure",
                          resource_type="stream", resource_id=f"{cfg.source_id}/{cfg.stream_id}", outcome="SUCCESS",
                          correlation_id=correlation_id, detail={"policy": cfg.grace.policy_id})

    def register_epoch(self, actor: Actor, *, source_id: str, stream_id: str, epoch: str, authenticated: bool,
                       start_sequence: int | None, basis_ref: str | None, correlation_id: str) -> None:
        """Only an authenticated epoch (restart evidence verified outside the engine) can reset continuity."""
        authz.require(actor, "soc.gap.adjudicate")
        try:
            with self._lock:
                self.engine.register_epoch(H.EpochRecord(H.Scope(actor.tenant_id, source_id, stream_id, epoch),
                                                         authenticated, start_sequence, basis_ref))
                if authenticated:
                    self._latest_authenticated[H.StreamKey(actor.tenant_id, source_id, stream_id)] = epoch
        except ValidationError as e:
            raise ValidationFailed(["EPOCH_REJECTED"], str(e)) from None
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.epoch",
                          resource_type="stream", resource_id=f"{source_id}/{stream_id}/{epoch}",
                          outcome="AUTHENTICATED" if authenticated else "UNAUTHENTICATED",
                          correlation_id=correlation_id)

    def current_epoch(self, tenant_id: str, source_id: str, stream_id: str) -> str | None:
        """Engine H's active epoch, else the latest authenticated registration (used when a source record
        carries no epoch field). None means no authenticated epoch: observations are held as UNAVAILABLE."""
        key = H.StreamKey(tenant_id, source_id, stream_id)
        with self._lock:
            return self.engine.active_epoch(key) or self._latest_authenticated.get(key)

    def record_delay_sample(self, actor: Actor, *, source_id: str, stream_id: str, delay_ms: int,
                            censored: bool = False) -> None:
        authz.require(actor, "soc.gap.observe")
        key = H.StreamKey(actor.tenant_id, source_id, stream_id)
        with self._lock:
            self._history.setdefault(key, []).append(H.DelaySample(delay_ms, censored))

    # ------------------------------------------------------------ intake
    def observe(self, actor: Actor, *, source_id: str, stream_id: str, epoch: str, sequence: int | None,
                evidence_id: str, digest_hex: str, receipt_time: dt.datetime, observation_id: str,
                event_interval_ms: tuple[int, int] | None = None, correlation_id: str = "-") -> dict:
        authz.require(actor, "soc.gap.observe")
        try:
            scope = H.Scope(actor.tenant_id, source_id, stream_id, epoch)
            interval = Interval(*event_interval_ms) if event_interval_ms else None
        except ValidationError:
            raise ValidationFailed(["INVALID_SCOPE"]) from None
        with self._lock:
            r = self.engine.observe(H.Observation(scope, sequence, evidence_id, digest_hex, to_ms(receipt_time),
                                                  observation_id, interval))
        cls = ARRIVAL_CLASS[r.arrival]
        out = {"classification": cls, "engine_arrival": r.arrival.value, "detail": r.detail,
               "scope": {"source_id": source_id, "stream_id": stream_id, "epoch": epoch},
               "sequence": sequence, "gaps_opened": list(r.gaps_opened),
               "transitions": [self._t(g, t) for g, t in r.transitions], "epoch_transition": r.epoch_transition,
               "is_missing_evidence": False,
               "engine": "veritrace_c02.gaps (Engine H, C02@abc5b7a)"}
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.observe",
                          resource_type="stream", resource_id=f"{source_id}/{stream_id}/{epoch}", outcome=cls,
                          correlation_id=correlation_id, detail={"arrival": r.arrival.value})
        return out

    def heartbeat(self, actor: Actor, *, source_id: str, stream_id: str, epoch: str, receipt_time: dt.datetime,
                  heartbeat_id: str, authenticated: bool) -> str:
        authz.require(actor, "soc.gap.observe")
        key = H.StreamKey(actor.tenant_id, source_id, stream_id)
        try:
            with self._lock:
                return self.engine.record_heartbeat(H.Heartbeat(key, epoch, to_ms(receipt_time), heartbeat_id,
                                                                authenticated)).value
        except ValidationError:
            return "NO_HEARTBEAT_CONTRACT"

    # ------------------------------------------------------------ time-driven evaluation
    def evaluate(self, actor: Actor, now: dt.datetime, *, correlation_id: str = "-") -> list[dict]:
        authz.require(actor, "soc.gap.observe")
        now_ms = to_ms(now)
        with self._lock:
            mine = {k: c for k, c in self._cfg.items() if k.tenant == actor.tenant_id}
            grace = {k: c.grace.decide(self._history.get(k, ())) for k, c in mine.items()}
            clocks = {k: c.clock_qualified for k, c in mine.items()}
            # Engine H evaluates every board it holds; other tenants' boards receive no grace decision and no
            # clock qualification from this call, so their PENDING gaps are skipped and nothing is reported back.
            trans = self.engine.evaluate(now_ms, grace, clock_qualified=clocks)
            mine_ids = self._gap_ids(actor.tenant_id) if trans else set()
        own = [self._t(g, t) for g, t in trans if g in mine_ids]
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.evaluate",
                          resource_type="stream", resource_id=None, outcome="SUCCESS", correlation_id=correlation_id,
                          detail={"transitions": len(own)})
        return own

    def _gap_ids(self, tenant_id: str) -> set[str]:
        return {g.gap_id for s in self.engine.scopes() if s.tenant == tenant_id for g in self.engine.gaps(s)}

    def scopes_of(self, tenant_id: str, gap_ids: list[str]) -> dict[str, dict]:
        """Internal (service wiring): scope of each of this tenant's gap ids."""
        wanted, out = set(gap_ids), {}
        with self._lock:
            for s in self._scopes(tenant_id):
                for g in self.engine.gaps(s):
                    if g.gap_id in wanted:
                        out[g.gap_id] = {"source_id": s.source, "stream_id": s.stream, "epoch": s.epoch}
        return out

    def _gap_tenant(self, gap_id: str) -> str | None:
        for scope in self.engine.scopes():
            if gap_id.startswith(f"gap:{scope}:"):
                for g in self.engine.gaps(scope):
                    if g.gap_id == gap_id:
                        return scope.tenant
        return None

    @staticmethod
    def _t(gap_id: str, t: H.Transition) -> dict:
        return {"gap_id": gap_id, "from": t.frm.value if t.frm else None, "to": t.to.value if t.to else None,
                "to_class": GAP_CLASS.get(t.to) if t.to else None, "at_ms": t.at, "reason": t.reason,
                "basis": {k: (list(v) if isinstance(v, tuple) else v) for k, v in t.basis}}

    # ------------------------------------------------------------ authorized adjudication
    def close_scope(self, actor: Actor, gap_id: str, *, reason: str, at: dt.datetime, correlation_id: str) -> dict:
        authz.require(actor, "soc.gap.adjudicate", resource_scoped=True)
        require_text(reason, "reason", max_len=500)
        if self._gap_tenant(gap_id) != actor.tenant_id:
            raise NotVisible()
        try:
            with self._lock:
                t = self.engine.close_scope(gap_id, actor.principal_id, reason.replace("\n", " ")[:256], to_ms(at))
        except (H.InvalidTransition, KeyError) as e:  # KeyError: the gap is no longer open (terminal)
            from veritrace.errors import StateNotReady
            raise StateNotReady(detail={"reason": "SM06_TRANSITION_REFUSED"}) from e
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.close_scope",
                          resource_type="gap", resource_id=gap_id, outcome="SUCCESS", correlation_id=correlation_id)
        return self._t(gap_id, t)

    def revise_basis(self, actor: Actor, gap_id: str, *, basis_ref: str, at: dt.datetime,
                     correlation_id: str) -> dict:
        authz.require(actor, "soc.gap.adjudicate", resource_scoped=True)
        require_id(basis_ref, "basis_ref")
        if self._gap_tenant(gap_id) != actor.tenant_id:
            raise NotVisible()
        try:
            with self._lock:
                t = self.engine.revise_basis(gap_id, actor.principal_id, basis_ref, to_ms(at))
        except (H.InvalidTransition, KeyError) as e:  # KeyError: the gap is no longer open (terminal)
            from veritrace.errors import StateNotReady
            raise StateNotReady(detail={"reason": "SM06_TRANSITION_REFUSED"}) from e
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.gap.revise_basis",
                          resource_type="gap", resource_id=gap_id, outcome="SUCCESS", correlation_id=correlation_id)
        return self._t(gap_id, t)

    # ------------------------------------------------------------ queries
    def _scopes(self, tenant_id: str, source_id: str | None = None) -> list[H.Scope]:
        return [s for s in self.engine.scopes() if s.tenant == tenant_id and (source_id is None or s.source == source_id)]

    def gaps(self, actor: Actor, *, source_id: str | None = None) -> list[dict]:
        authz.require(actor, "soc.gap.read")
        out = []
        with self._lock:
            for s in self._scopes(actor.tenant_id, source_id):
                for g in self.engine.gaps(s):
                    out.append({"gap_id": g.gap_id, "scope": {"source_id": s.source, "stream_id": s.stream,
                                                              "epoch": s.epoch},
                                "interval": [g.lo, g.hi], "size": g.size, "state": g.state.value,
                                "classification": GAP_CLASS[g.state], "coarse": g.coarse,
                                "unknown_cause": g.unknown_cause, "premature_confirmation": g.premature_confirmation,
                                "is_missing_evidence": g.state is H.GapState.CONFIRMED_OBSERVABLE,
                                "history": [self._t(g.gap_id, t) for t in g.history]})
        return out

    def stream_health(self, actor: Actor, *, source_id: str, stream_id: str, now: dt.datetime) -> dict:
        authz.require(actor, "soc.gap.read")
        key = H.StreamKey(actor.tenant_id, source_id, stream_id)
        with self._lock:
            h = self.engine.stream_health(key, to_ms(now))
        return {"health": h.value, "meaning": {
            "HEALTHY": "Authenticated heartbeats within allowance. Health only; not completeness.",
            "SILENT": "Collector silence: a telemetry-health signal, not evidence loss.",
            "UNKNOWN": "No heartbeat contract or no heartbeat yet: health unknown."}[h.value]}

    def coverage(self, tenant_id: str, source_id: str, start: dt.datetime, end: dt.datetime) -> dict:
        """Observable coverage of [start, end) for detections and queries (no authz: internal provider)."""
        t0, t1 = to_ms(start), to_ms(end)
        with self._lock:
            cfgs = [c for k, c in self._cfg.items() if k.tenant == tenant_id and k.source == source_id]
            if not cfgs:
                return {"status": "NOT_OBSERVABLE", "reason": "NO_STREAM_CONTRACT"}
            reasons, open_gaps, silent = [], [], []
            for c in cfgs:
                key = H.StreamKey(tenant_id, source_id, c.stream_id)
                if not c.contiguous:
                    reasons.append("UNSEQUENCED_STREAM")
                if not c.clock_qualified:
                    reasons.append("CLOCK_UNQUALIFIED")
                mon = self.engine._monitors.get(key)  # read-only use of the engine's own monitor
                if mon is None:
                    reasons.append("NO_HEARTBEAT_CONTRACT")
                else:
                    ha = mon.health_over(t0, t1)
                    if ha.health is H.Health.UNKNOWN:
                        reasons.append("HEALTH_UNKNOWN")
                    elif ha.health is H.Health.SILENT:
                        silent += [list(p) for p in ha.silent_periods]
                for s in self._scopes(tenant_id, source_id):
                    if s.stream != c.stream_id:
                        continue
                    for g in self.engine.gaps(s, include_terminal=False):
                        open_gaps.append({"gap_id": g.gap_id, "state": g.state.value, "interval": [g.lo, g.hi]})
            if reasons:
                return {"status": "NOT_OBSERVABLE", "reason": ",".join(sorted(set(reasons))),
                        "open_gaps": open_gaps, "silent_periods_ms": silent}
            if open_gaps or silent:
                return {"status": "PARTIAL", "reason": "OPEN_GAPS" if open_gaps else "COLLECTOR_SILENT",
                        "open_gaps": open_gaps, "silent_periods_ms": silent}
            return {"status": "COMPLETE", "reason": None, "open_gaps": [], "silent_periods_ms": []}

    # ------------------------------------------------------------ SOC signals from Engine H outputs
    @staticmethod
    def signal_for(transition: dict, scope: dict) -> dict | None:
        """Map a transition to a built-in EVIDENCE_TRUST signal description, or None.

        Only CONFIRMED_OBSERVABLE produces a missing-evidence signal. UNKNOWN produces an availability signal
        whose uncertainty is HIGH and whose wording never claims loss.
        """
        to = transition["to"]
        if to == "CONFIRMED_OBSERVABLE":
            return {"rule_id": "builtin.evidence-trust.confirmed-observable-gap", "severity": "HIGH",
                    "severity_basis": "builtin:authenticated contiguous expectation unmet after grace",
                    "uncertainty": Uncertainty.from_reasons([]),
                    "explanation": (f"Expected sequence interval {transition['basis'].get('interval')} not received "
                                    f"in {scope['source_id']}/{scope['stream_id']}/{scope['epoch']} after grace "
                                    "under authenticated epoch, qualified clock and healthy collector. Tail loss "
                                    "and never-generated records are outside what this can detect.")}
        if to == "UNKNOWN":
            return {"rule_id": "builtin.telemetry.availability-unknown", "severity": "LOW",
                    "severity_basis": "builtin:expectation not substantiated; availability unknown",
                    "uncertainty": Uncertainty.from_reasons(["COVERAGE_NOT_OBSERVABLE"]),
                    "explanation": (f"Gap state UNKNOWN ({transition['reason']}). Not evidence loss: the "
                                    "observation basis is insufficient.")}
        return None

    @staticmethod
    def gap_ref(gap_id: str, state: str) -> dict:
        return EvidenceRef(EvidenceKind.GAP, gap_id, state).to_dict()


def window_iso(start: dt.datetime, end: dt.datetime) -> dict:
    return {"start": iso(start), "end": iso(end)}
