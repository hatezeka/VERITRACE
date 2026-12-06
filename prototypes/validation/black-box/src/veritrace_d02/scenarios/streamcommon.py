"""Shared case builder for the stream fixture contract (BB-06, BB-07)."""
from __future__ import annotations

from ..oracles import streams as SO
from ..protocol import Step
from .base import expect_eq, resp

STREAM_CONTRACT_OPS = {
    "register_stream": {"in": ["tenant", "streamId", "epoch", "graceSeconds"], "out": ["result"]},
    "observe": {"in": ["tenant", "streamId", "epoch", "seq", "evidenceId", "eventTime", "arrivalTime"],
                "out": ["result (ACCEPTED|DUPLICATE|CONFLICT|REJECTED_EPOCH)"]},
    "checkpoint": {"in": ["tenant", "streamId", "epoch", "throughSeq", "authenticated", "at"], "out": ["result"]},
    "health": {"in": ["tenant", "streamId", "status (OK|UNAVAILABLE)", "at"], "out": ["result"]},
    "close_scope": {"in": ["tenant", "streamId", "epoch", "reason", "at"], "out": ["result"]},
    "evaluate": {"in": ["tenant", "streamId", "now"], "out": ["gaps[] {epoch, fromSeq, toSeq, state in SM-06}"]},
    "get_event": {"in": ["tenant", "streamId", "epoch", "seq"], "out": ["evidenceId", "eventTime", "arrivalTime"]},
}


class Script:
    def __init__(self, gen):
        self.gen = gen
        self.tenant, self.stream = gen.tenant(), gen.ident("stm")
        self.steps: list[Step] = []
        self.events: list[dict] = []
        self.graces: dict[int, int] = {}
        self.evals: list[dict] = []
        self.gets: list[dict] = []
        self.event_meta: dict[tuple, dict] = {}
        self.obs_results: list[dict] = []

    def _p(self, **kw):
        return {"tenant": self.tenant, "streamId": self.stream, **kw}

    def register(self, epoch, grace):
        self.graces[epoch] = grace
        self.steps.append(Step("request", "register_stream", self._p(epoch=epoch, graceSeconds=grace)))

    def obs(self, epoch, seq, t, *, event_time=None, evidence_id=None, expect="ACCEPTED"):
        key = (epoch, seq)
        if evidence_id is None:
            evidence_id = self.event_meta.get(key, {}).get("evidenceId") or self.gen.ident("ev")
        if event_time is None:
            event_time = self.event_meta.get(key, {}).get("eventTime") or (1_700_000_000 + seq * 7 + epoch * 100_000)
        self.event_meta.setdefault(key, {"evidenceId": evidence_id, "eventTime": event_time, "arrivalTime": t})
        self.obs_results.append({"step": len(self.steps), "result": expect})
        self.steps.append(Step("request", "observe", self._p(epoch=epoch, seq=seq, evidenceId=evidence_id,
                                                              eventTime=event_time, arrivalTime=t)))
        if expect == "ACCEPTED":
            self.events.append({"kind": "observe", "epoch": epoch, "seq": seq, "arrival": t})

    def checkpoint(self, epoch, through, auth, t):
        self.steps.append(Step("request", "checkpoint", self._p(epoch=epoch, throughSeq=through, authenticated=auth, at=t)))
        self.events.append({"kind": "checkpoint", "epoch": epoch, "throughSeq": through, "authenticated": auth, "at": t})

    def health(self, status, t):
        self.steps.append(Step("request", "health", self._p(status=status, at=t)))
        self.events.append({"kind": "health", "status": status, "at": t})

    def close(self, epoch, t):
        self.steps.append(Step("request", "close_scope", self._p(epoch=epoch, reason="source decommissioned", at=t)))
        self.events.append({"kind": "close", "epoch": epoch, "at": t})

    def evaluate(self, now):
        self.evals.append({"step": len(self.steps), "gaps": SO.evaluate(list(self.events), dict(self.graces), now)})
        self.steps.append(Step("request", "evaluate", self._p(now=now)))

    def get(self, epoch, seq):
        meta = self.event_meta[(epoch, seq)]
        self.gets.append({"step": len(self.steps), **meta})
        self.steps.append(Step("request", "get_event", self._p(epoch=epoch, seq=seq)))

    def reference(self, category):
        return {"category": category, "evaluations": self.evals, "gets": self.gets, "observeResults": self.obs_results}


def check_stream(ref, obs) -> list[str]:
    reasons = []
    for o in ref["observeResults"]:
        expect_eq(reasons, f"observe[{o['step']}].result", resp(obs, o["step"]).get("result"), o["result"])
    for ev in ref["evaluations"]:
        r = resp(obs, ev["step"])
        gaps = r.get("gaps")
        if isinstance(gaps, list):
            for g in gaps:
                if not isinstance(g, dict) or g.get("state") not in SO.STATES or set(g) - {"epoch", "fromSeq", "toSeq", "state"}:
                    reasons.append(f"evaluate[{ev['step']}] non-contract gap record {g!r} (no inference beyond SM-06)")
        expect_eq(reasons, f"evaluate[{ev['step']}].gaps", gaps, ev["gaps"])
    for g in ref["gets"]:
        r = resp(obs, g["step"])
        for k in ("evidenceId", "eventTime", "arrivalTime"):
            expect_eq(reasons, f"get_event[{g['step']}].{k}", r.get(k), g[k])
    return reasons
