"""BB-06 / BB-07 fixture targets: incremental SM-06 gap state machine (independent of the oracle)."""
from __future__ import annotations

from .common import Base


class Correct(Base):
    TARGET_ID = "streams-correct"
    VERIFY_AUTH = True

    def setup(self):
        self.streams: dict[tuple, dict] = {}

    def _s(self, p):
        return self.streams.setdefault((p["tenant"], p["streamId"]), {"epochs": {}, "health": [], "now": 0})

    def grace_of(self, ep):
        return ep["grace"]

    def _health_at(self, s, t):
        st = "OK"
        for at, v in s["health"]:
            if at <= t:
                st = v
        return st

    def confirm_state(self, s, rec):
        return "CONFIRMED_OBSERVABLE" if self._health_at(s, rec["deadline"]) == "OK" else "UNKNOWN"

    def _advance(self, s, t):
        s["now"] = max(s["now"], t)
        for ep in s["epochs"].values():
            for rec in ep["gaps"].values():
                if rec["state"] == "PENDING" and rec["deadline"] <= t:
                    rec["state"] = self.confirm_state(s, rec)

    def _open_gaps(self, ep, lo, hi, t):
        for m in range(lo, hi + 1):
            if m not in ep["obs"] and m not in ep["gaps"]:
                ep["gaps"][m] = {"state": "PENDING", "detect": t, "deadline": t + self.grace_of(ep)}

    def op_register_stream(self, p, m):
        s = self._s(p)
        s["epochs"].setdefault(p["epoch"], {"grace": p["graceSeconds"], "obs": {}, "gaps": {}, "upper": 0})
        return {"result": "OK"}

    def late_arrival(self, rec):
        if rec["state"] == "PENDING":
            rec["state"] = "DELAYED_RESOLVED"
        elif rec["state"] == "CONFIRMED_OBSERVABLE":
            rec["state"] = "REOPENED"

    def find_epoch(self, s, p):
        return s["epochs"].get(p["epoch"])

    def op_observe(self, p, m):
        s = self._s(p)
        t = p["arrivalTime"]
        self._advance(s, t)
        ep = self.find_epoch(s, p)
        if ep is None:
            return {"result": "REJECTED_EPOCH"}
        seq = p["seq"]
        if seq in ep["obs"]:
            same = ep["obs"][seq]["evidenceId"] == p["evidenceId"]
            return {"result": "DUPLICATE" if same else "CONFLICT"}
        if not self.accept_late(ep, seq):
            return {"result": "ACCEPTED"}
        ep["obs"][seq] = {"evidenceId": p["evidenceId"], "eventTime": p["eventTime"], "arrivalTime": t}
        rec = self.gap_record(s, p, seq)
        if rec is not None:
            self.late_arrival(rec)
        if seq > ep["upper"] + 1:
            self._open_gaps(ep, ep["upper"] + 1, seq - 1, t)
        ep["upper"] = max(ep["upper"], seq)
        return {"result": "ACCEPTED"}

    def accept_late(self, ep, seq):
        return True

    def gap_record(self, s, p, seq):
        return s["epochs"][p["epoch"]]["gaps"].get(seq)

    def op_checkpoint(self, p, m):
        s = self._s(p)
        self._advance(s, p["at"])
        ep = s["epochs"].get(p["epoch"])
        if ep is None:
            return {"result": "REJECTED_EPOCH"}
        if self.VERIFY_AUTH and not p.get("authenticated"):
            return {"result": "IGNORED_UNAUTHENTICATED"}
        th = p["throughSeq"]
        if th > ep["upper"]:
            self._open_gaps(ep, ep["upper"] + 1, th, p["at"])
            ep["upper"] = th
        return {"result": "OK"}

    def op_health(self, p, m):
        s = self._s(p)
        self._advance(s, p["at"])
        s["health"].append((p["at"], p["status"]))
        return {"result": "OK"}

    def op_close_scope(self, p, m):
        s = self._s(p)
        self._advance(s, p["at"])
        ep = s["epochs"].get(p["epoch"])
        for rec in (ep or {"gaps": {}})["gaps"].values():
            if rec["state"] == "UNKNOWN":
                rec["state"] = "CLOSED_SCOPE"
        return {"result": "OK"}

    def op_evaluate(self, p, m):
        s = self._s(p)
        self._advance(s, p["now"])
        out = []
        for epoch in sorted(s["epochs"]):
            for seq in sorted(s["epochs"][epoch]["gaps"]):
                st = s["epochs"][epoch]["gaps"][seq]["state"]
                if out and out[-1]["epoch"] == epoch and out[-1]["state"] == st and out[-1]["toSeq"] == seq - 1:
                    out[-1]["toSeq"] = seq
                else:
                    out.append({"epoch": epoch, "fromSeq": seq, "toSeq": seq, "state": st})
        return {"result": "OK", "gaps": out}

    def op_get_event(self, p, m):
        ep = self._s(p)["epochs"].get(p["epoch"]) or {"obs": {}}
        o = ep["obs"].get(p["seq"])
        if o is None:
            return {"result": "NOT_FOUND"}
        return {"result": "FOUND", "evidenceId": o["evidenceId"], "eventTime": o["eventTime"], "arrivalTime": o["arrivalTime"]}


class ImmediateConfirm(Correct):
    """Ignores the grace period: a gap is confirmed as soon as it is detected."""

    def grace_of(self, ep):
        return 0


class TrustsUnauthenticated(Correct):
    """Unauthenticated checkpoints (rate/heartbeat style) create gaps."""

    VERIFY_AUTH = False


class NoReopen(Correct):
    """A late arrival after confirmation leaves the gap CONFIRMED (premature confirmation hidden)."""

    def late_arrival(self, rec):
        if rec["state"] == "PENDING":
            rec["state"] = "DELAYED_RESOLVED"


class HealthIgnored(Correct):
    """Confirms gaps although source health was unavailable at the deadline."""

    def confirm_state(self, s, rec):
        return "CONFIRMED_OBSERVABLE"


class EpochBlind(Correct):
    """Resolves a gap from an observation with the same sequence number in another epoch."""

    def gap_record(self, s, p, seq):
        for ep in s["epochs"].values():
            if seq in ep["gaps"] and ep["gaps"][seq]["state"] in ("PENDING", "CONFIRMED_OBSERVABLE"):
                return ep["gaps"][seq]
        return None


class ArrivalAsEventTime(Correct):
    """Stores arrival time as the event time."""

    def op_observe(self, p, m):
        return super().op_observe({**p, "eventTime": p["arrivalTime"]}, m)


class DropsLate(Correct):
    """Discards evidence whose sequence is below the highest sequence seen (still acknowledges it)."""

    def accept_late(self, ep, seq):
        return seq > ep["upper"]
