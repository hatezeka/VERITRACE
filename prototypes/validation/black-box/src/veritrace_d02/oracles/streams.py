"""Independent observation oracle for the D02 stream fixture contract (SM-06 states).

Fixture rules (PROTOTYPE; grace values are evaluator inputs, PD-08):
- Within an epoch sequences start at 1. The expected upper bound is the maximum of observed
  sequences and *authenticated* checkpoint throughSeq. Unauthenticated checkpoints never create gaps.
- A missing sequence is detected at the earliest arrival of a higher sequence or authenticated
  checkpoint covering it. Its deadline is detection + grace.
- Missing at evaluation time: PENDING before the deadline; at/after the deadline CONFIRMED_OBSERVABLE
  if the last health report at or before the deadline is OK (or absent), otherwise UNKNOWN.
- Arrival before the deadline -> DELAYED_RESOLVED; arrival after confirmation -> REOPENED
  (premature confirmation preserved).
- close_scope moves UNKNOWN gaps of that epoch to CLOSED_SCOPE.
- Duplicates and observations from another epoch never resolve a gap.
The oracle computes each sequence's state directly from the event log (no state machine).
"""
from __future__ import annotations

STATES = ("PENDING", "DELAYED_RESOLVED", "UNKNOWN", "CONFIRMED_OBSERVABLE", "REOPENED", "CLOSED_SCOPE")


def evaluate(events: list[dict], epoch_grace: dict[int, int], now: int) -> list[dict]:
    """events: chronological list of {"kind": observe|checkpoint|health|close, ...}."""
    out = []
    for epoch, grace in sorted(epoch_grace.items()):
        first_arrival: dict[int, int] = {}
        covered: list[tuple[int, int]] = []  # (throughSeq, at)
        health: list[tuple[int, str]] = []
        closed_at = None
        for e in events:
            if e.get("epoch") != epoch and e["kind"] != "health":
                continue
            if e["kind"] == "observe":
                first_arrival.setdefault(e["seq"], e["arrival"])
            elif e["kind"] == "checkpoint" and e["authenticated"]:
                covered.append((e["throughSeq"], e["at"]))
            elif e["kind"] == "health":
                health.append((e["at"], e["status"]))
            elif e["kind"] == "close":
                closed_at = e["at"] if closed_at is None else closed_at
        upper = max([s for s in first_arrival] + [c[0] for c in covered] + [0])
        per_seq = []
        for m in range(1, upper + 1):
            detect_candidates = [a for s, a in first_arrival.items() if s > m] + [at for th, at in covered if th >= m]
            if m in first_arrival and (not detect_candidates or first_arrival[m] <= min(detect_candidates)):
                continue  # never missing
            detect = min(detect_candidates)
            deadline = detect + grace
            arr = first_arrival.get(m)
            if arr is not None and arr <= now:
                state = "DELAYED_RESOLVED" if arr < deadline else "REOPENED"
            elif now < deadline:
                state = "PENDING"
            else:
                hs = [st for at, st in health if at <= deadline]
                state = "CONFIRMED_OBSERVABLE" if (not hs or hs[-1] == "OK") else "UNKNOWN"
                if state == "UNKNOWN" and closed_at is not None and closed_at <= now:
                    state = "CLOSED_SCOPE"
            per_seq.append((m, state))
        # compress
        for m, st in per_seq:
            if out and out[-1]["epoch"] == epoch and out[-1]["state"] == st and out[-1]["toSeq"] == m - 1:
                out[-1]["toSeq"] = m
            else:
                out.append({"epoch": epoch, "fromSeq": m, "toSeq": m, "state": st})
    return out


def selfcheck() -> list[dict]:
    ev = [{"kind": "observe", "epoch": 1, "seq": 1, "arrival": 10}, {"kind": "observe", "epoch": 1, "seq": 4, "arrival": 20}]
    a = evaluate(ev, {1: 30}, 25) == [{"epoch": 1, "fromSeq": 2, "toSeq": 3, "state": "PENDING"}]
    b = evaluate(ev, {1: 30}, 50) == [{"epoch": 1, "fromSeq": 2, "toSeq": 3, "state": "CONFIRMED_OBSERVABLE"}]
    ev2 = ev + [{"kind": "observe", "epoch": 1, "seq": 2, "arrival": 30}, {"kind": "observe", "epoch": 1, "seq": 3, "arrival": 60}]
    c = evaluate(ev2, {1: 30}, 70) == [{"epoch": 1, "fromSeq": 2, "toSeq": 2, "state": "DELAYED_RESOLVED"},
                                       {"epoch": 1, "fromSeq": 3, "toSeq": 3, "state": "REOPENED"}]
    ev3 = ev + [{"kind": "health", "status": "UNAVAILABLE", "at": 21}]
    d = evaluate(ev3, {1: 30}, 60)[0]["state"] == "UNKNOWN"
    ev4 = [{"kind": "observe", "epoch": 1, "seq": 1, "arrival": 1},
           {"kind": "checkpoint", "epoch": 1, "throughSeq": 5, "authenticated": False, "at": 2}]
    e = evaluate(ev4, {1: 5}, 100) == []
    return [{"name": "pending-before-deadline", "ok": a}, {"name": "confirmed-after-deadline", "ok": b},
            {"name": "delayed-resolved-and-reopened", "ok": c}, {"name": "health-unavailable-unknown", "ok": d},
            {"name": "unauthenticated-checkpoint-no-gap", "ok": e}]
