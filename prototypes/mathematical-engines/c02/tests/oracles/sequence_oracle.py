"""Independent naive sequence oracle for Engine H tests.

Uses explicit Python sets of every individual sequence number (feasible only for
small ranges) and replays a timeline of observe/evaluate events per sequence
number. It shares no code with `veritrace_c02.gaps`.

Model (MISSING_EVIDENCE_DETECTION_MODEL.md, one authenticated epoch, healthy
heartbeats, qualified clock, a fixed grace window W):
- expected range: [start, max observed] when the epoch start is known,
  otherwise [min observed, max observed];
- a sequence k becomes expected at the receipt time of the first observation
  that makes it fall inside the expected range (t_seen);
- same (sequence, digest, identity) is a duplicate; same sequence with other
  content is a conflict; an identity already bound elsewhere is a conflict;
- at an evaluation time `now`, an expected, unreceived k whose own state is
  pending is confirmed iff now >= t_seen + W.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class OracleResult:
    accepted: dict[int, bytes] = field(default_factory=dict)
    duplicates: int = 0
    conflicts: int = 0
    t_seen: dict[int, int] = field(default_factory=dict)
    state: dict[int, str] = field(default_factory=dict)  # missing k -> PENDING / CONFIRMED / RESOLVED
    premature: int = 0
    arrivals_into_pending: int = 0

    def missing(self) -> set[int]:
        return {k for k, s in self.state.items() if s != "RESOLVED"}

    def resolved(self) -> set[int]:
        return {k for k, s in self.state.items() if s == "RESOLVED"}


def replay(events: list[tuple], start: int | None, window: int | None) -> OracleResult:
    """events: ("obs", seq, digest, evidence_id, t) or ("eval", now)."""
    r = OracleResult()
    identity: dict[str, tuple[int, bytes]] = {}
    lo = hi = None
    for ev in events:
        if ev[0] == "eval":
            now = ev[1]
            if window is None:
                continue
            for k, s in r.state.items():
                if s == "PENDING" and now >= r.t_seen[k] + window:
                    r.state[k] = "CONFIRMED"
            continue
        _, k, digest, ident, t = ev
        if k in r.accepted:
            if r.accepted[k] == digest and identity.get(ident, (None,))[0] == k:
                r.duplicates += 1
            else:
                r.conflicts += 1
            continue
        if ident in identity:
            r.conflicts += 1
            continue
        if start is not None and k < start:
            continue
        r.accepted[k] = digest
        identity[ident] = (k, digest)
        if k in r.state:
            if r.state[k] == "CONFIRMED":
                r.premature += 1
            elif r.state[k] == "PENDING":
                r.arrivals_into_pending += 1
            r.state[k] = "RESOLVED"
        if start is not None:
            new_lo = start
        else:
            new_lo = k if lo is None else min(lo, k)
        new_hi = k if hi is None else max(hi, k)
        for j in range(new_lo, new_hi + 1):
            if j not in r.accepted and j not in r.state:
                r.state[j] = "PENDING"
                r.t_seen[j] = t
        lo, hi = new_lo, new_hi
    return r


def compress(values: set[int]) -> list[tuple[int, int]]:
    """Sorted maximal runs of consecutive integers."""
    out: list[tuple[int, int]] = []
    for v in sorted(values):
        if out and out[-1][1] == v - 1:
            out[-1] = (out[-1][0], v)
        else:
            out.append((v, v))
    return out
