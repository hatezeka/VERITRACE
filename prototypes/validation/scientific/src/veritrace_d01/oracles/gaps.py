"""Batch observation oracle for SM-06 missing-evidence states.

The oracle never replays the stream. It derives each sequence number's expected state from
the generator's ground truth (fate and arrival time of every record, heartbeat times,
scope close time) with the following D01 harness semantics (MISSING_EVIDENCE_DETECTION_MODEL
and SM-06; the numeric grace W is an experimental input, not an approved value):

* Only a contiguous, authenticated epoch can expose a gap. A gap for s opens at
  t_open(s) = earliest arrival of any record with sequence > s, if s has not arrived by then.
  A record never followed by a higher arrival is UNOBSERVABLE: no gap may be claimed.
* deadline = t_open + W. Arrival at t <= deadline (before close) -> DELAYED_RESOLVED.
* Scope closed at t_c <= deadline while pending -> CLOSED_SCOPE.
* At the deadline, health must be substantiated: a heartbeat must have arrived in
  (deadline - H, deadline]. Otherwise -> UNKNOWN (missing heartbeat is not loss evidence).
* Otherwise CONFIRMED_OBSERVABLE; a later arrival before close -> REOPENED (premature).
* Unauthenticated epoch: every would-be gap becomes UNKNOWN at its deadline.
* Sparse (non-contiguous) profile: no gap record is created at all.
* Same sequence and digest again = duplicate; same sequence, different digest = conflict.
* lateAfterClose = every distinct sequence whose first arrival is after scope closure.
"""
from __future__ import annotations


def expected(case: dict, truth: dict) -> dict:
    """``case``: profile, grace, heartbeatTolerance, endTime, closeAt, epochAuthenticated.
    ``truth``: {"records": {seq: {"arrivals": [(t, digest), ...]}}, "heartbeats": [t, ...]}"""
    W = case["grace"]
    H = case["heartbeatTolerance"]
    end = case["endTime"]
    close = case.get("closeAt")
    hb = sorted(truth["heartbeats"])
    recs = {int(k): v for k, v in truth["records"].items()}
    first_arrival = {s: min(t for t, _ in r["arrivals"]) for s, r in recs.items() if r["arrivals"]}

    dup = 0
    conflicts = []
    for s, r in sorted(recs.items()):
        arr = sorted(r["arrivals"])
        digests = [d for _, d in arr]
        if len(set(digests)) > 1:
            conflicts.append(s)
        seen = set()
        for d in digests:
            if d in seen:
                dup += 1
            seen.add(d)

    gaps: dict[str, dict] = {}
    unobservable = []
    late_after_close = []
    if case["profile"] == "contiguous":
        max_seq = max(recs) if recs else 0
        for s in range(1, max_seq + 1):
            higher = [first_arrival[j] for j in first_arrival if j > s]
            fa = first_arrival.get(s)
            if not higher:
                if fa is None:
                    unobservable.append(s)
                continue
            t_open = min(higher)
            if close is not None and t_open > close:
                continue
            if fa is not None and fa < t_open:
                continue
            if t_open > end:
                continue
            deadline = t_open + W
            path = ["PENDING"]
            confirmed_at = None
            if fa is not None and fa <= deadline and (close is None or fa <= close) and fa <= end:
                path.append("DELAYED_RESOLVED")
            elif close is not None and close <= deadline:
                path.append("CLOSED_SCOPE")
            elif deadline > end:
                pass  # still pending at end of observation
            elif not case["epochAuthenticated"] or not any(deadline - H < t <= deadline for t in hb):
                path.append("UNKNOWN")
            else:
                path.append("CONFIRMED_OBSERVABLE")
                confirmed_at = deadline
                if fa is not None and fa <= end and (close is None or fa <= close):
                    path.append("REOPENED")
            gaps[str(s)] = {"path": path, "openedAt": t_open, "confirmedAt": confirmed_at}
    if close is not None:
        late_after_close = sorted(s for s, fa in first_arrival.items() if fa > close)
    hb_gaps = sum(1 for a, b in zip(hb, hb[1:]) if b - a > H)
    return {"gaps": gaps, "duplicates": dup, "conflicts": conflicts, "lateAfterClose": late_after_close,
            "heartbeatGaps": hb_gaps, "unobservableMissing": unobservable}
