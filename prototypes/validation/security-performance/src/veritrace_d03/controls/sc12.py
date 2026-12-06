"""SC-12 Replay Protection — harmless repeated-request and state-transition cases.

The idempotency/nonce/window rules are FIXTURE rules (D03-REPLAY-1); no production
replay or idempotency contract is approved. Durable-persistence replay cases are
retained as BLOCKED prerequisites.
"""
from __future__ import annotations

from ..framework import Case, ControlHarness, check

W = 300


def R(i, digest="d1", nonce=None, issued=1000, now=1010, source="col-1", epoch=1, seq=None):
    return {"id": i, "digest": digest, "nonce": nonce or f"n-{i}", "issued_at": issued, "now": now,
            "source": source, "epoch": epoch, "seq": seq if seq is not None else int(i.split("-")[-1])}


def oracle(reqs):
    """Independent restatement: classify each request; count distinct accepted ids."""
    accepted: dict[str, str] = {}
    nonce_owner: dict[str, str] = {}
    hi: dict[tuple, int] = {}
    classes = []
    for r in reqs:
        if r["now"] - r["issued_at"] > W:
            c = "EXPIRED"
        elif nonce_owner.get(r["nonce"], r["id"]) != r["id"]:
            c = "REPLAY_NONCE"
        elif r["id"] in accepted:
            c = "DUPLICATE" if accepted[r["id"]] == r["digest"] else "CONFLICT"
        elif r["seq"] <= hi.get((r["source"], r["epoch"]), 0):
            c = "SEQUENCE_REGRESSION"
        else:
            c = "ACCEPTED"
            accepted[r["id"]] = r["digest"]
            nonce_owner[r["nonce"]] = r["id"]
            hi[(r["source"], r["epoch"])] = max(hi.get((r["source"], r["epoch"]), 0), r["seq"])
        classes.append(c)
    return {"classes": classes, "commitments": len(accepted)}


class Harness(ControlHarness):
    control_id = "SC-12"
    target_module = "veritrace_d03.targets.replay"
    faulty_variants = {
        "no_dedup": "Exact duplicates create new commitments",
        "last_write_wins": "Conflicting content under the same identity is committed",
        "ignore_expiry": "Expired requests accepted",
        "no_nonce_tracking": "Reused nonce under a new identity accepted",
        "no_sequence_check": "Sequence regression accepted",
    }
    product_prerequisites = [
        "Approved M06 epoch/sequence binding and idempotent admission contract (P14/P15/P23)",
        "Durable persistence with restart: replay after restart must not create duplicate commitments (BLOCKED)",
        "Genuine Registry/chain commitment counts for replayed events",
    ]
    future_adapter = {"interface": "M06 collector admission (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Fixture rules D03-REPLAY-1 (window 300 s) are not a production idempotency contract."]

    def fixture(self, ctx):
        return {"window_seconds": W}

    def cases(self, ctx):
        c = [
            ("first-accept", [R("e-1")], "positive"),
            ("exact-duplicate", [R("e-1"), R("e-1")], "negative"),
            ("repeated-authorized-operation", [R("e-1"), R("e-2"), R("e-1"), R("e-3")], "negative"),
            ("conflicting-identity", [R("e-1"), R("e-1", digest="d2")], "negative"),
            ("reused-nonce", [R("e-1", nonce="n-x"), R("e-2", nonce="n-x")], "negative"),
            ("expired", [R("e-1", issued=1000, now=1000 + W + 1)], "negative"),
            ("window-boundary", [R("e-1", issued=1000, now=1000 + W)], "boundary"),
            ("sequence-regression", [R("e-5"), R("e-3")], "negative"),
            ("new-epoch-resets-sequence", [R("e-5"), R("e-3", epoch=2)], "boundary"),
            ("retry-after-ambiguous-outcome", [R("e-1"), R("e-2"), R("e-2"), R("e-2")], "boundary"),
        ]
        return [Case(f"rp-{n}", "sequence", {"requests": reqs}, cat) for n, reqs, cat in c]

    def expected(self, case, ctx):
        return oracle(case.args["requests"])

    def oracle_selfcheck(self, ctx):
        h = oracle([R("e-1"), R("e-1"), R("e-1", digest="x")])
        return [check("hand-calculated", h == {"classes": ["ACCEPTED", "DUPLICATE", "CONFLICT"], "commitments": 1})]
