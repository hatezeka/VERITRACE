"""Reliability fixture: durable outbox worker with an external side effect.

state.sqlite: accounts(name, balance), ops(id, src, dst, amount, status PENDING|IN_FLIGHT|DONE|FAILED, attempts)
external.sqlite: effects(seq INTEGER PRIMARY KEY, op_id) — a SIMULATED external system
(labelled test double; not Registry, BCBCTI, blockchain or any real service).

Crash injection kills this process with SIGKILL at a chosen point: a genuine abrupt
termination of the worker process, not a simulated exception.
"""
import os
import signal
import sqlite3
from pathlib import Path

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
EXTERNAL_LABEL = "MOCK_TEST_DOUBLE_SIMULATED_EXTERNAL_LEDGER_NOT_GENUINE_SERVICE"


class Worker:
    def __init__(self, variant, fx):
        self.v = variant
        self.dir = Path(fx["dir"])
        self.max_attempts = fx["max_attempts"]

    def db(self, name):
        c = sqlite3.connect(self.dir / name, isolation_level=None, timeout=5)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def external_apply(self, ext, op_id, step, transient):
        if op_id in transient and step["transient_left"].get(op_id, 0) > 0:
            step["transient_left"][op_id] -= 1
            raise ConnectionError("transient external failure (injected)")
        ext.execute("INSERT INTO effects(op_id) VALUES (?)", (op_id,))

    def external_has(self, ext, op_id):
        return ext.execute("SELECT COUNT(*) FROM effects WHERE op_id=?", (op_id,)).fetchone()[0] > 0

    def recover(self, st, ext):
        rows = st.execute("SELECT id FROM ops WHERE status='IN_FLIGHT'").fetchall()
        resolved = 0
        for (op_id,) in rows:
            if self.v == "no_recovery":
                continue
            if self.v == "blind_retry" or not self.external_has(ext, op_id):
                st.execute("UPDATE ops SET status='PENDING' WHERE id=?", (op_id,))
            else:
                self.finish_local(st, op_id)
            resolved += 1
        return {"in_flight_found": len(rows), "resolved": resolved}

    def finish_local(self, st, op_id):
        st.execute("BEGIN IMMEDIATE")
        s, d, a = st.execute("SELECT src, dst, amount FROM ops WHERE id=?", (op_id,)).fetchone()
        st.execute("UPDATE accounts SET balance=balance-? WHERE name=?", (a, s))
        st.execute("UPDATE accounts SET balance=balance+? WHERE name=?", (a, d))
        st.execute("UPDATE ops SET status='DONE' WHERE id=?", (op_id,))
        st.execute("COMMIT")

    def work(self, args):
        st, ext = self.db("state.sqlite"), self.db("external.sqlite")
        rec = self.recover(st, ext) if args.get("recover") else None
        crash_after = args.get("crash_after_effects")
        crash_point = args.get("crash_point", "after_external_before_local")
        transient = set(args.get("transient_ops", []))
        step = {"transient_left": {o: args.get("transient_count", 0) for o in transient}}
        effects = 0
        processed = 0
        while True:
            row = st.execute("SELECT id, attempts FROM ops WHERE status='PENDING' ORDER BY id LIMIT 1").fetchone()
            if row is None:
                break
            op_id, attempts = row
            if self.v == "mark_done_first":
                self.finish_local(st, op_id)
            else:
                st.execute("UPDATE ops SET status='IN_FLIGHT', attempts=attempts+1 WHERE id=?", (op_id,))
            if crash_after is not None and effects == crash_after and crash_point == "before_external":
                os.kill(os.getpid(), signal.SIGKILL)
            try:
                self.external_apply(ext, op_id, step, transient)
            except ConnectionError:
                if attempts + 1 >= self.max_attempts:
                    st.execute("UPDATE ops SET status='FAILED' WHERE id=?", (op_id,))
                elif self.v != "mark_done_first":
                    st.execute("UPDATE ops SET status='PENDING' WHERE id=?", (op_id,))
                continue
            effects += 1
            if crash_after is not None and effects == crash_after + 1 and crash_point == "after_external_before_local":
                os.kill(os.getpid(), signal.SIGKILL)
            if self.v != "mark_done_first":
                self.finish_local(st, op_id)
            processed += 1
        return {"processed": processed, "recovery": rec}

    def handle(self, op, args):
        if op == "work":
            return self.work(args)
        raise ValueError(op)


def make(variant, fixture):
    return Worker(variant, fixture)
