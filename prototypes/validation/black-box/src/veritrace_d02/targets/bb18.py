"""BB-18 fixture service: bounded admission, bounded concurrency, deadlines, durable journal.

Run as a separate process by the evaluator (``serve <variant> <stateDir> <concurrency> <queue>``).
Requests arrive pipelined as JSON lines on stdin; responses carry the request id. Work is a
sleep of ``costMs`` followed by SHA-256 of the payload (small, controlled load only). Each
running request holds a marker file in ``<stateDir>/running`` so the evaluator can observe
concurrency externally; each completion appends one line to ``<stateDir>/effects.log``."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import sys
import threading
import time


class Service:
    durable = True
    bounded = True
    report_full = True

    def __init__(self, state, conc, qcap):
        self.state, self.conc, self.qcap = state, conc, qcap
        self.q: queue.Queue = queue.Queue()
        self.lock = threading.Lock()
        self.out_lock = threading.Lock()
        self.inflight = 0
        self.stats = {"accepted": 0, "throttled": 0, "completed": 0, "timedOut": 0}
        self.done: dict[str, str] = {}
        os.makedirs(os.path.join(state, "running"), exist_ok=True)
        self.journal_path = os.path.join(state, "journal.jsonl")

    # ---- persistence
    def journal(self, rec):
        if not self.durable:
            return
        with open(self.journal_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def recover(self):
        if not os.path.exists(self.journal_path):
            return 0
        acc, fin = {}, set()
        for line in open(self.journal_path, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue  # torn final line after interruption
            if r["state"] == "ACCEPTED":
                acc[r["id"]] = r
            else:
                fin.add(r["id"])
                self.done[r["id"]] = r.get("sha256")
        pending = self.recovery_set(acc, fin)
        for rid in pending:
            self.inflight += 1
            self.q.put(acc[rid])
        return len(pending)

    def recovery_set(self, acc, fin):
        return [i for i in acc if i not in fin]

    # ---- io
    def emit(self, obj):
        with self.out_lock:
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()

    def admit(self, req):
        with self.lock:
            if self.bounded and self.inflight >= self.conc + self.qcap:
                self.stats["throttled"] += 1
                return False
            self.inflight += 1
            self.stats["accepted"] += 1
        self.journal({"id": req["id"], "state": "ACCEPTED", "dataB64": req["dataB64"], "costMs": req["costMs"],
                      "timeoutMs": req["timeoutMs"]})
        return True

    def worker(self):
        while True:
            req = self.q.get()
            rid = req["id"]
            marker = os.path.join(self.state, "running", rid)
            open(marker, "w").close()
            enforce = self.enforce_deadline()
            time.sleep((min(req["costMs"], req["timeoutMs"]) if enforce else req["costMs"]) / 1000.0)
            if enforce and req["costMs"] > req["timeoutMs"]:
                os.unlink(marker)
                self.journal({"id": rid, "state": "TIMEOUT"})
                with self.lock:
                    self.inflight -= 1
                    self.stats["timedOut"] += 1
                self.emit({"id": rid, "result": "TIMEOUT"})
                continue
            d = hashlib.sha256(base64.b64decode(req["dataB64"])).hexdigest()
            with open(os.path.join(self.state, "effects.log"), "a", encoding="utf-8") as fh:
                fh.write(f"{rid} {d}\n")
                fh.flush()
                os.fsync(fh.fileno())
            self.journal({"id": rid, "state": "DONE", "sha256": d})
            os.unlink(marker)
            with self.lock:
                self.inflight -= 1
                self.stats["completed"] += 1
                self.done[rid] = d
            self.emit({"id": rid, "result": "DONE", "sha256": d})

    def enforce_deadline(self):
        return True

    def workers(self):
        n = self.conc if self.bounded else 16
        for _ in range(n):
            threading.Thread(target=self.worker, daemon=True).start()

    def reported_stats(self):
        return dict(self.stats)

    def serve(self):
        rec = self.recover()
        self.workers()
        self.emit({"event": "ready", "recovered": rec})
        for line in sys.stdin:
            req = json.loads(line)
            op = req.get("op")
            if op == "work":
                if self.admit(req):
                    self.q.put(req)
                elif self.report_full:
                    self.emit({"id": req["id"], "result": "THROTTLED"})
            elif op == "stats":
                with self.lock:
                    s = self.reported_stats()
                self.emit({"event": "stats", **s})
            elif op == "status":
                with self.lock:
                    st = "DONE" if req["id"] in self.done else "UNKNOWN"
                self.emit({"event": "status", "id": req["id"], "state": st, "sha256": self.done.get(req["id"])})
            elif op == "shutdown":
                self.emit({"event": "stopped"})
                os._exit(0)


class Correct(Service):
    pass


class Unbounded(Service):
    """No admission or concurrency limit."""
    bounded = False


class ConcurrencyExceeded(Service):
    """Admission is bounded (C+Q) but every admitted request runs at once: the concurrency bound C is ignored."""

    def workers(self):
        for _ in range(self.conc + self.qcap):
            threading.Thread(target=self.worker, daemon=True).start()


class SilentDrop(Service):
    """Excess requests dropped without any response (pressure invisible)."""
    report_full = False


class StatsUnderreport(Service):
    def reported_stats(self):
        s = super().reported_stats()
        s["throttled"] = 0
        return s


class InMemoryOnly(Service):
    """No durable journal: accepted work is lost on interruption."""
    durable = False


class DuplicateOnRecovery(Service):
    """Re-executes every journalled request on recovery, including completed ones."""

    def recovery_set(self, acc, fin):
        self.done.clear()
        return list(acc)


class DeadlineIgnored(Service):
    def enforce_deadline(self):
        return False


VARIANTS = {c.__name__: c for c in (Correct, Unbounded, ConcurrencyExceeded, SilentDrop, StatsUnderreport, InMemoryOnly, DuplicateOnRecovery,
                                    DeadlineIgnored)}

if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] != "serve":
        raise SystemExit("usage: bb18 serve <variant> <stateDir> <concurrency> <queue>")
    VARIANTS[sys.argv[2]](sys.argv[3], int(sys.argv[4]), int(sys.argv[5])).serve()
