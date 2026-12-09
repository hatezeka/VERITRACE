"""Reference same-host supervisor: releases capacity only on PROVEN termination of the exact worker epoch.

An expired lease is not evidence that a worker stopped consuming CPU or memory. The supervisor therefore:

* identifies a worker epoch by (host, pid, process start time in clock ticks from /proc/<pid>/stat field 22);
* treats the epoch as terminated only if the pid is gone, or now belongs to a process with a different start time
  (pid reuse);
* never confirms an epoch on another host (it cannot observe it) and never confirms a live process;
* optionally (``enforce=True``) kills a live, identity-verified worker whose authority was revoked
  (cancellation, lease expiry, run deadline), then confirms once it is gone.

F02.01 owns worker isolation (cgroups, RLIMIT, wall-clock kill). This module is the admission-side hook only.
"""
from __future__ import annotations

import os
import signal
import socket
import time
from dataclasses import dataclass, field

from .client import AdmissionStore


def process_start_ticks(pid: int) -> str | None:
    """Start time (clock ticks since boot) of ``pid``, or None if no such process."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read().decode("ascii", "replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    # comm (field 2) may contain spaces and parentheses: split after the last ')'
    rest = raw.rsplit(")", 1)[1].split()
    return rest[19]  # field 22 overall = index 19 after pid and comm


def termination_verdict(*, worker_host: str, worker_pid: int, worker_pid_start: str, local_host: str) -> str:
    """TERMINATED (proven), ALIVE, or UNOBSERVABLE (another host)."""
    if worker_host != local_host:
        return "UNOBSERVABLE"
    try:
        current = process_start_ticks(worker_pid)
    except PermissionError:
        return "UNOBSERVABLE"
    if current is None or current != worker_pid_start:
        return "TERMINATED"
    return "ALIVE"


@dataclass
class SweepReport:
    drained: int = 0
    confirmed: list[str] = field(default_factory=list)
    alive_held: list[str] = field(default_factory=list)
    unobservable_held: list[str] = field(default_factory=list)
    killed: list[str] = field(default_factory=list)


class Supervisor:
    def __init__(self, store: AdmissionStore, connect, *, host: str | None = None, actor: str = "supervisor",
                 kill_wait_seconds: float = 5.0):
        self.store, self.connect = store, connect
        self.host = host or socket.gethostname()
        self.actor, self.kill_wait = actor, kill_wait_seconds

    def _tx(self, fn):
        conn = self.connect()
        try:
            conn.execute("BEGIN")
            out = fn(conn)
            conn.execute("COMMIT")
            return out
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            conn.close()

    def _kill_verified(self, pid: int, pid_start: str) -> bool:
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            return False
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        try:
            if process_start_ticks(pid) != pid_start:
                return False
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        finally:
            os.close(pidfd)
        deadline = time.monotonic() + self.kill_wait
        while time.monotonic() < deadline:
            try:
                os.waitpid(pid, os.WNOHANG)  # reap if it is our child; harmless otherwise
            except ChildProcessError:
                pass
            verdict = termination_verdict(worker_host=self.host, worker_pid=pid,
                                          worker_pid_start=pid_start, local_host=self.host)
            if verdict == "TERMINATED":
                return True
            if verdict == "UNOBSERVABLE":
                return False
            time.sleep(0.02)
        return False

    def sweep(self, *, enforce: bool = False) -> SweepReport:
        rep = SweepReport()
        draining = self._tx(lambda tx: self.store.reap(tx, actor=self.actor))
        rep.drained = len(draining)
        for d in draining:
            verdict = termination_verdict(worker_host=d["worker_host"], worker_pid=d["worker_pid"],
                                          worker_pid_start=d["worker_pid_start"], local_host=self.host)
            if verdict == "ALIVE" and enforce and self._kill_verified(d["worker_pid"], d["worker_pid_start"]):
                rep.killed.append(d["admission_id"])
                verdict = termination_verdict(worker_host=d["worker_host"], worker_pid=d["worker_pid"],
                                              worker_pid_start=d["worker_pid_start"], local_host=self.host)
            if verdict == "TERMINATED":
                ev = {"worker_host": d["worker_host"], "worker_pid": d["worker_pid"],
                      "worker_pid_start": d["worker_pid_start"], "observed_by": self.host,
                      "method": "proc_start_ticks"}
                r = self._tx(lambda tx: self.store.confirm_terminated(
                    tx, admission_id=d["admission_id"], fence=d["fence"], actor=self.actor, evidence=ev))
                if r["accepted"]:
                    rep.confirmed.append(d["admission_id"])
            elif verdict == "ALIVE":
                rep.alive_held.append(d["admission_id"])
            else:
                rep.unobservable_held.append(d["admission_id"])
        return rep
