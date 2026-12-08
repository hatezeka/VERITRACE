"""Append-only, hash-chained deployment audit log (SC-11 deployment boundary).

The product already keeps a hash-chained tenant audit inside PostgreSQL. That log cannot record events that
happen before the database is reachable or after the process refuses to start. This log covers exactly those
deployment events: preflight refusal, waiver use, start, privilege drop, readiness and stop.

Record: one JSON object per line, keys sorted, compact separators:
    {"event", "fields", "host", "pid", "prev", "seq", "ts", "hash"}
``hash`` = SHA-256 of the record serialised without ``hash``. ``prev`` is the previous record's ``hash``
(64 zeros for the first record). The file is opened O_APPEND|O_NOFOLLOW with mode 0600, refused if it is not a
regular file or is accessible by group/other, and writes are serialised with flock.

Field values whose key names suggest secrets are replaced by "***". This log is tamper-EVIDENT, not
tamper-proof: an attacker with write access can truncate it; ship it to an external collector for that.
"""
from __future__ import annotations

import datetime as _dt
import fcntl
import hashlib
import json
import os
import socket
import stat

GENESIS = "0" * 64
_SECRET_HINTS = ("password", "secret", "token", "private", "passphrase", "credential", "kek", "dek")


class AuditLogError(RuntimeError):
    pass


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _redact(fields: dict) -> dict:
    out = {}
    for k, v in fields.items():
        if any(h in k.lower() for h in _SECRET_HINTS):
            out[k] = "***"
        elif isinstance(v, dict):
            out[k] = _redact(v)
        else:
            out[k] = v
    return out


def _last_record(fd: int) -> dict | None:
    size = os.fstat(fd).st_size
    if size == 0:
        return None
    chunk = min(size, 65536)
    data = os.pread(fd, chunk, size - chunk)
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as e:
        raise AuditLogError("AUDIT_TAIL_CORRUPT") from e


class DeploymentAuditLog:
    def __init__(self, path: str):
        self.path = path

    def _open(self) -> int:
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as e:
            raise AuditLogError(f"AUDIT_OPEN_REFUSED: {e.strerror}") from e
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            os.close(fd)
            raise AuditLogError(f"AUDIT_FILE_UNSAFE: mode {stat.S_IMODE(st.st_mode):04o}")
        return fd

    def append(self, event: str, **fields) -> dict:
        fd = self._open()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            last = _last_record(fd)
            if last is not None and last.get("hash") != hashlib.sha256(
                    _canon({k: v for k, v in last.items() if k != "hash"})).hexdigest():
                raise AuditLogError("AUDIT_TAIL_HASH_MISMATCH")
            rec = {
                "seq": 0 if last is None else int(last["seq"]) + 1,
                "prev": GENESIS if last is None else last["hash"],
                "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="microseconds"),
                "host": socket.gethostname(),
                "pid": os.getpid(),
                "event": event,
                "fields": _redact(fields),
            }
            rec["hash"] = hashlib.sha256(_canon(rec)).hexdigest()
            os.write(fd, _canon(rec) + b"\n")
            os.fsync(fd)
            return rec
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def verify(path: str) -> dict:
    """Recompute every hash and link. Returns {"ok", "records", "first_error"}."""
    n, prev = 0, GENESIS
    with open(path, "rb") as fh:
        for i, line in enumerate(fh):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return {"ok": False, "records": n, "first_error": f"line {i + 1}: not JSON"}
            h = rec.get("hash")
            if hashlib.sha256(_canon({k: v for k, v in rec.items() if k != "hash"})).hexdigest() != h:
                return {"ok": False, "records": n, "first_error": f"line {i + 1}: hash mismatch"}
            if rec.get("prev") != prev or rec.get("seq") != n:
                return {"ok": False, "records": n, "first_error": f"line {i + 1}: chain break"}
            prev, n = h, n + 1
    return {"ok": True, "records": n, "first_error": None, "head": prev}
