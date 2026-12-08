"""Collector-side durable spool, safe retry classification and interrupted-collection recovery (M05, US-M05-002).

The spool is the collector's trust boundary between capture and intake. It keeps the *exact* captured bytes
and the signed envelope until a receipt that matches the intent comes back, and it never re-signs or re-hashes
a delivery under a new identity: a retry is the same envelope and the same bytes.

On-disk layout below the spool root (all 0700/0600, every path walked with ``O_NOFOLLOW``):

    staging/<uuid>.part        bytes being captured (never referenced until published)
    payload/<sha256>           content-addressed captured bytes, 0400, immutable
    entry/<h(acq)>.json        one metadata record per acquisition (atomic replace via fsync + rename)
    accepted/<h(acq)>.json     metadata after a matching receipt (payload released afterwards)
    quarantine/                corrupt or unreferenced material moved aside, never deleted silently
    coverage.jsonl             append-only record of unavoidable loss or refusal (no synthetic observations)

Bounds come from ``policy.LAB_BOUNDS``: when the spool is full, capture is refused with backpressure and a
coverage record; existing entries are never evicted to make room.
"""

from __future__ import annotations

import base64
import datetime as dt
import errno
import hashlib
import json
import os
import stat
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

from . import vault_io
from .policy import LAB_BOUNDS

PENDING, SENDING, HELD, ACCEPTED, TERMINAL, CORRUPT = "PENDING", "SENDING", "HELD", "ACCEPTED", "TERMINAL", "CORRUPT"


class SpoolFull(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class SpoolIntegrityError(Exception):
    pass


def _h(acq: str) -> str:
    return hashlib.sha256(acq.encode("utf-8")).hexdigest()


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@dataclass
class SpoolEntry:
    acquisition_id: str
    envelope_b64: str
    signature_b64: str
    envelope_sha256: str
    payload_sha256: str | None
    payload_size: int
    kind: str
    stream_id: str
    epoch_no: int
    sequence: int | None
    state: str = PENDING
    attempts: int = 0
    next_attempt_at: str | None = None
    last_disposition: str | None = None
    last_reason: str | None = None
    receipt: dict | None = None
    captured_at: str = field(default_factory=lambda: _now().isoformat())

    @property
    def canonical(self) -> bytes:
        return base64.b64decode(self.envelope_b64)

    @property
    def signature(self) -> bytes:
        return base64.b64decode(self.signature_b64)


# ------------------------------------------------------------------ delivery result classification
RETRYABLE, ACCEPTED_D, HOLD_D, CONFLICT_D, REJECTED_D, RECONCILE_D, AUTH_D = (
    "RETRYABLE", "ACCEPTED", "HOLD", "CONFLICT_TERMINAL", "REJECTED_TERMINAL", "RECONCILE", "AUTH_REFRESH")


@dataclass(frozen=True)
class Classified:
    disposition: str
    reason: str
    retry_after: float | None = None


def classify_response(status: int | None, body: dict | None = None, *, transport_error: str | None = None,
                      retry_after: str | None = None) -> Classified:
    """Classify one delivery attempt. Only *safe* retries are retryable: every retry resends the same
    envelope and bytes, and the receiver is idempotent on the replay identity, so an ambiguous network
    failure is retryable; a conflict or a validation rejection is terminal and keeps the bytes."""
    if status is None:
        return Classified(RETRYABLE, f"TRANSPORT:{transport_error or 'UNKNOWN'}")
    ra = None
    if retry_after and retry_after.isdigit():
        ra = float(min(int(retry_after), LAB_BOUNDS["retry_max_backoff_seconds"]))
    code = (body or {}).get("error", {}).get("code") if isinstance((body or {}).get("error"), dict) else None
    if status in (200, 201):
        return Classified(ACCEPTED_D, "RECEIPT")
    if status == 202:
        return Classified(HOLD_D, (body or {}).get("reason") or "HELD", ra)
    if status == 401:
        return Classified(AUTH_D, "UNAUTHENTICATED")
    if status == 409:
        return Classified(CONFLICT_D, code or "CONFLICT")
    if status in (429, 500, 502, 503, 504):
        return Classified(RETRYABLE, f"HTTP_{status}", ra)
    if status in (400, 403, 404, 413, 415, 422):
        return Classified(REJECTED_D, code or f"HTTP_{status}")
    return Classified(RECONCILE_D, f"HTTP_{status}_UNCLASSIFIED")


def receipt_matches(entry: SpoolEntry, receipt: dict) -> tuple[bool, str]:
    """A receipt settles an entry only if it binds the same bytes and replay identity."""
    if not isinstance(receipt, dict):
        return False, "RECEIPT_NOT_OBJECT"
    if entry.kind == "DATA":
        if receipt.get("raw_sha256") != entry.payload_sha256 or receipt.get("size_bytes") != entry.payload_size:
            return False, "RECEIPT_DIGEST_MISMATCH"
    if receipt.get("stream_id") != entry.stream_id or receipt.get("epoch_no") != entry.epoch_no:
        return False, "RECEIPT_SCOPE_MISMATCH"
    if receipt.get("sequence") != entry.sequence:
        return False, "RECEIPT_SEQUENCE_MISMATCH"
    if receipt.get("acquisition_id") != entry.acquisition_id and receipt.get("disposition") != "DUPLICATE":
        return False, "RECEIPT_ACQUISITION_MISMATCH"
    return True, "MATCH"


def backoff_seconds(attempts: int, hint: float | None = None) -> float:
    base = min(2 ** min(attempts, 10), LAB_BOUNDS["retry_max_backoff_seconds"])
    return float(max(base, hint or 0.0))


# ------------------------------------------------------------------ spool
@dataclass
class RecoveryReport:
    staging_discarded: int = 0
    sending_reset: int = 0
    corrupt_quarantined: int = 0
    orphan_payloads_quarantined: int = 0
    links_or_special_quarantined: int = 0
    torn_metadata_quarantined: int = 0
    intact_entries: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


class Spool:
    def __init__(self, root: Path, *, max_entries: int | None = None, max_bytes: int | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.max_entries = max_entries or LAB_BOUNDS["spool_max_entries"]
        self.max_bytes = max_bytes or LAB_BOUNDS["spool_max_bytes"]

    # ---------------------------------------------------------------- metadata io
    def _write_meta(self, sub: str, entry: SpoolEntry) -> None:
        data = json.dumps(asdict(entry), sort_keys=True).encode()
        rfd = vault_io.open_root(self.root)
        try:
            dfd = vault_io.walk_dirs(rfd, (sub,), create=True)
        finally:
            os.close(rfd)
        try:
            tmp = f".{uuid.uuid4().hex}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            final = _h(entry.acquisition_id) + ".json"
            try:
                st = os.stat(final, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    os.unlink(tmp, dir_fd=dfd)
                    raise SpoolIntegrityError("metadata path is not a regular file")
            except FileNotFoundError:
                pass
            os.replace(tmp, final, src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def _read_meta(self, sub: str, name: str) -> SpoolEntry:
        raw = vault_io.read_beneath(self.root, (sub, name), max_bytes=LAB_BOUNDS["envelope_max_bytes"] * 3)
        obj = json.loads(raw)
        return SpoolEntry(**obj)

    def _entries(self, sub: str = "entry") -> list[SpoolEntry]:
        out = []
        for name, kind in vault_io.list_regular(self.root, (sub,), suffix=".json"):
            if kind == "REGULAR":
                out.append(self._read_meta(sub, name))
        return out

    def get(self, acquisition_id: str) -> SpoolEntry | None:
        for sub in ("entry", "accepted"):
            try:
                return self._read_meta(sub, _h(acquisition_id) + ".json")
            except vault_io.VaultMissing:
                continue
        return None

    def usage(self) -> tuple[int, int]:
        entries = [e for e in self._entries() if e.state not in (ACCEPTED,)]
        return len(entries), sum(e.payload_size for e in entries)

    def _coverage(self, record: dict) -> None:
        line = (json.dumps(dict(record, recorded_at=_now().isoformat()), sort_keys=True) + "\n").encode()
        rfd = vault_io.open_root(self.root)
        try:
            fd = os.open("coverage.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=rfd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise SpoolIntegrityError("coverage log is not a regular file")
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(rfd)

    def coverage(self) -> list[dict]:
        try:
            raw = vault_io.read_beneath(self.root, ("coverage.jsonl",), max_bytes=16 << 20)
        except vault_io.VaultMissing:
            return []
        out = []
        for line in raw.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"kind": "TORN_COVERAGE_LINE"})
        return out

    # ---------------------------------------------------------------- capture
    def capture(self, *, canonical: bytes, signature: bytes, submission, chunks: Iterable[bytes] | None) -> SpoolEntry:
        """Persist the signed envelope and the exact bytes before any delivery. Idempotent on acquisition id."""
        existing = self.get(submission.acquisition_id)
        if existing is not None:
            if existing.envelope_sha256 != hashlib.sha256(canonical).hexdigest():
                raise SpoolIntegrityError("acquisition id already spooled with a different envelope")
            return existing
        n, used = self.usage()
        size = submission.payload_size or 0
        if n + 1 > self.max_entries or used + size > self.max_bytes:
            reason = "SPOOL_ENTRY_LIMIT" if n + 1 > self.max_entries else "SPOOL_BYTE_LIMIT"
            self._coverage({"kind": "CAPTURE_REFUSED_BACKPRESSURE", "reason": reason,
                            "acquisition_id": submission.acquisition_id, "stream_id": submission.stream_id,
                            "epoch_no": submission.epoch_no, "sequence": submission.sequence})
            raise SpoolFull(reason)
        psha = None
        if submission.kind == "DATA":
            w = vault_io.BoundedWriter(self.root, ("staging",), max_bytes=submission.payload_size)
            try:
                for c in chunks or ():
                    w.write(c)
                staged = w.finish()
            except BaseException:
                w.abort()
                raise
            if staged.sha256 != submission.payload_sha256 or staged.size != submission.payload_size:
                vault_io.unlink_beneath(self.root, staged.staging_parts)
                raise SpoolIntegrityError("captured bytes do not match the signed envelope")
            vault_io.publish_immutable(self.root, staged, ("payload", staged.sha256.hex()))
            psha = staged.sha256.hex()
        entry = SpoolEntry(acquisition_id=submission.acquisition_id,
                           envelope_b64=base64.b64encode(canonical).decode(),
                           signature_b64=base64.b64encode(signature).decode(),
                           envelope_sha256=hashlib.sha256(canonical).hexdigest(), payload_sha256=psha,
                           payload_size=size, kind=submission.kind, stream_id=submission.stream_id,
                           epoch_no=submission.epoch_no, sequence=submission.sequence)
        self._write_meta("entry", entry)
        return entry

    def payload(self, entry: SpoolEntry) -> bytes:
        if entry.payload_sha256 is None:
            return b""
        return vault_io.read_beneath(self.root, ("payload", entry.payload_sha256),
                                     max_bytes=max(entry.payload_size, 0),
                                     expected_sha256=bytes.fromhex(entry.payload_sha256),
                                     expected_size=entry.payload_size)

    # ---------------------------------------------------------------- delivery bookkeeping
    def due(self, now: dt.datetime | None = None) -> list[SpoolEntry]:
        now = now or _now()
        out = []
        for e in self._entries():
            if e.state in (PENDING, HELD) and (e.next_attempt_at is None or
                                               dt.datetime.fromisoformat(e.next_attempt_at) <= now):
                out.append(e)
        return sorted(out, key=lambda e: (e.epoch_no, -1 if e.sequence is None else e.sequence, e.captured_at))

    def begin(self, entry: SpoolEntry) -> SpoolEntry:
        entry.state, entry.attempts = SENDING, entry.attempts + 1
        self._write_meta("entry", entry)
        return entry

    def settle(self, entry: SpoolEntry, result: Classified, receipt: dict | None = None,
               now: dt.datetime | None = None) -> SpoolEntry:
        now = now or _now()
        entry.last_disposition, entry.last_reason = result.disposition, result.reason
        if result.disposition == ACCEPTED_D:
            ok, why = receipt_matches(entry, receipt or {})
            if not ok:
                entry.state, entry.last_disposition, entry.last_reason = TERMINAL, RECONCILE_D, why
                self._write_meta("entry", entry)
                return entry
            entry.state, entry.receipt = ACCEPTED, receipt
            self._write_meta("accepted", entry)
            vault_io.unlink_beneath(self.root, ("entry", _h(entry.acquisition_id) + ".json"))
            self._release_payload(entry)
            return entry
        if result.disposition in (RETRYABLE, AUTH_D, HOLD_D):
            if entry.attempts >= LAB_BOUNDS["retry_max_attempts"] and result.disposition != HOLD_D:
                entry.state = TERMINAL
                self._coverage({"kind": "DELIVERY_ABANDONED_BYTES_RETAINED", "acquisition_id": entry.acquisition_id,
                                "attempts": entry.attempts, "last_reason": result.reason})
            else:
                entry.state = HELD if result.disposition == HOLD_D else PENDING
                entry.next_attempt_at = (now + dt.timedelta(
                    seconds=backoff_seconds(entry.attempts, result.retry_after))).isoformat()
        else:  # CONFLICT / REJECTED / RECONCILE: terminal for automation, bytes kept for review
            entry.state = TERMINAL
        self._write_meta("entry", entry)
        return entry

    def _release_payload(self, entry: SpoolEntry) -> None:
        if entry.payload_sha256 is None:
            return
        still = [e for e in self._entries() if e.payload_sha256 == entry.payload_sha256]
        if not still:
            vault_io.unlink_beneath(self.root, ("payload", entry.payload_sha256))

    # ---------------------------------------------------------------- recovery
    def recover(self) -> RecoveryReport:
        """Bring the spool back to a consistent state after a crash or interruption.

        * staging partials never had an envelope bound to them: discarded (they were not yet capture);
        * SENDING entries go back to PENDING with the *same* identity (the receiver is idempotent);
        * an entry whose payload is missing or does not match its digest is CORRUPT and reported;
        * payloads that no metadata references, links and special files are quarantined, not deleted;
        * unreadable (torn) metadata is quarantined and reported.
        """
        rep = RecoveryReport()
        for name, kind in vault_io.list_regular(self.root, ("staging",)):
            if kind in ("REGULAR", "SYMLINK", "SPECIAL"):
                vault_io.unlink_beneath(self.root, ("staging", name))
                rep.staging_discarded += 1
        referenced = set()
        for name, kind in vault_io.list_regular(self.root, ("entry",)):
            if kind != "REGULAR":
                self._quarantine(("entry", name), rep, link=True)
                continue
            if name.startswith(".") and name.endswith(".tmp"):
                vault_io.unlink_beneath(self.root, ("entry", name))  # replace never completed; old meta intact
                continue
            try:
                e = self._read_meta("entry", name)
            except (ValueError, TypeError, vault_io.VaultError):
                self._quarantine(("entry", name), rep)
                rep.torn_metadata_quarantined += 1
                continue
            if e.state == SENDING:
                e.state = PENDING
                rep.sending_reset += 1
            if e.payload_sha256:
                try:
                    self.payload(e)
                    referenced.add(e.payload_sha256)
                except vault_io.VaultError as err:
                    referenced.add(e.payload_sha256)      # kept in place, bound to its CORRUPT entry for review
                    e.state, e.last_reason = CORRUPT, f"PAYLOAD_{err.reason}"
                    rep.corrupt_quarantined += 1
                    self._coverage({"kind": "SPOOLED_BYTES_CORRUPT", "acquisition_id": e.acquisition_id,
                                    "reason": err.reason, "stream_id": e.stream_id, "epoch_no": e.epoch_no,
                                    "sequence": e.sequence})
            rep.intact_entries += e.state != CORRUPT
            self._write_meta("entry", e)
        for name, kind in vault_io.list_regular(self.root, ("payload",)):
            if kind != "REGULAR":
                self._quarantine(("payload", name), rep, link=True)
            elif name not in referenced:
                self._quarantine(("payload", name), rep)
                rep.orphan_payloads_quarantined += 1
        return rep

    def _quarantine(self, parts: tuple[str, ...], rep: RecoveryReport, *, link: bool = False) -> None:
        target = ("quarantine", f"{parts[0]}.{uuid.uuid4().hex}.{parts[-1][:80]}")
        try:
            vault_io.rename_beneath(self.root, parts, target)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
        if link:
            rep.links_or_special_quarantined += 1
        self._coverage({"kind": "SPOOL_MATERIAL_QUARANTINED", "path_class": parts[0], "link_or_special": link})
