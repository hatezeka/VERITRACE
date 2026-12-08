"""Repository port and the thread-safe in-memory reference implementation.

The port mirrors the guarantees the canonical schema must give (SOC_CTI_SCHEMA_REQUIREMENTS.sql):

* every read and write is tenant-partitioned; there is no cross-tenant scan;
* inserts are unique per (tenant, table, key); duplicates raise ``Conflict``;
* updates carry ``expected_revision`` (optimistic concurrency); a stale revision raises ``StaleRevision``;
* a domain mutation and its outbox intent (ENT-WORK, SM-14) commit together or not at all;
* records are returned as copies, so a caller cannot mutate stored state without a transaction.

The in-memory implementation serializes transactions with one re-entrant lock. It is a reference and test
implementation, not durable storage.
"""

from __future__ import annotations

import copy
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator

from veritrace.errors import Conflict, NotVisible

from .common import iso, new_id, system_clock

WORK_KINDS = frozenset({
    # Proposed additions to vt.work.kind (SOC_CTI_INTEGRATION_CONTRACTS.md §5). None performs an external write.
    "SOC_DETECT_EVALUATE", "SOC_GAP_EVALUATE", "CTI_CORRELATE", "CTI_STALENESS_SWEEP",
    "BCBCTI_STATUS_POLL", "BCBCTI_MANIFEST_READ", "INCIDENT_HANDOFF_REQUEST",
})


class StaleRevision(Conflict):
    code = "STALE_REVISION"
    public_message = "The resource changed since it was read; re-read and retry."


def expect_revision(record: dict, expected_revision) -> None:
    """Stale writers learn that they must re-read before any state rule is evaluated (SM-08/09 retry rule)."""
    if not isinstance(expected_revision, int) or isinstance(expected_revision, bool) \
            or record["revision"] != expected_revision:
        raise StaleRevision(detail={"reason": "STALE_REVISION"})


@dataclass
class WorkIntent:
    work_id: str
    tenant_id: str
    kind: str
    subject_id: str
    state: str
    created_at: str
    payload_digest: str | None = None


class Tx:
    def __init__(self, repo: "MemoryRepository", tenant_id: str):
        self.repo, self.tenant_id = repo, tenant_id
        self._staged: dict[tuple[str, str], dict] = {}
        self._new: set[tuple[str, str]] = set()
        self._work: list[WorkIntent] = []

    def _base(self, table: str) -> dict:
        return self.repo._tables.setdefault((self.tenant_id, table), {})

    def get(self, table: str, key: str) -> dict | None:
        if (table, key) in self._staged:
            return copy.deepcopy(self._staged[(table, key)])
        rec = self._base(table).get(key)
        return copy.deepcopy(rec) if rec is not None else None

    def require(self, table: str, key: str) -> dict:
        rec = self.get(table, key)
        if rec is None:
            raise NotVisible()
        return rec

    def insert(self, table: str, key: str, record: dict) -> None:
        if self.get(table, key) is not None:
            raise Conflict(detail={"reason": "DUPLICATE_KEY"})
        rec = copy.deepcopy(record)
        rec.setdefault("revision", 1)
        self._staged[(table, key)] = rec
        self._new.add((table, key))

    def update(self, table: str, key: str, record: dict, *, expected_revision: int) -> dict:
        cur = self.require(table, key)
        if not isinstance(expected_revision, int) or isinstance(expected_revision, bool) \
                or cur["revision"] != expected_revision:
            raise StaleRevision(detail={"reason": "STALE_REVISION"})
        rec = copy.deepcopy(record)
        rec["revision"] = cur["revision"] + 1
        self._staged[(table, key)] = rec
        return copy.deepcopy(rec)

    def scan(self, table: str, predicate: Callable[[dict], bool] | None = None) -> list[dict]:
        merged = dict(self._base(table))
        for (t, k), v in self._staged.items():
            if t == table:
                merged[k] = v
        return [copy.deepcopy(v) for v in merged.values() if predicate is None or predicate(v)]

    def enqueue(self, kind: str, subject_id: str, payload_digest: str | None = None) -> WorkIntent | None:
        """Idempotent per (tenant, kind, subject) like vt.work UNIQUE (tenant_id, kind, subject_id)."""
        if kind not in WORK_KINDS:
            raise ValueError(f"unknown work kind {kind}")
        for w in self.repo._work + self._work:
            if (w.tenant_id, w.kind, w.subject_id) == (self.tenant_id, kind, subject_id):
                return None
        w = WorkIntent(new_id(), self.tenant_id, kind, subject_id, "QUEUED", iso(self.repo._clock()), payload_digest)
        self._work.append(w)
        return w

    def _commit(self) -> None:
        for (table, key), rec in self._staged.items():
            self._base(table)[key] = rec
        self.repo._work.extend(self._work)


class MemoryRepository:
    def __init__(self, clock=system_clock) -> None:
        self._lock = threading.RLock()
        self._tables: dict[tuple[str, str], dict[str, dict]] = {}
        self._work: list[WorkIntent] = []
        self._clock = clock

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[Tx]:
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id is required for every transaction")
        with self._lock:
            tx = Tx(self, tenant_id)
            yield tx
            tx._commit()

    def read(self, tenant_id: str, table: str, key: str) -> dict | None:
        with self.transaction(tenant_id) as tx:
            return tx.get(table, key)

    def scan(self, tenant_id: str, table: str, predicate=None) -> list[dict]:
        with self.transaction(tenant_id) as tx:
            return tx.scan(table, predicate)

    def work(self, tenant_id: str) -> list[WorkIntent]:
        with self._lock:
            return [copy.deepcopy(w) for w in self._work if w.tenant_id == tenant_id]

    def table_sizes(self) -> dict[str, int]:
        with self._lock:
            out: dict[str, int] = {}
            for (_t, table), rows in self._tables.items():
                out[table] = out.get(table, 0) + len(rows)
            return out


def page(rows: list[dict], *, sort_key: Callable[[dict], Any], limit: int, cursor: str | None,
         cursor_key: Callable[[dict], str]) -> tuple[list[dict], str | None]:
    """Keyset pagination over a deterministic order; the cursor is the last row's stable key."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
        from .common import ValidationFailed
        raise ValidationFailed(["INVALID_LIMIT"])
    ordered = sorted(rows, key=sort_key)
    start = 0
    if cursor is not None:
        keys = [cursor_key(r) for r in ordered]
        if cursor not in keys:
            from .common import ValidationFailed
            raise ValidationFailed(["INVALID_CURSOR"])
        start = keys.index(cursor) + 1
    chunk = ordered[start:start + limit]
    nxt = cursor_key(chunk[-1]) if chunk and start + limit < len(ordered) else None
    return chunk, nxt
