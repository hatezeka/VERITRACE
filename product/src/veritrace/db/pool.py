"""Connection pool and tenant-scoped transactions.

Every tenant data access goes through :meth:`Database.tenant_tx`, which sets
``veritrace.tenant_id`` with ``set_config(..., is_local => true)`` inside the transaction,
so PostgreSQL row-level security (FORCE RLS) filters every statement. There is no
code path that reads tenant tables without a tenant context except the narrowly
scoped SECURITY DEFINER functions defined in migration 0001.
"""

from __future__ import annotations

import contextlib
import queue
import threading
import uuid
from typing import Any, Iterator, Sequence

from ..errors import DependencyUnavailable
from . import pgwire


class Tx:
    """A transaction handle. ``q`` returns dict rows, ``one`` the first row or None."""

    def __init__(self, conn: pgwire.Connection):
        self._conn = conn

    def execute(self, sql: str, params: Sequence[Any] = ()):
        return self._conn.execute(sql, params)

    def q(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        return self.execute(sql, params).dicts()

    def one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        return self.execute(sql, params).one()

    def run(self, sql: str, *params: Any) -> int:
        return self.execute(sql, params).rowcount


class Database:
    def __init__(self, *, host: str, port: int, name: str, user: str, password: str, size: int = 8,
                 application_name: str = "veritrace-app"):
        self._kw = dict(host=host, port=port, database=name, user=user, password=password,
                        application_name=application_name)
        self._size = size
        self._idle: "queue.LifoQueue[pgwire.Connection]" = queue.LifoQueue()
        self._created = 0
        self._lock = threading.Lock()

    def _new(self) -> pgwire.Connection:
        try:
            return pgwire.connect(**self._kw)
        except (OSError, pgwire.InterfaceError) as e:
            raise DependencyUnavailable("database unavailable", detail={"dependency": "postgresql"}) from e

    @contextlib.contextmanager
    def connection(self) -> Iterator[pgwire.Connection]:
        conn: pgwire.Connection | None = None
        try:
            conn = self._idle.get_nowait()
        except queue.Empty:
            with self._lock:
                can_create = self._created < self._size
                if can_create:
                    self._created += 1
            if can_create:
                try:
                    conn = self._new()
                except Exception:
                    with self._lock:
                        self._created -= 1
                    raise
            else:
                try:
                    conn = self._idle.get(timeout=30)
                except queue.Empty as e:
                    raise DependencyUnavailable("database pool exhausted") from e
        broken = False
        try:
            yield conn
        except (OSError, pgwire.InterfaceError) as e:
            broken = True
            raise DependencyUnavailable("database connection lost", detail={"dependency": "postgresql"}) from e
        finally:
            if broken or conn.closed or conn.tx_status != "I":
                if not conn.closed and conn.tx_status != "I" and not broken:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        broken = True
                if broken or conn.closed:
                    conn.close()
                    with self._lock:
                        self._created -= 1
                    conn = None
            if conn is not None:
                self._idle.put(conn)

    @contextlib.contextmanager
    def tx(self, *, tenant_id: str | uuid.UUID | None = None, isolation: str = "READ COMMITTED") -> Iterator[Tx]:
        with self.connection() as conn:
            conn.execute(f"BEGIN ISOLATION LEVEL {isolation}")
            try:
                conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)",
                             (str(tenant_id) if tenant_id is not None else "",))
                yield Tx(conn)
            except BaseException:
                if not conn.closed:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        conn.close()
                raise
            else:
                conn.execute("COMMIT")

    def tenant_tx(self, tenant_id: str | uuid.UUID, **kw: Any):
        if not tenant_id:
            raise ValueError("tenant context is required")
        return self.tx(tenant_id=tenant_id, **kw)

    def ping(self) -> bool:
        try:
            with self.connection() as conn:
                conn.execute("SELECT 1")
            return True
        except Exception:
            return False

    def close(self) -> None:
        while True:
            try:
                self._idle.get_nowait().close()
            except queue.Empty:
                break


def query(db: Database, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    with db.tx() as t:
        return t.q(sql, *params)
