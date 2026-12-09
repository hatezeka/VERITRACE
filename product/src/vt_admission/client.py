"""Fail-closed client for the shared admission functions.

Every method takes a transaction handle ``tx`` with ``execute(sql, params) -> result`` (result has ``dicts()``),
for example a product ``veritrace.db.pgwire`` connection inside BEGIN, or a pool transaction. The caller owns the
transaction so that admission can commit atomically with its own domain writes:

* API side: the caller sets ``veritrace.tenant_id`` transaction-locally from the AUTHENTICATED principal before
  calling ``submit``/``cancel``/``status``/``usage`` (helper: ``set_tenant``). A tenant taken from a request body,
  header or path is never accepted as authorization.
* Worker side: ``complete`` must run in the same transaction that persists the result. If it returns
  ``accepted=False`` the caller MUST roll back, so a stale worker can never publish.

Any database or transport error raises ``AdmissionUnavailable`` (HTTP 503). There is no local fallback.
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import Any, Protocol

_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Refusal reason -> HTTP status. Capacity, queue and budget refusals keep the existing 429 contract (F04 / R7).
_HTTP = {
    "TENANT_QUEUE_FULL": 429, "GLOBAL_QUEUE_FULL": 429, "TENANT_BYTE_BUDGET_EXHAUSTED": 429,
    "JOB_INPUT_TOO_LARGE": 413,
    "IDEMPOTENCY_CONFLICT": 409, "JOB_ALREADY_SUBMITTED": 409,
    "ADMISSION_NOT_CONFIGURED": 503, "TENANT_QUOTA_NOT_CONFIGURED": 503, "ADMISSION_UNAVAILABLE": 503,
}
# R7 asks NLP refusals to carry NLP_TENANT_QUOTA; the precise admission reason is kept alongside it.
_R7_TENANT_QUOTA = {"TENANT_QUEUE_FULL", "TENANT_BYTE_BUDGET_EXHAUSTED"}


def http_status_for(reason: str | None) -> int:
    return _HTTP.get(reason or "", 503)


class Tx(Protocol):
    def execute(self, sql: str, params: Any = ()) -> Any: ...


class AdmissionUnavailable(Exception):
    """Shared enforcement could not be established. Callers must refuse (HTTP 503), never run unadmitted work."""

    code = "ADMISSION_UNAVAILABLE"
    http_status = 503


@dataclass(frozen=True)
class SubmitOutcome:
    decision: str                  # QUEUED | DUPLICATE | REFUSED
    reason: str | None
    admission_id: str | None
    retry_after_seconds: int | None
    job_kind: str

    @property
    def admitted(self) -> bool:
        return self.decision in ("QUEUED", "DUPLICATE")

    @property
    def http_status(self) -> int:
        return 202 if self.admitted else http_status_for(self.reason)

    @property
    def public_reason(self) -> str | None:
        """Reason code for clients; NLP tenant-quota refusals use R7's NLP_TENANT_QUOTA."""
        if self.reason in _R7_TENANT_QUOTA and self.job_kind.startswith("NLP"):
            return "NLP_TENANT_QUOTA"
        return self.reason


@dataclass(frozen=True)
class Lease:
    admission_id: str
    tenant_id: str
    job_kind: str
    job_ref: str
    input_bytes: int
    fence: int
    lease_expires_at: dt.datetime
    run_deadline: dt.datetime
    attempt: int


@dataclass(frozen=True)
class CompletionResult:
    accepted: bool
    reason: str | None


class AdmissionStore:
    def __init__(self, schema: str = "vt_adm"):
        if not _SCHEMA_RE.match(schema):
            raise ValueError("invalid schema name")
        self.s = schema

    # -------------------------------------------------------------- plumbing
    @staticmethod
    def _call(tx: Tx, sql: str, params: tuple = ()) -> list[dict]:
        try:
            return tx.execute(sql, params).dicts()
        except Exception as e:  # noqa: BLE001 - every failure is fail-closed
            raise AdmissionUnavailable(f"{type(e).__name__}: {str(e)[:200]}") from e

    @staticmethod
    def set_tenant(tx: Tx, tenant_id: str) -> None:
        """Bind the AUTHENTICATED principal's tenant to this transaction only (is_local = true)."""
        if not isinstance(tenant_id, str) or not _UUID_RE.match(tenant_id):
            raise ValueError("tenant_id must be a canonical UUID from the authenticated principal")
        AdmissionStore._call(tx, "SELECT set_config('veritrace.tenant_id', $1, true)", (tenant_id,))

    # -------------------------------------------------------------- API side
    def take_request(self, tx: Tx, caller: bytes, *, per_minute: int, burst: int, max_keys: int) -> float:
        rows = self._call(tx, f"SELECT {self.s}.take_request($1::bytea, $2::integer, $3::integer, $4::integer) AS wait",
                          (caller, per_minute, burst, max_keys))
        return rows[0]["wait"]

    def submit(self, tx: Tx, *, job_kind: str, job_ref: str, idempotency_key: str, request_sha256: bytes,
               input_bytes: int, actor: str) -> SubmitOutcome:
        if not isinstance(request_sha256, (bytes, bytearray)) or len(request_sha256) != 32:
            raise ValueError("request_sha256 must be 32 bytes")
        if not isinstance(input_bytes, int) or isinstance(input_bytes, bool) or input_bytes < 0:
            raise ValueError("input_bytes must be a non-negative integer")
        r = self._call(tx, f"SELECT * FROM {self.s}.submit($1::text, $2::text, $3::text, $4::bytea, $5::bigint, $6::text)",
                       (job_kind, job_ref, idempotency_key, bytes(request_sha256), input_bytes, actor))[0]
        return SubmitOutcome(r["decision"], r["reason"], r["admission_id"], r["retry_after_seconds"], job_kind)

    def cancel(self, tx: Tx, admission_id: str, *, actor: str) -> dict:
        return self._call(tx, f"SELECT * FROM {self.s}.cancel($1::uuid, $2::text)", (admission_id, actor))[0]

    def status(self, tx: Tx, admission_id: str) -> dict | None:
        rows = self._call(tx, f"SELECT * FROM {self.s}.status($1::uuid)", (admission_id,))
        return rows[0] if rows else None

    def usage(self, tx: Tx) -> dict | None:
        rows = self._call(tx, f"SELECT * FROM {self.s}.tenant_usage()")
        return rows[0] if rows else None

    # -------------------------------------------------------------- worker side
    def lease(self, tx: Tx, *, worker_id: str, worker_host: str, worker_pid: int, worker_pid_start: str,
              job_kinds: tuple[str, ...]) -> Lease | None:
        rows = self._call(tx, f"SELECT * FROM {self.s}.lease($1::text, $2::text, $3::int, $4::text, $5::text[])",
                          (worker_id, worker_host, worker_pid, worker_pid_start, tuple(job_kinds)))
        if not rows:
            return None
        r = rows[0]
        return Lease(r["admission_id"], r["tenant_id"], r["job_kind"], r["job_ref"], r["input_bytes"], r["fence"],
                     r["lease_expires_at"], r["run_deadline"], r["attempt"])

    def heartbeat(self, tx: Tx, lease: Lease, *, worker_id: str) -> CompletionResult:
        r = self._call(tx, f"SELECT * FROM {self.s}.heartbeat($1::uuid, $2::bigint, $3::text)",
                       (lease.admission_id, lease.fence, worker_id))[0]
        return CompletionResult(r["accepted"], r["reason"])

    def complete(self, tx: Tx, lease: Lease, *, worker_id: str, outcome: str, outcome_reason: str | None = None,
                 result_sha256: bytes | None = None) -> CompletionResult:
        """Call in the transaction that persists the result; roll back when ``accepted`` is False."""
        r = self._call(tx, f"SELECT * FROM {self.s}.complete($1::uuid, $2::bigint, $3::text, $4::text, $5::text, $6::bytea)",
                       (lease.admission_id, lease.fence, worker_id, outcome, outcome_reason,
                        bytes(result_sha256) if result_sha256 is not None else None))[0]
        return CompletionResult(r["accepted"], r["reason"])

    def reap(self, tx: Tx, *, actor: str) -> list[dict]:
        return self._call(tx, f"SELECT * FROM {self.s}.reap($1::text)", (actor,))

    def confirm_terminated(self, tx: Tx, *, admission_id: str, fence: int, actor: str, evidence: dict) -> dict:
        return self._call(tx, f"SELECT * FROM {self.s}.confirm_terminated($1::uuid, $2::bigint, $3::text, $4::jsonb)",
                          (admission_id, fence, actor, evidence))[0]

    # -------------------------------------------------------------- administration
    def set_global_config(self, tx: Tx, *, max_running: int, max_queued: int, lease_seconds: int, max_attempts: int,
                          actor: str) -> int:
        return self._call(tx, f"SELECT {self.s}.set_global_config($1::int, $2::int, $3::int, $4::int, $5::text) AS v",
                          (max_running, max_queued, lease_seconds, max_attempts, actor))[0]["v"]

    def set_tenant_quota(self, tx: Tx, *, tenant_id: str, max_running: int, max_queued: int, byte_budget: int,
                         window_seconds: int, max_job_bytes: int, max_run_seconds: int, actor: str) -> int:
        return self._call(tx, f"SELECT {self.s}.set_tenant_quota($1::uuid, $2::int, $3::int, $4::bigint, $5::int, "
                              f"$6::bigint, $7::int, $8::text) AS v",
                          (tenant_id, max_running, max_queued, byte_budget, window_seconds, max_job_bytes,
                           max_run_seconds, actor))[0]["v"]

    def force_release(self, tx: Tx, admission_id: str, *, reason: str, actor: str) -> bool:
        return self._call(tx, f"SELECT {self.s}.force_release($1::uuid, $2::text, $3::text) AS ok",
                          (admission_id, reason, actor))[0]["ok"]

    def reconcile(self, tx: Tx) -> list[dict]:
        return self._call(tx, f"SELECT * FROM {self.s}.reconcile()")
