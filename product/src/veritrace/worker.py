"""SM-14 background worker over the transactional outbox (vt.work).

Claims are made through ``vt.work_claim`` (fenced lease, SKIP LOCKED); expired leases are
recovered. Every effect then runs under the claimed tenant's RLS context, and every
state update is fenced so a worker that lost its lease cannot overwrite a newer outcome.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import uuid

from . import logs
from .db.pool import Database
from .evidence import EvidenceService
from .keys import KeyNotProvisioned
from .registry.gateway import RegistryGateway
from .soc_detection import evaluate_claimed_event

log = logging.getLogger("veritrace.worker")
SYSTEM_PRINCIPAL = "00000000-0000-0000-0000-000000000000"  # ACT-WORKER service context marker
KINDS = ("SEAL_EVIDENCE", "SEAL_BATCH", "REGISTRY_COMMIT", "REGISTRY_RECONCILE", "SOC_DETECT_EVALUATE")
MAX_ATTEMPTS = 12


class Worker:
    def __init__(self, db: Database, evidence: EvidenceService, gateway: RegistryGateway, *, lease_seconds: int,
                 poll_seconds: float, registry_auto_anchor_batches: bool, ml_execution=None, nlp_execution=None):
        self.db, self.evidence, self.gateway = db, evidence, gateway
        self.lease_seconds, self.poll_seconds = lease_seconds, poll_seconds
        self.auto_anchor = registry_auto_anchor_batches
        self.ml_execution = ml_execution
        self.nlp_execution = nlp_execution
        self.worker_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        self._stop = threading.Event()
        self._kick = threading.Event()
        self._thread: threading.Thread | None = None

    # --------------------------------------------------------------- lifecycle
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="veritrace-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._kick.set()
        if self._thread:
            self._thread.join(timeout=10)

    def kick(self) -> None:
        self._kick.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                worked = self.run_once()
            except Exception:  # never let the loop die; the error is recorded on the work item
                log.exception("worker iteration failed")
                worked = False
            if not worked:
                self._kick.wait(self.poll_seconds)
                self._kick.clear()

    # --------------------------------------------------------------- one item
    def claim(self) -> dict | None:
        with self.db.tx() as t:
            return t.one("SELECT * FROM vt.work_claim($1::text[], $2, $3)", KINDS, self.worker_id, self.lease_seconds)

    def run_once(self) -> bool:
        job = self.claim()
        if job is None:
            # Analysis jobs come from the shared admission queue, after the product's own work items.
            return any(e is not None and e.run_once() for e in (self.ml_execution, self.nlp_execution))
        cid = f"work-{job['work_id']}-{job['fence']}"
        token = logs.correlation_id.set(cid)
        try:
            self._mark(job, "RUNNING")
            try:
                disposition, note = self._dispatch(job, cid)
            except KeyNotProvisioned as e:
                disposition, note = "RETRY", str(e)
            except Exception as e:
                log.exception("work handler failed", extra={"fields": {"kind": job["kind"]}})
                disposition, note = ("FAILED" if job["attempts"] >= MAX_ATTEMPTS else "RETRY"), \
                    f"{type(e).__name__}: {str(e)[:300]}"
            self._finish(job, disposition, note)
            logs.log(log, logging.INFO, "work processed", kind=job["kind"], disposition=disposition, note=note,
                     recovered=job["recovered"])
        finally:
            logs.correlation_id.reset(token)
        return True

    def _dispatch(self, job: dict, cid: str) -> tuple[str, str | None]:
        tenant, subject, kind = job["tenant_id"], job["subject_id"], job["kind"]
        if kind == "SEAL_EVIDENCE":
            return "COMPLETED", self.evidence.seal(tenant, subject, correlation_id=cid)
        if kind == "SEAL_BATCH":
            batch = self.evidence.seal_batch(tenant, correlation_id=cid)
            if batch and self.auto_anchor:
                self.gateway.request_batch_commitment(tenant, batch["batch_id"], requested_by=SYSTEM_PRINCIPAL,
                                                      correlation_id=cid)
            return "COMPLETED", None if batch is None else batch["batch_id"]
        if kind == "REGISTRY_COMMIT":
            return self.gateway.process_commit(tenant, subject, correlation_id=cid)
        if kind == "REGISTRY_RECONCILE":
            return self.gateway.reconcile(tenant, subject, correlation_id=cid)
        if kind == "SOC_DETECT_EVALUATE":
            return evaluate_claimed_event(self.db, job, self.worker_id, SYSTEM_PRINCIPAL, cid)
        return "FAILED", f"unknown kind {kind}"

    def _mark(self, job: dict, state: str) -> None:
        with self.db.tenant_tx(job["tenant_id"]) as t:
            n = t.run("UPDATE vt.work SET state = $3, updated_at = now() WHERE work_id = $1 AND fence = $2",
                      job["work_id"], job["fence"], state)
        if n != 1:
            raise RuntimeError("lease lost before start")

    def _finish(self, job: dict, disposition: str, note: str | None) -> None:
        state = {"COMPLETED": "COMPLETED", "RETRY": "RETRY_WAIT", "RECONCILE": "RECONCILE", "HOLD": "HOLD",
                 "FAILED": "FAILED"}[disposition]
        backoff = min(2 ** min(job["attempts"], 6), 60)
        with self.db.tenant_tx(job["tenant_id"]) as t:
            t.run("UPDATE vt.work SET state = $3, lease_owner = NULL, lease_expires = NULL, last_error = $4, "
                  "not_before = now() + make_interval(secs => $5), updated_at = now() "
                  "WHERE work_id = $1 AND fence = $2", job["work_id"], job["fence"], state,
                  None if disposition == "COMPLETED" else note, backoff if state == "RETRY_WAIT" else 0)
            if disposition == "RECONCILE":
                t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state, not_before) "
                      "VALUES ($1,$2,'REGISTRY_RECONCILE',$3,'QUEUED', now() + interval '2 seconds') "
                      "ON CONFLICT (tenant_id, kind, subject_id) DO UPDATE SET state = 'QUEUED', "
                      "not_before = now() + interval '2 seconds', updated_at = now() "
                      "WHERE vt.work.state IN ('COMPLETED','FAILED','CANCELLED','HOLD')",
                      str(uuid.uuid4()), job["tenant_id"], job["subject_id"])
            if job["kind"] == "REGISTRY_RECONCILE" and disposition == "RECONCILE":
                t.run("UPDATE vt.work SET state = 'RETRY_WAIT', not_before = now() + make_interval(secs => $2) "
                      "WHERE work_id = $1", job["work_id"], backoff)

    def queue_reconcile(self, tenant_id: str, intent_id: str) -> None:
        with self.db.tenant_tx(tenant_id) as t:
            t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) "
                  "VALUES ($1,$2,'REGISTRY_RECONCILE',$3,'QUEUED') "
                  "ON CONFLICT (tenant_id, kind, subject_id) DO UPDATE SET state = 'QUEUED', not_before = now(), "
                  "updated_at = now() WHERE vt.work.state IN ('COMPLETED','FAILED','CANCELLED','HOLD','RETRY_WAIT')",
                  str(uuid.uuid4()), tenant_id, intent_id)
        self.kick()
