"""F02.01 isolated NLP worker gateway (F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md R1-R9, RL-01 to RL-10).

``NLPWorkerGateway`` is the only NLP entry point intended for exposure through an API route, worker queue or UI
action. It never runs extraction inside the calling process:

* **Admission before work (R1, R6, R7).** The byte size is checked before anything is decoded or spawned. A
  bounded semaphore limits running workers, a bounded queue limits waiting jobs, and a per-tenant counter limits
  concurrent jobs per tenant. A full queue or an exhausted tenant quota is refused immediately
  (``NLPAdmissionRefused``: HTTP 429 at the API) with one sanitized audit event.
* **Operating-system enforcement (R3, R4).** Each job runs in a fresh ``python -I`` subprocess, in its own process
  group, with ``RLIMIT_AS`` (memory), ``RLIMIT_CPU`` (CPU-time backstop), ``RLIMIT_FSIZE`` (result size),
  ``RLIMIT_NOFILE`` and ``RLIMIT_CORE = 0`` set by the kernel before the interpreter starts. The parent enforces
  the wall-clock limit by killing the whole process group; it never relies on cooperative checks inside B02.
* **Fail closed.** Before the first job, a probe worker must demonstrate that the address-space limit is actually
  enforced on this host. If it is not, every job is FAILED with ``NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE`` and no
  unbounded worker runs.
* **Explicit outcomes and cleanup.** Every limit produces a FAILED job with its reason code and no findings. The
  private working directory is removed and the process group is reaped in every path, including cancellation.
  Requests and results travel through anonymous memory-backed descriptors, so an interrupted parent leaves no
  named payload file in that directory.
* **Re-validation.** The parent re-validates the worker's envelope (IN-06, tenant, job, evidence and digest)
  before returning it; an inconsistent envelope is ``NLP_WORKER_FAILED``.

Limits are per process (``NLPLimits.limiter_scope = PER_PROCESS``). RL-08 (several API processes sharing the R7
limiter) needs a shared limiter, which is a Master Engineering and F04 obligation; ``exposure_readiness`` reports
it as not satisfied.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import dataclasses
import hashlib
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Mapping

from veritrace.errors import NotVisible

from .. import authz
from ..audit import AuditSink, MemoryAuditSink, sanitize
from ..contracts import validate_result
from .limits import (NLP_INPUT_TOO_LARGE, NLP_MEMORY_LIMIT, NLP_OUTPUT_LIMIT, NLP_PROCESSING_TIME_LIMIT,
                     NLP_QUEUE_FULL, NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE, NLP_TENANT_QUOTA, NLP_WORKER_FAILED,
                     LAB_PROVISIONAL, NLPLimits)

SRC_ROOT = Path(__file__).resolve().parents[2]
REQUEST_SCHEMA = "veritrace.f02-01.nlp-worker-request/1"
EXIT_OK, EXIT_MEMORY, EXIT_OUTPUT, EXIT_ERROR = 0, 3, 4, 5
CANCELLED_BY_REQUEST = "CANCELLED_BY_REQUEST"
_POLL = 0.02


class NLPAdmissionRefused(RuntimeError):
    """The job was not admitted (queue full or tenant quota). Maps to HTTP 429; no job record is created."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
        self.status = 429


@dataclasses.dataclass
class WorkerOutcome:
    termination: str            # EXITED, KILLED_WALL_CLOCK, KILLED_CANCELLED, SIGNAL
    exit_code: int | None
    signal: int | None
    seconds: float
    peak_rss_kib: int
    output: bytes | None

    def telemetry(self) -> dict:
        return {"isolation": "SUBPROCESS_RLIMIT_PROCESS_GROUP", "termination": self.termination,
                "exitCode": self.exit_code, "signal": self.signal, "seconds": round(self.seconds, 3),
                "peakRssMiB": round(self.peak_rss_kib / 1024, 1)}


def _preexec(lim: NLPLimits):
    """Runs in the forked child before exec: kernel-enforced limits that the worker cannot raise."""
    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (lim.max_worker_bytes, lim.max_worker_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (lim.max_worker_cpu_seconds, lim.max_worker_cpu_seconds))
        resource.setrlimit(resource.RLIMIT_FSIZE, (lim.max_output_bytes, lim.max_output_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


def _spawn(argv_tail: list[str], lim: NLPLimits, workdir: Path, deadline_s: float,
           cancel: threading.Event | None, *, authorize_child: Callable[[int], bool] | None = None,
           descriptors: tuple[int, ...] = ()) -> WorkerOutcome:
    """Run one worker to completion, wall-clock kill or cancellation; always reap it and its process group."""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
    t0 = time.monotonic()
    gated = argv_tail[0] == "--run"
    proc = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                             "import sys; sys.path.insert(0, sys.argv[1]); "
                             "from veritrace_ai.nlp.worker import _worker_main; sys.exit(_worker_main(sys.argv[2:]))",
                             str(SRC_ROOT), *argv_tail, *(str(fd) for fd in descriptors)],
                            cwd=workdir, env=env, stdin=subprocess.PIPE if gated else subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, preexec_fn=_preexec(lim), close_fds=True, pass_fds=descriptors, bufsize=0,
                            start_new_session=True)  # own process group: the parent kills the whole group
    termination = None
    try:
        try:
            if gated:
                with proc.stdin as gate:
                    if cancel is not None and cancel.is_set():
                        termination = "KILLED_CANCELLED"
                    elif authorize_child is not None and not authorize_child(proc.pid):
                        termination = "NOT_ADMITTED"
                    elif cancel is not None and cancel.is_set():
                        termination = "KILLED_CANCELLED"
                    elif time.monotonic() - t0 > deadline_s:
                        termination = "KILLED_WALL_CLOCK"
                    else:
                        try:
                            gate.write(b"\x01")
                        except BrokenPipeError:
                            termination = "START_FAILED"
            # Keep the leader PID reserved until the group has been stopped.
            while termination is None and os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                if cancel is not None and cancel.is_set():
                    termination = "KILLED_CANCELLED"
                    break
                if time.monotonic() - t0 > deadline_s:
                    termination = "KILLED_WALL_CLOCK"
                    break
                time.sleep(_POLL)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
        _, status, ru = os.wait4(proc.pid, 0)
    except BaseException:
        proc.wait()
        raise
    proc.returncode = os.waitstatus_to_exitcode(status)
    seconds = time.monotonic() - t0
    sig = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
    code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else None
    data = None
    if gated and termination is None and code == EXIT_OK:
        output_fd = descriptors[1]
        if 0 < os.fstat(output_fd).st_size <= lim.max_output_bytes:
            data = os.pread(output_fd, lim.max_output_bytes + 1, 0)
    return WorkerOutcome(termination or ("SIGNAL" if sig else "EXITED"), code, sig, seconds, ru.ru_maxrss, data)


# ---------------------------------------------------------------------------------------------- worker side
def _worker_main(argv: list[str]) -> int:
    """Entry point inside the isolated child. Writes the result only to the supplied descriptor."""
    try:
        mode = argv[0]
        if mode == "--probe":
            # Enforcement probe: allocating twice the address-space limit must fail with MemoryError.
            limit = resource.getrlimit(resource.RLIMIT_AS)[0]
            if limit in (resource.RLIM_INFINITY, -1):
                return EXIT_ERROR
            try:
                block = bytearray(limit * 2)
                del block
                return EXIT_ERROR  # the limit did not bind
            except MemoryError:
                return EXIT_MEMORY
        if mode != "--run" or sys.stdin.buffer.read(1) != b"\x01":
            return EXIT_ERROR
        with os.fdopen(int(argv[1]), "rb") as request:
            req = json.load(request)
        if req.get("schema") != REQUEST_SCHEMA:
            return EXIT_ERROR
        from .service import NLPService  # imported after the limits are in force
        lim = NLPLimits(**req["limits"])
        c = req["context"]
        ctx = authz.AIRequestContext(
            tenant_id=c["tenantId"], principal_id=c["principalId"], roles=tuple(c["roles"]), purpose=c["purpose"],
            case_id=c["caseId"], grant_version=c["grantVersion"],
            granted_evidence_ids=frozenset(c["grantedEvidenceIds"]) if c["grantedEvidenceIds"] is not None else None,
            allowed_classifications=frozenset(c["allowedClassifications"]))
        sink = MemoryAuditSink()
        result = NLPService(audit=sink, limits=lim).extract(
            ctx, evidence=req["evidence"], content=base64.b64decode(req["content"]),
            protected_checks=req["protectedChecks"], job_id=req.get("jobId"))
        payload = json.dumps({"result": result, "audit": sink.events}, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
        result = None
        try:
            with os.fdopen(int(argv[2]), "wb") as fh:  # RLIMIT_FSIZE also bounds the anonymous file
                fh.write(payload)
        except OSError:
            return EXIT_OUTPUT
        return EXIT_OK
    except MemoryError:
        return EXIT_MEMORY
    except Exception:  # noqa: BLE001 - any other failure is a worker failure, reported without detail
        return EXIT_ERROR


# ---------------------------------------------------------------------------------------------- gateway
class InProcessLimiter:
    """R6/R7 admission inside one process. ``scope = PER_PROCESS``: N API processes admit N times the limits."""

    scope = "PER_PROCESS"

    def __init__(self, lim: NLPLimits):
        self.lim = lim
        self._lock = threading.Lock()
        self._running = threading.BoundedSemaphore(lim.max_concurrent_workers)
        self._waiting = 0
        self._tenant: dict[str, int] = {}

    @contextlib.contextmanager
    def admit(self, tenant_id: str):
        with self._lock:
            if self._tenant.get(tenant_id, 0) >= self.lim.max_tenant_concurrent_jobs:
                raise NLPAdmissionRefused(NLP_TENANT_QUOTA)
            if self._waiting >= self.lim.max_queue_depth:
                raise NLPAdmissionRefused(NLP_QUEUE_FULL)
            self._waiting += 1
            self._tenant[tenant_id] = self._tenant.get(tenant_id, 0) + 1
        acquired = False
        waiting = True
        try:
            acquired = self._running.acquire(timeout=self.lim.max_queue_wait_seconds)
            with self._lock:
                self._waiting -= 1
                waiting = False
            if not acquired:
                raise NLPAdmissionRefused(NLP_QUEUE_FULL)
            yield
        finally:
            if acquired:
                self._running.release()
            with self._lock:
                if waiting:
                    self._waiting -= 1
                self._tenant[tenant_id] -= 1
                if not self._tenant[tenant_id]:
                    del self._tenant[tenant_id]

    def snapshot(self) -> dict:
        with self._lock:
            return {"waiting": self._waiting, "tenantsActive": dict(self._tenant)}


class NLPWorkerGateway:
    def __init__(self, limits: NLPLimits | None = None, audit: AuditSink | None = None, *,
                 limiter: InProcessLimiter | None = None):
        self.limits = limits or LAB_PROVISIONAL
        self.audit = audit or MemoryAuditSink()
        self.limiter = limiter or InProcessLimiter(self.limits)
        self._probe: dict | None = None
        self._probe_lock = threading.Lock()
        self._svc = None
        self._job = threading.local()  # the durable product job of the extraction running on this thread
        self._metric_lock = threading.Lock()
        self._refusals: collections.Counter = collections.Counter()  # R8 metric: refusals by reason code

    def _count(self, reason: str) -> None:
        with self._metric_lock:
            self._refusals[reason] += 1

    def metrics(self) -> dict:
        """R8 metric (process-local counter; export to the product metrics backend is a Master Engineering item)."""
        with self._metric_lock:
            return {"nlpRefusalsByReason": dict(sorted(self._refusals.items())), "scope": "PER_PROCESS"}

    # ------------------------------------------------------------------ enforcement probe (fail closed)
    def enforcement(self) -> dict:
        with self._probe_lock:
            if self._probe is None:
                self._probe = self._run_probe()
            return self._probe

    def _run_probe(self) -> dict:
        lim = self.limits.replace(max_worker_bytes=min(self.limits.max_worker_bytes, 256 * 1024 * 1024),
                                  max_worker_cpu_seconds=10)
        work = Path(tempfile.mkdtemp(prefix="vt-nlp-probe-"))
        try:
            os.chmod(work, 0o700)
            o = _spawn(["--probe"], lim, work, 20.0, None)
        except OSError as e:
            return {"enforced": False, "reason": f"spawn failed: {type(e).__name__}"}
        finally:
            shutil.rmtree(work, ignore_errors=True)
        ok = o.termination == "EXITED" and o.exit_code == EXIT_MEMORY
        return {"enforced": ok, "mechanism": "setrlimit(RLIMIT_AS, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_CORE)"
                f" in the forked child; probe exit {o.exit_code}", "platform": sys.platform}

    def exposure_readiness(self) -> dict:
        e = self.enforcement()
        return {"isolatedWorker": True, "osLimitsEnforced": e["enforced"], "sharedLimiter": False,
                "singleProcessExposureReady": e["enforced"],
                "multiProcessExposureReady": False,
                "limitsApproval": self.limits.approval,
                "notes": ["Limits are laboratory provisional, not approved production budgets.",
                          "RL-08 requires a shared limiter before more than one API process serves NLP."]}

    # ------------------------------------------------------------------ extraction
    def _service(self):
        if self._svc is None:
            from .service import NLPService
            self._svc = NLPService(audit=self.audit, limits=self.limits)
        return self._svc

    def _refuse_job(self, ctx, evidence, content, checks, reason, observed, *, telemetry=None, cancelled=False):
        """Parent-built FAILED (or CANCELLED) envelope: no findings, one audit event (via ``_finish``)."""
        from ..jobs import AnalysisJob
        from .limits import NLPLimitError
        from .service import SERVICE_VERSION
        svc = self._service()
        self._count(reason)
        eid, ever = str(evidence["evidenceId"]), str(evidence["evidenceVersion"])
        ref = {"evidenceId": eid, "evidenceVersion": ever, "tenantId": str(evidence["tenantId"]),
               "sha256": evidence.get("sha256")}
        digest = hashlib.sha256(content).hexdigest() if isinstance(content, (bytes, bytearray)) else "-"
        job = AnalysisJob(ctx.tenant_id, "NLP", "ai.nlp.extract", ctx.principal_id, digest, SERVICE_VERSION,
                          job_id=getattr(self._job, "id", None) or "")
        job.start()
        t0 = time.perf_counter()
        if cancelled:
            job.to("CANCELLED", reason)
            r = svc._finish(ctx, job, ref, None, [], checks, [reason], t0, chunked=False)
        else:
            r = svc._refuse(ctx, job, ref, checks, t0, NLPLimitError(reason, **observed))
        if telemetry:
            r["timing"] = dict(r.get("timing") or {}, worker=telemetry)
        return r

    def extract(self, ctx: authz.AIRequestContext, *, evidence: Mapping, content: bytes,
                protected_checks: list[Mapping] = (), cancel: threading.Event | None = None,
                authorize_child: Callable[[int], bool] | None = None, job_id: str | None = None) -> dict:
        self._job.id = job_id
        try:
            return self._extract(ctx, evidence=evidence, content=content, protected_checks=protected_checks,
                                 cancel=cancel, authorize_child=authorize_child)
        finally:
            self._job.id = None

    def _extract(self, ctx, *, evidence, content, protected_checks, cancel, authorize_child) -> dict:
        # Authorization and scope are checked in the parent first: a refused principal never consumes a worker.
        authz.require(ctx, "ai.nlp.extract")
        authz.require_evidence_granted(ctx, str(evidence["evidenceId"]), str(evidence["tenantId"]))
        if evidence.get("classification", "RESTRICTED") not in ctx.allowed_classifications:
            raise NotVisible()
        checks = [dict(c) for c in protected_checks
                  if c.get("tenantId") == ctx.tenant_id and c.get("evidenceId") == str(evidence["evidenceId"])]
        if not isinstance(content, (bytes, bytearray)):
            raise TypeError("content must be bytes")
        lim = self.limits
        if len(content) > lim.max_input_bytes:  # R1 admission: nothing decoded, nothing spawned
            return self._refuse_job(ctx, evidence, content, checks, NLP_INPUT_TOO_LARGE, {"inputBytes": len(content)})
        if not self.enforcement()["enforced"]:
            return self._refuse_job(ctx, evidence, content, checks, NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE, {})
        try:
            with self.limiter.admit(ctx.tenant_id):
                if cancel is not None and cancel.is_set():
                    return self._refuse_job(ctx, evidence, content, checks, CANCELLED_BY_REQUEST, {}, cancelled=True)
                return self._run_admitted(ctx, evidence, content, checks, cancel, authorize_child)
        except NLPAdmissionRefused as e:
            self._count(e.reason)
            self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.nlp.extract",
                            outcome="DENIED", detail={"reasonCodes": [e.reason], "denied": True,
                                                      "evidenceIds": [str(evidence["evidenceId"])]})
            raise

    def _run_admitted(self, ctx, evidence, content, checks, cancel, authorize_child) -> dict:
        lim = self.limits
        work = Path(tempfile.mkdtemp(prefix="vt-nlp-"))
        try:
            os.chmod(work, 0o700)
            with contextlib.ExitStack() as buffers:
                try:
                    request = buffers.enter_context(os.fdopen(os.memfd_create("veritrace-nlp-request"), "w+b"))
                    output = buffers.enter_context(os.fdopen(os.memfd_create("veritrace-nlp-result"), "w+b"))
                except (AttributeError, OSError):
                    return self._refuse_job(ctx, evidence, content, checks, NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE, {})
                req = {"schema": REQUEST_SCHEMA, "limits": lim.as_dict(),
                       "context": {"tenantId": ctx.tenant_id, "principalId": ctx.principal_id, "roles": list(ctx.roles),
                                   "purpose": ctx.purpose, "caseId": ctx.case_id, "grantVersion": ctx.grant_version,
                                   "grantedEvidenceIds": sorted(ctx.granted_evidence_ids)
                                   if ctx.granted_evidence_ids is not None else None,
                                   "allowedClassifications": sorted(ctx.allowed_classifications)},
                       "evidence": dict(evidence), "content": base64.b64encode(bytes(content)).decode("ascii"),
                       "protectedChecks": checks, "jobId": getattr(self._job, "id", None)}
                request.write(json.dumps(req).encode())
                request.seek(0)
                req = None
                o = _spawn(["--run"], lim, work, lim.max_job_seconds, cancel, authorize_child=authorize_child,
                           descriptors=(request.fileno(), output.fileno()))
        finally:
            shutil.rmtree(work, ignore_errors=True)  # cleanup after success, refusal, kill or cancellation
        tel = o.telemetry()
        if o.termination == "KILLED_CANCELLED":
            return self._refuse_job(ctx, evidence, content, checks, CANCELLED_BY_REQUEST, {}, telemetry=tel,
                                    cancelled=True)
        if o.termination in {"NOT_ADMITTED", "START_FAILED"}:
            reason = NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE if o.termination == "NOT_ADMITTED" else NLP_WORKER_FAILED
            return self._refuse_job(ctx, evidence, content, checks, reason, {}, telemetry=tel)
        if o.termination == "KILLED_WALL_CLOCK" or o.signal == signal.SIGXCPU:
            return self._refuse_job(ctx, evidence, content, checks, NLP_PROCESSING_TIME_LIMIT,
                                    {"seconds": int(o.seconds)}, telemetry=tel)
        if o.exit_code == EXIT_MEMORY:
            return self._refuse_job(ctx, evidence, content, checks, NLP_MEMORY_LIMIT, {"peakRssKiB": o.peak_rss_kib},
                                    telemetry=tel)
        if o.exit_code == EXIT_OUTPUT or o.signal == signal.SIGXFSZ or (o.exit_code == EXIT_OK and o.output is None):
            return self._refuse_job(ctx, evidence, content, checks, NLP_OUTPUT_LIMIT, {}, telemetry=tel)
        if o.exit_code != EXIT_OK:
            return self._refuse_job(ctx, evidence, content, checks, NLP_WORKER_FAILED, {}, telemetry=tel)
        return self._accept(ctx, evidence, content, checks, o, tel)

    def _accept(self, ctx, evidence, content, checks, o: WorkerOutcome, tel: dict) -> dict:
        try:
            doc = json.loads(o.output)
            result, events = doc["result"], doc["audit"]
            ref = {"evidenceId": str(evidence["evidenceId"]), "evidenceVersion": str(evidence["evidenceVersion"]),
                   "tenantId": ctx.tenant_id, "sha256": evidence.get("sha256")}
            ready = result["jobState"] == "RESULT_READY"
            text = bytes(content).decode("utf-8") if ready else None
            sources = {(ref["evidenceId"], ref["evidenceVersion"]): text} if ready else None
            consistent = (result["discipline"] == "NLP"
                          and result["tenantId"] == ctx.tenant_id and result["requestedBy"] == ctx.principal_id
                          and result["inputRefs"] == [ref]
                          and (not ready or hashlib.sha256(content).hexdigest() == ref["sha256"])
                          and validate_result(result, sources=sources) == [] and len(events) == 1
                          and events[0]["tenantId"] == ctx.tenant_id
                          and events[0]["principalId"] == ctx.principal_id
                          and events[0]["action"] == "ai.nlp.extract"
                          and events[0]["outcome"] == result["jobState"]
                          and events[0]["detail"]["jobId"] == result["jobId"]
                          and events[0]["detail"]["resultDigest"] == result["resultDigest"])
        except Exception:  # noqa: BLE001 - malformed worker output
            consistent = False
        if not consistent:
            return self._refuse_job(ctx, evidence, content, checks, NLP_WORKER_FAILED, {}, telemetry=tel)
        e = events[0]
        self.audit.emit(tenant_id=e["tenantId"], principal_id=e["principalId"], action=e["action"],
                        outcome=e["outcome"], detail=sanitize(e["detail"]))
        result["timing"] = dict(result.get("timing") or {}, worker=tel)
        return result
