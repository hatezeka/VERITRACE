"""Target adapters (evaluator side).

Every adapter exposes the same interface (see D02_TARGET_ADAPTER_CONTRACT.md):
``open() -> Availability``, ``begin_case(meta)``, ``request(req, deadline_s, dep_handler) -> Observation``,
``restart()``, ``close()``, and ``describe()``.

Implemented and executed here:
- ``SubprocessTargetAdapter``: controlled fixture targets and the Package C reference engines,
  each in a separate bounded worker process.
- ``ExternalCommandAdapter``: an approved local executable speaking the same line protocol. Only
  executed against the harness's own fixture command; arbitrary third-party programs are refused
  unless the operator passes an explicit authorization flag (never done in this environment).
- ``UnavailableTargetAdapter``: integrated product, local API, genuine Registry and genuine
  BCBCTI. They are not configured or authorized here and always report TARGET_UNAVAILABLE.
"""
from __future__ import annotations

import json
import os
import resource
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .digests import digest_of
from .vocab import TargetKind

SRC_DIR = str(Path(__file__).resolve().parent.parent)


@dataclass
class Limits:
    request_timeout_s: float = 5.0
    startup_timeout_s: float = 20.0
    max_response_bytes: int = 1024 * 1024
    address_space_bytes: int = 1024 * 1024 * 1024
    cpu_seconds: int = 120
    file_size_bytes: int = 32 * 1024 * 1024
    open_files: int = 64
    scenario_timeout_s: float = 900.0  # wall-clock bound per scenario run; later cases become NOT_EXECUTED
    max_cases_per_scenario: int = 2000  # generation bound; a larger inventory is refused as INVALID_EVALUATION

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class TargetSpec:
    target_id: str
    kind: TargetKind
    module: str = ""
    cls: str = ""
    description: str = ""
    fault: str | None = None  # name of the deliberately incorrect behaviour (controlled fault targets)
    extra_path: str | None = None
    commit: str | None = None  # source identity of the target, when known
    argv: list[str] | None = None  # for ExternalCommandAdapter
    unavailable_reason: str | None = None

    def describe(self) -> dict:
        return {k: (v.value if isinstance(v, TargetKind) else v) for k, v in self.__dict__.items()
                if v is not None and k not in ("argv",)}


@dataclass
class Observation:
    status: str  # OK | TIMEOUT | TARGET_ERROR | RESOURCE_LIMIT | PROTOCOL_VIOLATION | UNAVAILABLE | LEAK_BLOCKED
    response: dict | None = None
    error: str | None = None
    duration_ms: float = 0.0
    dep_calls: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {"status": self.status, "response": self.response, "error": self.error,
             "outputDigest": digest_of(self.response) if self.response is not None else None,
             "depCalls": len(self.dep_calls)}
        return d


def _preexec(limits: Limits):
    def apply():  # pragma: no cover - runs in child
        os.setsid()
        resource.setrlimit(resource.RLIMIT_AS, (limits.address_space_bytes, limits.address_space_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_size_bytes, limits.file_size_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


class SubprocessTargetAdapter:
    def __init__(self, spec: TargetSpec, limits: Limits | None = None, *, no_network: bool = True):
        self.spec = spec
        self.limits = limits or Limits()
        self.no_network = no_network
        self.proc: subprocess.Popen | None = None
        self._buf = b""
        self._workdir: str | None = None
        self.restarts = 0
        self.peak_rss_kb = 0

    def describe(self) -> dict:
        return {**self.spec.describe(), "adapter": type(self).__name__, "limits": self.limits.to_dict(),
                "networkDisabledInWorker": self.no_network}

    def _argv(self) -> list[str]:
        boot = f"import sys; sys.path.insert(0, {SRC_DIR!r}); from veritrace_d02.worker import main; raise SystemExit(main())"
        argv = [sys.executable, "-I", "-c", boot, "--target", f"{self.spec.module}:{self.spec.cls}"]
        if self.spec.extra_path:
            argv += ["--extra-path", self.spec.extra_path]
        if self.no_network:
            argv.append("--no-network")
        return argv

    def open(self) -> str:
        self._workdir = tempfile.mkdtemp(prefix="d02w-")
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"}
        self._stderr = open(os.path.join(self._workdir, "stderr.log"), "wb")  # noqa: SIM115
        self.proc = subprocess.Popen(self._argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr,
                                     cwd=self._workdir, env=env, preexec_fn=_preexec(self.limits), close_fds=True)
        self._buf = b""
        msg = self._read_msg(time.monotonic() + self.limits.startup_timeout_s)
        if not msg or msg.get("type") != "ready":
            self._kill()
            return "UNAVAILABLE"
        return "AVAILABLE"

    def _write(self, msg: dict) -> bool:
        try:
            self.proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def _read_msg(self, deadline: float) -> dict | None:
        """Return next message, or a synthetic {'type': '_timeout'|'_eof'|'_oversize'|'_garbled'}."""
        fd = self.proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while b"\n" not in self._buf:
                if len(self._buf) > self.limits.max_response_bytes:
                    return {"type": "_oversize"}
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {"type": "_timeout"}
                if not sel.select(remaining):
                    continue
                chunk = os.read(fd, 65536)
                if not chunk:
                    return {"type": "_eof"}
                self._buf += chunk
        finally:
            sel.close()
        line, self._buf = self._buf.split(b"\n", 1)
        if len(line) > self.limits.max_response_bytes:
            return {"type": "_oversize"}
        try:
            msg = json.loads(line)
            return msg if isinstance(msg, dict) else {"type": "_garbled"}
        except ValueError:
            return {"type": "_garbled"}

    def _sample_rss(self) -> None:
        try:
            with open(f"/proc/{self.proc.pid}/status", encoding="ascii") as fh:
                for ln in fh:
                    if ln.startswith("VmHWM:"):
                        self.peak_rss_kb = max(self.peak_rss_kb, int(ln.split()[1]))
        except (OSError, ValueError, AttributeError):
            pass

    def _kill(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                self.proc.kill()
        if self.proc:
            self.proc.wait(timeout=10)
            for s in (self.proc.stdin, self.proc.stdout):
                try:
                    s.close()
                except OSError:
                    pass

    def _ensure_running(self) -> bool:
        if self.proc is None or self.proc.poll() is not None:
            self._kill()
            return self._respawn() == "AVAILABLE"
        return True

    def _respawn(self) -> str:
        self._kill()
        self._cleanup_workdir()
        return self.open()

    def restart(self) -> str:
        """Controlled stop (SIGKILL of the worker) followed by a fresh worker process."""
        self.restarts += 1
        return self._respawn()

    def begin_case(self, meta: dict) -> Observation:
        if not self._ensure_running():
            return Observation("TARGET_ERROR", error="worker could not start")
        if not self._write({"type": "begin_case", "meta": meta}):
            return Observation("TARGET_ERROR", error="worker pipe closed")
        msg = self._read_msg(time.monotonic() + self.limits.startup_timeout_s)
        if msg.get("type") == "ack":
            return Observation("OK")
        self._kill()
        return Observation("TARGET_ERROR", error=msg.get("exception") or msg.get("type"))

    def request(self, req: dict, dep_handler: Callable[[str, str, dict], dict] | None = None,
                timeout_s: float | None = None) -> Observation:
        if not self._ensure_running():
            return Observation("TARGET_ERROR", error="worker could not start")
        t0 = time.monotonic()
        deadline = t0 + (timeout_s or self.limits.request_timeout_s)
        dep_calls: list[dict] = []
        if not self._write({"type": "request", "request": req}):
            return Observation("TARGET_ERROR", error="worker pipe closed")
        while True:
            msg = self._read_msg(deadline)
            kind = msg.get("type")
            dur = (time.monotonic() - t0) * 1000.0
            if kind == "dep_call":
                call = {"service": msg.get("service"), "op": msg.get("op"), "payload": msg.get("payload")}
                dep_calls.append(call)
                result = dep_handler(call["service"], call["op"], call["payload"] or {}) if dep_handler else \
                    {"error": "NO_DEPENDENCY_CONFIGURED"}
                if not self._write({"type": "dep_result", "result": result}):
                    return Observation("TARGET_ERROR", error="worker pipe closed", duration_ms=dur, dep_calls=dep_calls)
                continue
            self._sample_rss()
            if kind == "response":
                return Observation("OK", response=msg.get("response"), duration_ms=dur, dep_calls=dep_calls)
            if kind == "error":
                status = "RESOURCE_LIMIT" if msg.get("errorClass") == "RESOURCE_LIMIT" else "TARGET_ERROR"
                return Observation(status, error=msg.get("exception"), duration_ms=dur, dep_calls=dep_calls)
            if kind == "_timeout":
                self._kill()
                return Observation("TIMEOUT", error="deadline exceeded", duration_ms=dur, dep_calls=dep_calls)
            if kind == "_oversize":
                self._kill()
                return Observation("RESOURCE_LIMIT", error="response exceeds bound", duration_ms=dur, dep_calls=dep_calls)
            if kind == "_eof":
                rc = self.proc.wait(timeout=10)
                status = "RESOURCE_LIMIT" if rc in (-signal.SIGXCPU, -signal.SIGKILL, -signal.SIGSEGV) else "TARGET_ERROR"
                self._kill()
                return Observation(status, error=f"worker exited rc={rc}", duration_ms=dur, dep_calls=dep_calls)
            self._kill()
            return Observation("PROTOCOL_VIOLATION", error=str(kind), duration_ms=dur, dep_calls=dep_calls)

    def _cleanup_workdir(self) -> None:
        try:
            self._stderr.close()
        except (AttributeError, OSError):
            pass
        if self._workdir:
            shutil.rmtree(self._workdir, ignore_errors=True)
            self._workdir = None

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            self._write({"type": "shutdown"})
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._kill()
        self._cleanup_workdir()


class ExternalCommandAdapter(SubprocessTargetAdapter):
    """Approved local executable speaking the D02 line protocol. ``authorized`` must be set by the
    operator for anything other than the harness's own fixture command."""

    def __init__(self, spec: TargetSpec, limits: Limits | None = None, *, authorized: bool = False,
                 harness_owned: bool = False):
        super().__init__(spec, limits, no_network=False)
        if not spec.argv:
            raise ValueError("external command target requires argv")
        if not (authorized or harness_owned):
            raise PermissionError("external command not authorized; D02 does not execute untrusted programs")
        self.harness_owned = harness_owned

    def _argv(self) -> list[str]:
        return list(self.spec.argv)


class UnavailableTargetAdapter:
    """A product or genuine external target that is not available or not authorized here."""

    def __init__(self, spec: TargetSpec):
        self.spec = spec

    def describe(self) -> dict:
        return {**self.spec.describe(), "adapter": type(self).__name__}

    def open(self) -> str:
        return "UNAVAILABLE"

    def begin_case(self, meta: dict) -> Observation:
        return Observation("UNAVAILABLE", error=self.spec.unavailable_reason)

    def request(self, req: dict, dep_handler=None, timeout_s=None) -> Observation:  # noqa: ARG002
        return Observation("UNAVAILABLE", error=self.spec.unavailable_reason)

    def restart(self) -> str:
        return "UNAVAILABLE"

    def close(self) -> None:
        return None


PRODUCT_TARGETS = [
    TargetSpec("veritrace-integrated-deployment", TargetKind.INTEGRATED_DEPLOYMENT,
               unavailable_reason="No integrated VERITRACE product candidate exists (P09+ not implemented)."),
    TargetSpec("veritrace-approved-local-api", TargetKind.LOCAL_API,
               unavailable_reason="No approved backend API contract or deployment exists; IF-* wire schemas refined in P09/P10."),
    TargetSpec("genuine-compellio-registry", TargetKind.GENUINE_REGISTRY,
               unavailable_reason="Genuine Registry not reachable or authorized from this cloud environment."),
    TargetSpec("genuine-bcbcti", TargetKind.GENUINE_BCBCTI,
               unavailable_reason="Genuine BCBCTI not reachable or authorized from this cloud environment."),
]


def make_adapter(spec: TargetSpec, limits: Limits | None = None):
    if spec.kind in (TargetKind.INTEGRATED_DEPLOYMENT, TargetKind.LOCAL_API, TargetKind.GENUINE_REGISTRY,
                     TargetKind.GENUINE_BCBCTI) or spec.unavailable_reason:
        return UnavailableTargetAdapter(spec)
    if spec.kind is TargetKind.EXTERNAL_COMMAND:
        harness_owned = any("veritrace_d02.worker" in a for a in (spec.argv or []))
        return ExternalCommandAdapter(spec, limits, harness_owned=harness_owned)
    return SubprocessTargetAdapter(spec, limits)
