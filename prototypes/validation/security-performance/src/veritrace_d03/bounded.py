"""Bounded execution of fixture targets in a separate process.

Limits applied: address space (RLIMIT_AS), CPU seconds (RLIMIT_CPU), file size
(RLIMIT_FSIZE), open files (RLIMIT_NOFILE), wall-clock timeout, stdout cap,
scrubbed environment, private temporary working directory, new session.

This is NOT a hostile-code sandbox. It only runs fixture code from this
repository. Untrusted executables require an OS-level sandbox (VM/container),
which is outside D03.
"""
from __future__ import annotations

import json
import os
import resource
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .vocab import ExecStatus

SRC_DIR = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Limits:
    address_space_mib: int = 1024
    cpu_seconds: int = 30
    wall_seconds: float = 60.0
    file_size_mib: int = 64
    open_files: int = 256
    max_output_bytes: int = 32 * 1024 * 1024
    max_input_bytes: int = 32 * 1024 * 1024

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ExecResult:
    status: ExecStatus
    payload: object | None
    wall_seconds: float
    returncode: int | None
    stderr_tail: str = ""
    signal_name: str | None = None
    limits: dict = field(default_factory=dict)


def _preexec(limits: Limits):
    def apply():
        os.setsid()
        mib = 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limits.address_space_mib * mib,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_size_mib * mib,) * 2)
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files,) * 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


BOOTSTRAP = (
    "import sys; sys.path.insert(0, {src!r}); "
    "from veritrace_d03.worker import main; main()"
)


def run_bounded(request: dict, limits: Limits, workdir: Path | None = None,
                extra_env: dict | None = None) -> ExecResult:
    """Run one worker request. ``request`` must be JSON serialisable."""
    data = json.dumps(request).encode("utf-8")
    if len(data) > limits.max_input_bytes:
        return ExecResult(ExecStatus.PROTOCOL_ERROR, {"error": "input exceeds max_input_bytes"},
                          0.0, None, limits=limits.as_dict())
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONHASHSEED": "0",
           "PYTHONDONTWRITEBYTECODE": "1"}
    if extra_env:
        env.update(extra_env)
    own_tmp = None
    if workdir is None:
        own_tmp = tempfile.TemporaryDirectory(prefix="d03-worker-")
        workdir = Path(own_tmp.name)
    cmd = [sys.executable, "-I", "-c", BOOTSTRAP.format(src=str(SRC_DIR))]
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=str(workdir), env=env,
                            preexec_fn=_preexec(limits), close_fds=True)
    try:
        out, err = proc.communicate(data, timeout=limits.wall_seconds)
        timed_out = False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        timed_out = True
    wall = time.perf_counter() - t0
    if own_tmp is not None:
        own_tmp.cleanup()
    rc = proc.returncode
    sig = signal.Signals(-rc).name if rc is not None and rc < 0 else None
    tail = err[-2000:].decode("utf-8", "replace")
    base = dict(wall_seconds=wall, returncode=rc, stderr_tail=tail, signal_name=sig,
                limits=limits.as_dict())
    if timed_out:
        return ExecResult(ExecStatus.TIMEOUT, None, **base)
    if len(out) > limits.max_output_bytes:
        return ExecResult(ExecStatus.OUTPUT_LIMIT, None, **base)
    # Python ignores SIGXFSZ, so RLIMIT_FSIZE surfaces as OSError EFBIG ("File too large").
    if sig in ("SIGXCPU", "SIGXFSZ") or "MemoryError" in tail or "File too large" in tail:
        return ExecResult(ExecStatus.RESOURCE_LIMIT, None, **base)
    if rc != 0:
        return ExecResult(ExecStatus.CRASHED, None, **base)
    try:
        payload = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ExecResult(ExecStatus.PROTOCOL_ERROR, None, **base)
    return ExecResult(ExecStatus.COMPLETED, payload, **base)
