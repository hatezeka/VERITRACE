"""System-under-test adapters.

Only adapters that can be genuinely exercised here are executable:

* ``SubprocessCallableAdapter`` runs a Python callable in an isolated child process with a
  wall-clock timeout and resource limits. It is used for D01's harness reference SUTs, for
  deliberately faulty SUTs, and for published reference engines extracted read-only from a
  pinned commit (Package C).
* ``CommandAdapter`` runs an offline executable that reads cases as JSON on stdin.

Product targets (backend API, integrated application, browser verifier, genuine Registry,
genuine BCBCTI, local LLM inference) are represented by ``UnavailableAdapter`` and always
report BLOCKED or NOT_EXECUTED with a reason and prerequisites. They never return results.
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import repo
from .vocab import Availability, TargetKind

SRC_DIR = Path(__file__).resolve().parents[1]
PROJECT_DIR = SRC_DIR.parent
DEFAULT_CACHE = PROJECT_DIR / "runs" / "scratch"


@dataclass(frozen=True)
class Limits:
    timeout_s: float = 60.0
    memory_mb: int = 1024
    cpu_s: int = 120

    def to_json(self) -> dict:
        return {"timeoutS": self.timeout_s, "memoryMb": self.memory_mb, "cpuS": self.cpu_s}


@dataclass
class CaseResult:
    case_id: str
    output: Any = None
    error: dict | None = None
    elapsed_ns: int | None = None
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and not self.timed_out

    def to_json(self) -> dict:
        d: dict = {"caseId": self.case_id, "elapsedNs": self.elapsed_ns}
        if self.timed_out:
            d["timedOut"] = True
        if self.error is not None:
            d["error"] = {k: v for k, v in self.error.items() if k != "trace"}
        else:
            d["output"] = self.output
        return d


@dataclass
class ExecutionRecord:
    adapter: str
    kind: TargetKind
    identity: dict
    exit_code: int | None
    timed_out: bool
    wall_s: float
    max_rss_kb: int | None
    results: dict[str, CaseResult] = field(default_factory=dict)
    stderr_tail: str = ""
    fatal: str | None = None

    def summary(self) -> dict:
        return {
            "adapter": self.adapter, "kind": str(self.kind), "identity": self.identity, "exitCode": self.exit_code,
            "timedOut": self.timed_out, "wallSeconds": round(self.wall_s, 6), "maxRssKb": self.max_rss_kb,
            "cases": len(self.results), "caseErrors": sum(1 for r in self.results.values() if r.error),
            "caseTimeouts": sum(1 for r in self.results.values() if r.timed_out), "fatal": self.fatal,
        }


class TargetAdapter:
    name: str
    kind: TargetKind

    def identity(self) -> dict:
        raise NotImplementedError

    def availability(self) -> tuple[Availability, str]:
        raise NotImplementedError

    def execute(self, cases: list[dict], limits: Limits) -> ExecutionRecord:
        raise NotImplementedError


def _preexec(limits: Limits):
    def apply() -> None:  # pragma: no cover - runs in the child
        mem = limits.memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_s, limits.cpu_s + 1))
        os.setsid()

    return apply


def run_worker(argv: list[str], request: dict, case_ids: list[str], limits: Limits, env: dict,
               adapter: str, kind: TargetKind, identity: dict) -> ExecutionRecord:
    start = time.monotonic()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, preexec_fn=_preexec(limits), text=True)
    timed_out = False
    try:
        out, err = proc.communicate(json.dumps(request), timeout=limits.timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, 9)
        except ProcessLookupError:  # pragma: no cover
            pass
        out, err = proc.communicate()
    wall = time.monotonic() - start
    rec = ExecutionRecord(adapter, kind, identity, proc.returncode, timed_out, wall, None, stderr_tail=(err or "")[-2000:])
    for line in (out or "").splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            rec.fatal = rec.fatal or "unparseable worker output"
            continue
        if "fatal" in obj:
            rec.fatal = f"{obj['fatal']}: {obj.get('detail', '')}"
        elif obj.get("done"):
            rec.max_rss_kb = obj.get("maxRssKb")
        elif "caseId" in obj:
            rec.results[obj["caseId"]] = CaseResult(obj["caseId"], obj.get("output"), obj.get("error"), obj.get("elapsedNs"))
    for cid in case_ids:
        if cid not in rec.results:
            # killed by timeout, by a resource limit, or the worker crashed before reaching the case
            reason = "TIMEOUT" if timed_out else ("RESOURCE_LIMIT_OR_CRASH" if proc.returncode else "NOT_RUN")
            rec.results[cid] = CaseResult(cid, error={"type": reason, "message": f"exit={proc.returncode}"},
                                          timed_out=timed_out)
    return rec


class SubprocessCallableAdapter(TargetAdapter):
    def __init__(self, name: str, kind: TargetKind, callable_path: str, *, extra_paths: list[str] | None = None,
                 identity: dict | None = None, availability_check=None):
        self.name = name
        self.kind = kind
        self.callable_path = callable_path
        self.extra_paths = extra_paths or []
        self._identity = identity or {}
        self._availability_check = availability_check

    def identity(self) -> dict:
        return {"callable": self.callable_path, **self._identity}

    def availability(self) -> tuple[Availability, str]:
        if self._availability_check:
            return self._availability_check()
        return Availability.AVAILABLE, "in-repository callable"

    def execute(self, cases: list[dict], limits: Limits) -> ExecutionRecord:
        for case in cases:
            if set(case) - {"caseId", "input"}:
                raise ValueError("adapter cases may only carry caseId and input (sealed-answer boundary)")
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "HOME", "TMPDIR",
                                                           "VERITRACE_REPO_ROOT")}
        env["PYTHONPATH"] = os.pathsep.join([str(SRC_DIR), *self.extra_paths])
        env["PYTHONHASHSEED"] = "0"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        request = {"callable": self.callable_path, "cases": cases}
        return run_worker([sys.executable, "-m", "veritrace_d01.worker"], request,
                          [c["caseId"] for c in cases], limits, env, self.name, self.kind, self.identity())


class CommandAdapter(TargetAdapter):
    """Offline executable target speaking the worker protocol (cases on stdin, JSON lines out)."""

    def __init__(self, name: str, argv: list[str], identity: dict | None = None):
        self.name = name
        self.kind = TargetKind.OFFLINE_EXECUTABLE
        self.argv = argv
        self._identity = identity or {}

    def identity(self) -> dict:
        return {"argv": self.argv, **self._identity}

    def availability(self) -> tuple[Availability, str]:
        if shutil.which(self.argv[0]) or Path(self.argv[0]).is_file():
            return Availability.AVAILABLE, "executable present"
        return Availability.BLOCKED, f"executable {self.argv[0]!r} not present"

    def execute(self, cases: list[dict], limits: Limits) -> ExecutionRecord:
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONHASHSEED": "0"}
        return run_worker(self.argv, {"callable": "", "cases": cases}, [c["caseId"] for c in cases], limits, env,
                          self.name, self.kind, self.identity())


class UnavailableAdapter(TargetAdapter):
    def __init__(self, name: str, kind: TargetKind, availability: Availability, reason: str,
                 prerequisites: list[str]):
        if availability == Availability.AVAILABLE:
            raise ValueError("UnavailableAdapter cannot be AVAILABLE")
        self.name = name
        self.kind = kind
        self._availability = availability
        self.reason = reason
        self.prerequisites = prerequisites

    def identity(self) -> dict:
        return {"implemented": False, "prerequisites": self.prerequisites}

    def availability(self) -> tuple[Availability, str]:
        return self._availability, self.reason

    def execute(self, cases: list[dict], limits: Limits) -> ExecutionRecord:
        raise RuntimeError(f"{self.name} is {self._availability}: {self.reason}")


# ----------------------------------------------------------------------------- Package C
PACKAGE_C_COMMIT = "abc5b7a4b4e5594502e04742524b4d075ae79ffb"
PACKAGE_C_PATH = "prototypes/mathematical-engines"


def extract_published_tree(commit: str, path: str, cache: Path | None = None) -> Path:
    """Extract ``commit:path`` with ``git archive`` into a cache dir (read-only use).

    The published branch is never checked out or modified. Returns the extracted directory.
    """
    cache = Path(os.environ.get("VERITRACE_D01_CACHE", cache or DEFAULT_CACHE))
    dest = cache / f"{commit[:12]}"
    marker = dest / ".extracted"
    if marker.is_file():
        return dest / path
    if not repo.commit_exists(commit):
        raise repo.GitObjectUnavailable(f"commit {commit} not available locally")
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / "tree.tar"
    with open(archive, "wb") as fh:
        subprocess.run(["git", "-C", str(repo.repo_root()), "archive", "--format=tar", commit, path],
                       stdout=fh, check=True, timeout=120)
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    archive.unlink()
    for p in sorted((dest / path).rglob("*"), reverse=True):
        if p.is_file():
            p.chmod(0o444)
    marker.write_text(commit)
    return dest / path


def package_c_tree_id() -> str | None:
    return repo.remote_ref(f"{PACKAGE_C_COMMIT}:{PACKAGE_C_PATH}")


def package_c_adapter(name: str, callable_path: str) -> SubprocessCallableAdapter:
    def check() -> tuple[Availability, str]:
        if not repo.commit_exists(PACKAGE_C_COMMIT):
            return Availability.BLOCKED, f"Package C commit {PACKAGE_C_COMMIT} not fetched (read-only fetch required)"
        try:
            import cryptography  # noqa: F401, PLC0415
        except ImportError:
            return Availability.BLOCKED, "pinned 'cryptography' not installed in the harness environment"
        return Availability.AVAILABLE, "pinned published commit present; extracted read-only via git archive"

    paths: list[str] = []
    if repo.commit_exists(PACKAGE_C_COMMIT):
        root = extract_published_tree(PACKAGE_C_COMMIT, PACKAGE_C_PATH)
        paths = [str(root / "src"), str(root / "c02" / "src"), str(root / "c03" / "src")]
    return SubprocessCallableAdapter(
        name, TargetKind.PYTHON_REFERENCE_ENGINE, callable_path, extra_paths=paths,
        identity={"package": "C", "branch": "research/veritrace-mathematics", "commit": PACKAGE_C_COMMIT,
                  "path": PACKAGE_C_PATH, "treeId": package_c_tree_id() if paths else None},
        availability_check=check)


# ----------------------------------------------------------------------------- product targets
def product_targets(experiment_id: str) -> list[UnavailableAdapter]:
    """Targets that a formal P36 run requires and that do not exist in an approved, reachable form here."""
    common = [
        UnavailableAdapter("integrated-veritrace-application", TargetKind.INTEGRATED_APPLICATION, Availability.BLOCKED,
                           "No integrated VERITRACE application exists on an approved branch; Package A has no backend.",
                           ["P09+ product implementation of the relevant modules", "approved deployment",
                            "explicit P36 authorization"]),
        UnavailableAdapter("approved-backend-api", TargetKind.BACKEND_API, Availability.BLOCKED,
                           "No approved backend API contract or deployment is available.",
                           ["approved internal interface version", "reachable authorized test deployment"]),
    ]
    extra: list[UnavailableAdapter] = []
    if experiment_id in ("EXP-01", "EXP-02", "EXP-03", "EXP-04"):
        extra.append(UnavailableAdapter(
            "package-a-browser-verifier", TargetKind.BROWSER_VERIFIER, Availability.NOT_EXECUTED,
            "Browser verifier exists in Package A (25e2f4c) but running it requires a Node toolchain install and "
            "frontend dependency download that D01 did not authorize; its published runs remain historical evidence.",
            ["authorized Node toolchain and locked frontend dependencies", "headless browser driver",
             "adapter mapping A04 package JSON to D01 cases"]))
    if experiment_id in ("EXP-02", "EXP-06", "EXP-12"):
        extra.append(UnavailableAdapter(
            "genuine-compellio-registry", TargetKind.EXTERNAL_REGISTRY, Availability.BLOCKED,
            "The genuine Registry runs only in the developer's Windows laboratory, which D01 must not contact; "
            "no writes to a real Registry or chain are authorized.",
            ["approved genuine Registry environment reachable from the evaluator", "explicit write authorization",
             "resolved checksum representation decision", "exact-image confirmation"]))
    if experiment_id in ("EXP-09",):
        extra.append(UnavailableAdapter(
            "genuine-bcbcti", TargetKind.EXTERNAL_BCBCTI, Availability.BLOCKED,
            "Genuine BCBCTI runs only in the developer laboratory; P04.02.02 defects remain open.",
            ["approved BCBCTI environment", "disposition of P04.02.02 defects", "explicit authorization"]))
    if experiment_id in ("EXP-10", "EXP-11"):
        extra.append(UnavailableAdapter(
            "published-model-inference", TargetKind.LOCAL_MODEL, Availability.NOT_EXECUTED,
            "Published B01/B02/B03 model weights and corpora are not in the repository and D01 may not download "
            "models or rights-unresolved data; previously opened holdouts may not be reused.",
            ["fresh independently sealed holdout", "approved model artifact intake", "evaluator environment"]))
    return common + extra
