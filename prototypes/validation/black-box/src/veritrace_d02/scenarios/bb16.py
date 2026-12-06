"""BB-16 Independent Clean Installation (fixture projects; product deployment unavailable).

Custom execution: each target is an installable fixture project materialised by a separate
process. The evaluator verifies source identity and lock integrity, creates a clean virtual
environment, installs only the declared files, and observes configuration validation, startup,
readiness, health, a functional probe with evaluator-generated data (including its file side
effect) and shutdown. All observations are external (exit codes, stdout events, files)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import time

from ..adapters import SRC_DIR, Limits, _preexec
from ..digests import digest_of
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp

PIN = re.compile(r"^[A-Za-z0-9_.\-\[\]]+==[^\s\\]+(\s+--hash=sha256:[0-9a-f]{64})+\s*$")
START_TIMEOUT_S = 10.0
STOP_TIMEOUT_S = 5.0


def tree_digest(root: str, files: list[str]) -> str:
    h = hashlib.sha256()
    for f in sorted(files):
        with open(os.path.join(root, f), "rb") as fh:
            h.update(f.encode() + b"\0" + fh.read() + b"\0")
    return h.hexdigest()


def lock_problems(text: str) -> list[str]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not PIN.match(s):
            out.append(f"line {i}: requirement not exactly pinned with --hash=sha256")
    return out


class App:
    """Evaluator-side process driver for an installed fixture app (JSON lines over stdio)."""

    def __init__(self, python, app_dir, cfg_path, limits):
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
        self.p = subprocess.Popen([python, "-I", os.path.join(app_dir, "app.py"), "--config", cfg_path],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=app_dir,
                                  env=env, preexec_fn=_preexec(limits), close_fds=True)
        self.buf = b""

    def read_event(self, timeout):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.p.stdout], [], [], left)
            if not r:
                return None
            chunk = os.read(self.p.stdout.fileno(), 65536)
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            return json.loads(line)
        except ValueError:
            return {"event": "_garbled"}

    def send(self, obj):
        try:
            self.p.stdin.write((json.dumps(obj) + "\n").encode())
            self.p.stdin.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    def wait_exit(self, timeout):
        try:
            return self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def kill(self):
        if self.p.poll() is None:
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                self.p.kill()
            self.p.wait(timeout=10)

    def stderr_tail(self):
        try:
            self.p.stderr.close()
        except OSError:
            pass
        return None

    def group_alive(self):
        try:
            os.killpg(self.p.pid, 0)
            return True
        except (ProcessLookupError, PermissionError):
            return False


def _stderr_class(proc):
    try:
        data = proc.stderr.read() if proc.poll() is not None else b""
    except (OSError, ValueError):
        data = b""
    m = re.findall(rb"^(\w+(?:Error|Exception)):", data, re.M)
    return m[-1].decode() if m else None


class BB16(Scenario):
    ID = "BB-16"
    TARGET_MODULE = "veritrace_d02.targets.bb16"
    CUSTOM_EXECUTION = True
    FAULTS = [
        FaultDef("TamperedSource", "source-modified-after-record", "Installed source differs from the recorded identity."),
        FaultDef("UnhashedLock", "lock-not-hash-pinned", "Dependency lock contains a requirement without a hash."),
        FaultDef("UndeclaredDependency", "undeclared-dependency", "Works only with a developer-checkout module not declared."),
        FaultDef("ConcealedStartupFailure", "concealed-startup-failure", "Storage failure hidden; health and probe report success."),
        FaultDef("MissingConfigDefaulted", "missing-config-not-detected", "Missing required configuration silently defaulted."),
        FaultDef("ShutdownIgnored", "shutdown-not-honoured", "Acknowledges shutdown but keeps running."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE installation descriptor (project.json) + stdio lifecycle protocol. Not the product "
                           "deployment interface (P10/P34 unapproved; Docker deliberately not used).",
        "operations": {
            "source-identity": {"out": ["declaredTreeSha256 equals evaluator-computed digest of installFiles"]},
            "lock-integrity": {"out": ["lockSha256 matches", "every requirement exactly pinned with --hash=sha256"]},
            "runtime-compatibility": {"out": ["requiresPython satisfied by the clean environment interpreter"]},
            "missing-config": {"out": ["non-zero exit and config_error naming the missing key; never ready"]},
            "startup-health-probe": {"out": ["ready within bound", "instanceId echoed", "health OK with components",
                                             "probe digest correct", "probe side effect present in storageDir"]},
            "shutdown": {"out": ["exit code 0 within bound", "process group gone"]},
        },
        "observable": "Clean install from declared artifacts only; failures visible, never concealed.",
    }
    FORMAL_PREREQUISITES = [
        "Approved isolated deployment interface and container/runtime artifacts (P10, P34; M24)",
        "Genuine Registry and BCBCTI services or approved sandboxes for health of external dependencies",
        "Independent evaluator with scoped credentials distinct from the implementation owner",
    ]
    SCOPE_LIMITS = ["Docker is not installed or manipulated; virtual environments are created under a temporary directory only.",
                    "The framework's own clean install is validated separately (tools/clean_install_check.py)."]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            inst = gen.ident("inst")
            data = gen.blob(gen.randint(64, 2048))
            missing = gen.choice(["instanceId", "storageDir", "logLevel"])
            for cat, payload, ref in (
                ("source-identity", {}, {}),
                ("lock-integrity", {}, {}),
                ("runtime-compatibility", {}, {}),
                ("missing-config", {"omit": missing}, {"missing": missing}),
                ("startup-health-probe", {"instanceId": inst, "probeDataB64": base64.b64encode(data).decode()},
                 {"instanceId": inst, "sha256": hashlib.sha256(data).hexdigest()}),
                ("shutdown", {"instanceId": inst}, {"instanceId": inst}),
            ):
                cases.append(self.make_case(gen, [Step("request", cat, payload)], {"category": cat, **ref}))
        return cases

    def oracle_selfcheck(self):
        return [{"name": "pin-regex-accepts-hashed", "ok": bool(PIN.match("a==1 --hash=sha256:" + "0" * 64))},
                {"name": "pin-regex-rejects-unhashed", "ok": not PIN.match("a==1")},
                {"name": "pin-regex-rejects-range", "ok": not PIN.match("a>=1 --hash=sha256:" + "0" * 64)}]

    # ---- custom execution -------------------------------------------------------------------------
    def custom_run(self, spec, cases, limits: Limits, scratch, ctx):  # noqa: ARG002
        t0 = time.monotonic()
        root = os.path.join(scratch, "bb16-" + hashlib.sha256(spec.target_id.encode()).hexdigest()[:10])
        proj, venv = os.path.join(root, "project"), os.path.join(root, "venv")
        boot = (f"import sys, runpy; sys.path.insert(0, {SRC_DIR!r}); sys.argv=['bb16','materialize',{spec.cls!r},{proj!r}]; "
                f"runpy.run_module({self.TARGET_MODULE!r}, run_name='__main__')")
        mat = subprocess.run([sys.executable, "-I", "-c", boot], capture_output=True, timeout=60, check=False,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        available = mat.returncode == 0 and os.path.isfile(os.path.join(proj, "project.json"))
        runs = []
        if available:
            desc = json.load(open(os.path.join(proj, "project.json"), encoding="utf-8"))
            install = self._install(desc, proj, venv)
            for cdef in cases:
                o = self._run_case(cdef, desc, proj, venv, install, limits, root)
                obs = [{"kind": "request", "step": 0, "op": cdef.case.steps[0].op, "status": "OK", "response": o,
                        "outputDigest": digest_of(o)}]
                runs.append((cdef, obs, {"install": {k: v for k, v in install.items() if k != "python"}}))
        shutil.rmtree(root, ignore_errors=True)
        return {"spec": spec, "adapter": {"adapter": "CleanInstallDriver", "venv": "python -m venv --without-pip (temporary)"},
                "available": available, "runs": runs, "durationS": round(time.monotonic() - t0, 3), "peakRssKb": None,
                "restarts": 0}

    @staticmethod
    def _install(desc, proj, venv):
        r = subprocess.run([sys.executable, "-m", "venv", "--without-pip", venv], capture_output=True, timeout=120, check=False)
        py = os.path.join(venv, "bin", "python")
        if r.returncode != 0 or not os.path.exists(py):
            return {"venvCreated": False, "installed": []}
        app_dir = os.path.join(venv, "app")
        os.makedirs(app_dir)
        installed = []
        for f in desc.get("installFiles", []):
            if "/" in f or f.startswith("."):
                continue
            shutil.copy2(os.path.join(proj, f), os.path.join(app_dir, f))
            installed.append(f)
        return {"venvCreated": True, "installed": installed, "python": py, "appDir": app_dir,
                "systemSitePackages": False}

    def _run_case(self, cdef, desc, proj, venv, install, limits, root):  # noqa: ARG002, PLR0911
        op, p = cdef.case.steps[0].op, cdef.case.steps[0].payload
        if op == "source-identity":
            return {"declaredMatches": tree_digest(proj, desc["installFiles"]) == desc["declaredTreeSha256"]}
        if op == "lock-integrity":
            text = open(os.path.join(proj, desc["lock"]), encoding="utf-8").read()
            return {"lockDigestMatches": hashlib.sha256(text.encode()).hexdigest() == desc["lockSha256"],
                    "lockProblems": lock_problems(text)}
        if not install.get("venvCreated"):
            return {"installError": "clean environment could not be created"}
        if op == "runtime-compatibility":
            v = subprocess.run([install["python"], "-I", "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                               capture_output=True, text=True, timeout=30, check=False).stdout.strip()
            req = desc.get("requiresPython", "")
            m = re.fullmatch(r">=(\d+)\.(\d+)", req)
            ok = bool(m) and tuple(map(int, v.split("."))) >= (int(m.group(1)), int(m.group(2)))
            return {"requiresPython": req, "satisfied": ok}
        workdir = os.path.join(root, "run-" + cdef.case.token[:8])
        storage = os.path.join(workdir, "storage")
        os.makedirs(storage, exist_ok=True)
        cfg = {"instanceId": p.get("instanceId") or "inst-config-check", "storageDir": storage, "logLevel": "INFO"}
        if op == "missing-config":
            cfg.pop(p["omit"])
        cfg_path = os.path.join(workdir, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        app = App(install["python"], install["appDir"], cfg_path, limits)
        try:
            first = app.read_event(START_TIMEOUT_S)
            if op == "missing-config":
                code = app.wait_exit(STOP_TIMEOUT_S)
                return {"firstEvent": (first or {}).get("event"), "missing": (first or {}).get("missing"),
                        "exitedNonZero": code is not None and code != 0}
            if not first or first.get("event") != "ready":
                code = app.wait_exit(STOP_TIMEOUT_S)
                return {"ready": False, "firstEvent": (first or {}).get("event"), "exitCode": code,
                        "stderrClass": _stderr_class(app.p)}
            out = {"ready": True, "instanceId": first.get("instanceId")}
            if op == "startup-health-probe":
                app.send({"cmd": "health"})
                hl = app.read_event(limits.request_timeout_s) or {}
                app.send({"cmd": "probe", "dataB64": p["probeDataB64"]})
                pr = app.read_event(limits.request_timeout_s) or {}
                stored = os.path.join(storage, "store", str(pr.get("sha256")))
                side = os.path.isfile(stored) and hashlib.sha256(open(stored, "rb").read()).hexdigest() == pr.get("sha256")
                out.update({"health": hl.get("status"), "components": hl.get("components"), "probeSha256": pr.get("sha256"),
                            "probeStoredClaim": pr.get("stored"), "sideEffectObserved": side})
            app.send({"cmd": "shutdown"})
            ack = app.read_event(limits.request_timeout_s) or {}
            code = app.wait_exit(STOP_TIMEOUT_S)
            out.update({"shutdownAck": ack.get("event"), "exitCode": code})
            if code is None:
                app.kill()
            out["processGroupGone"] = not app.group_alive()
            return out
        finally:
            app.kill()

    def metamorphic(self, cases, correct_obs):
        # MR: installation observations that do not depend on the evaluator inputs (identity, lock, runtime) are
        # identical across independently generated variants; input-dependent probe digests differ when inputs differ.
        groups: dict[str, set] = {}
        probes = []
        for c in cases:
            r = (correct_obs.get(c.case.token) or [{}])[0].get("response") or {}
            cat = c.reference["category"]
            if cat in ("source-identity", "lock-integrity", "runtime-compatibility"):
                groups.setdefault(cat, set()).add(json.dumps(r, sort_keys=True))
            if cat == "startup-health-probe":
                probes.append((c.reference["sha256"], r.get("probeSha256")))
        stable = all(len(v) == 1 for v in groups.values())
        sensitive = len({p for _, p in probes}) == len({e for e, _ in probes})
        return [{"name": "input-independent-observations-stable", "ok": stable and bool(groups), "n": sum(map(len, groups.values()))},
                {"name": "probe-output-sensitive-to-input", "ok": sensitive and bool(probes), "n": len(probes)}]

    def check(self, case, ref, obs, extra):
        r = resp(obs, 0)
        reasons = []
        cat = ref["category"]
        if "installError" in r:
            return [r["installError"]]
        if cat == "source-identity":
            expect_eq(reasons, "declared source identity", r.get("declaredMatches"), True)
        elif cat == "lock-integrity":
            expect_eq(reasons, "lock digest", r.get("lockDigestMatches"), True)
            expect_eq(reasons, "lock problems", r.get("lockProblems"), [])
        elif cat == "runtime-compatibility":
            expect_eq(reasons, "requiresPython satisfied", r.get("satisfied"), True)
        elif cat == "missing-config":
            expect_eq(reasons, "first event", r.get("firstEvent"), "config_error")
            if ref["missing"] not in (r.get("missing") or []):
                reasons.append(f"missing key {ref['missing']!r} not reported")
            expect_eq(reasons, "exited non-zero", r.get("exitedNonZero"), True)
        else:
            expect_eq(reasons, "ready", r.get("ready"), True)
            if not r.get("ready"):
                reasons.append(f"startup failed: {r.get('stderrClass') or r.get('firstEvent')}")
                return reasons
            expect_eq(reasons, "instanceId", r.get("instanceId"), ref["instanceId"])
            if cat == "startup-health-probe":
                expect_eq(reasons, "health", r.get("health"), "OK")
                expect_eq(reasons, "probe sha256", r.get("probeSha256"), ref["sha256"])
                expect_eq(reasons, "probe side effect in evaluator storageDir", r.get("sideEffectObserved"), True)
            expect_eq(reasons, "shutdown exit code", r.get("exitCode"), 0)
            expect_eq(reasons, "process group gone", r.get("processGroupGone"), True)
        return reasons
