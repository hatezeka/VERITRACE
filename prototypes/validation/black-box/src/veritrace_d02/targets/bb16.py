"""BB-16 fixture projects: installable stdlib-only applications (one correct, several defective).

This module is NOT imported by the evaluator. The evaluator runs it as a separate process
(``materialize <variant> <dest>``) and then treats the written directory as an opaque artifact:
it reads the descriptor, verifies identity and locks, installs only declared files into a clean
virtual environment, and exercises startup, readiness, health, a functional probe and shutdown."""
from __future__ import annotations

import hashlib
import json
import os
import sys

APP = r'''
import base64, hashlib, json, os, sys, time
{EXTRA_IMPORT}
REQUIRED = ["instanceId", "storageDir", "logLevel"]

def emit(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()

def main():
    cfg = json.load(open(sys.argv[sys.argv.index("--config") + 1]))
    missing = [k for k in REQUIRED if k not in cfg]
    {CONFIG_POLICY}
    components = {{"config": "OK"}}
    store = None
    try:
        store = {STORE_PATH}
        os.makedirs(store, exist_ok=True)
        components["storage"] = "OK"
    except OSError:
        {STORAGE_FAILURE}
    emit({{"event": "ready", "instanceId": cfg["instanceId"], "components": components}})
    for line in sys.stdin:
        cmd = json.loads(line)
        if cmd["cmd"] == "health":
            emit({{"event": "health", "status": "OK" if all(v == "OK" for v in components.values()) else "DEGRADED",
                  "components": components}})
        elif cmd["cmd"] == "probe":
            data = base64.b64decode(cmd["dataB64"]); d = hashlib.sha256(data).hexdigest()
            stored = False
            if components.get("storage") == "OK" and store:
                with open(os.path.join(store, d), "wb") as fh:
                    fh.write(data)
                stored = True
            {PROBE_RESULT}
        elif cmd["cmd"] == "shutdown":
            emit({{"event": "stopped"}})
            {SHUTDOWN}

main()
'''

CORRECT = {
    "EXTRA_IMPORT": "",
    "CONFIG_POLICY": 'if missing:\n        emit({"event": "config_error", "missing": missing}); sys.exit(2)',
    "STORE_PATH": 'os.path.join(cfg["storageDir"], "store")',
    "STORAGE_FAILURE": 'components["storage"] = "FAILED"',
    "PROBE_RESULT": 'emit({"event": "probe", "sha256": d, "stored": stored})',
    "SHUTDOWN": "sys.exit(0)",
}

VARIANTS = {
    "Correct": {},
    "TamperedSource": {"tamper": True},
    "UnhashedLock": {"lock": "rfc8785==0.1.4\n"},
    "UndeclaredDependency": {"EXTRA_IMPORT": "import d02_devonly_helper  # present only in the developer checkout",
                             "devonly": True},
    "ConcealedStartupFailure": {"STORE_PATH": '"/nonexistent-d02-developer-path/store"',
                                "STORAGE_FAILURE": 'components["storage"] = "OK"  # failure concealed',
                                "PROBE_RESULT": 'emit({"event": "probe", "sha256": d, "stored": True})'},
    "MissingConfigDefaulted": {"CONFIG_POLICY": 'for k in missing:\n        cfg[k] = {"instanceId": "default", '
                                                '"storageDir": ".", "logLevel": "INFO"}[k]'},
    "ShutdownIgnored": {"SHUTDOWN": "time.sleep(3600)"},
}

LOCK = ("# D02 fixture project: no third-party runtime dependencies.\n"
        "# Every pinned requirement line must carry --hash=sha256:<digest>.\n")


def tree_digest(root: str, files: list[str]) -> str:
    h = hashlib.sha256()
    for f in sorted(files):
        with open(os.path.join(root, f), "rb") as fh:
            h.update(f.encode() + b"\0" + fh.read() + b"\0")
    return h.hexdigest()


def materialize(variant: str, dest: str) -> None:
    spec = VARIANTS[variant]
    subst = {k: spec.get(k, v) for k, v in CORRECT.items()}
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "app.py"), "w", encoding="utf-8") as fh:
        fh.write(APP.format(**subst))
    lock = LOCK + spec.get("lock", "")
    with open(os.path.join(dest, "requirements.lock"), "w", encoding="utf-8") as fh:
        fh.write(lock)
    if spec.get("devonly"):
        os.makedirs(os.path.join(dest, "devonly"), exist_ok=True)
        with open(os.path.join(dest, "devonly", "d02_devonly_helper.py"), "w", encoding="utf-8") as fh:
            fh.write("HELPER = True\n")
    desc = {"name": f"d02-fixture-app-{variant.lower()}", "version": "0.0.1", "requiresPython": ">=3.12",
            "entrypoint": "app.py", "installFiles": ["app.py"], "requiredConfig": ["instanceId", "storageDir", "logLevel"],
            "lock": "requirements.lock", "lockSha256": hashlib.sha256(lock.encode()).hexdigest(),
            "declaredTreeSha256": tree_digest(dest, ["app.py"]),
            "developerPythonPath": ["devonly"] if spec.get("devonly") else []}
    if spec.get("tamper"):
        with open(os.path.join(dest, "app.py"), "a", encoding="utf-8") as fh:
            fh.write("# modified after the descriptor was recorded\n")
    with open(os.path.join(dest, "project.json"), "w", encoding="utf-8") as fh:
        json.dump(desc, fh, indent=1)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "materialize":
        raise SystemExit("usage: bb16 materialize <variant> <dest>")
    materialize(sys.argv[2], sys.argv[3])
