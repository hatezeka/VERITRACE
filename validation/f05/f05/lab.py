"""Isolated evaluator laboratory for one frozen candidate.

The candidate is exported with ``git archive`` (exact tracked bytes) into an evaluator directory, an optional
published patch is applied with ``git apply --check`` first, and the resulting product tree id is compared
with the published one. The candidate's own ``scripts/lab-up.sh`` is then run with an evaluator-owned
``LAB_DIR``: loopback PostgreSQL, the labelled Registry/RPC TEST DOUBLE and the API on 127.0.0.1:8780.
Nothing here contacts a genuine Registry, BCBCTI or chain.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path

from . import freeze

API = "http://127.0.0.1:8780"
DOUBLE_CONTROL = "http://127.0.0.1:26061"


def export(repo: Path, commit: str, dest: Path, patch_file: Path | None = None) -> dict:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    data = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", commit], check=True,
                          capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")
    info = {"commit": commit, "archiveSha256": hashlib.sha256(data).hexdigest()}
    if patch_file:
        pbytes = patch_file.read_bytes()
        chk = subprocess.run(["git", "apply", "--check", str(patch_file)], cwd=dest, capture_output=True, text=True)
        info["patch"] = {"file": patch_file.name, "sha256": hashlib.sha256(pbytes).hexdigest(),
                         "applyCheck": "CLEAN" if chk.returncode == 0 else "CONFLICT", "stderr": chk.stderr[-2000:]}
        if chk.returncode != 0:
            raise RuntimeError(f"patch does not apply cleanly: {chk.stderr}")
        subprocess.run(["git", "apply", str(patch_file)], cwd=dest, check=True, capture_output=True)
        info["patch"]["resultProductTree"] = freeze.tree_hash_of_dir(repo, dest / "product")
    return info


class Lab:
    def __init__(self, product_dir: Path, lab_dir: Path):
        self.product = product_dir
        self.lab_dir = lab_dir
        self.env = {**os.environ, "LAB_DIR": str(lab_dir), "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPATH": str(product_dir / "src"), "VERITRACE_ENV_FILE": str(lab_dir / "app.env")}

    def _script(self, *args, timeout=600, extra_env=None) -> subprocess.CompletedProcess:
        env = {**self.env, **(extra_env or {})}
        return subprocess.run([str(self.product / "scripts/lab-up.sh"), *args], env=env, capture_output=True,
                              text=True, timeout=timeout)

    def fresh(self, *, double=True, extra_env=None) -> dict:
        r = self._script("fresh", *(["--double"] if double else []), extra_env=extra_env)
        return {"rc": r.returncode, "tail": r.stdout[-3000:], "stderr": r.stderr[-2000:], "ready": self.ready()}

    def start(self, *, double=True, extra_env=None) -> dict:
        r = self._script("start", *(["--double"] if double else []), extra_env=extra_env)
        return {"rc": r.returncode, "tail": r.stdout[-2000:], "ready": self.ready()}

    def stop(self) -> None:
        self._script("stop", timeout=60)

    def app_pids(self) -> list[int]:
        out = subprocess.run(["pgrep", "-f", "veritrace serve"], capture_output=True, text=True).stdout.split()
        return [int(x) for x in out]

    def kill_app(self, sig=signal.SIGKILL) -> list[int]:
        pids = self.app_pids()
        for p in pids:
            try:
                os.kill(p, sig)
            except ProcessLookupError:
                pass
        return pids

    def start_app_only(self) -> float:
        """Restart only the API process against the existing lab state; returns seconds until ready."""
        t0 = time.monotonic()
        log = open(self.lab_dir / "app.log", "ab")  # noqa: SIM115
        subprocess.Popen(["python3", "-m", "veritrace", "serve"], env=self.env, cwd=str(self.product),
                         stdout=log, stderr=log, start_new_session=True)
        for _ in range(300):
            if self.ready().get("ready"):
                return time.monotonic() - t0
            time.sleep(0.1)
        return -1.0

    def ready(self) -> dict:
        try:
            req = urllib.request.Request(API + "/health/ready", headers={"Host": "127.0.0.1"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read())
        except Exception as e:  # noqa: BLE001
            try:
                return json.loads(e.read()) if hasattr(e, "read") else {"ready": False, "error": type(e).__name__}
            except Exception:  # noqa: BLE001
                return {"ready": False, "error": type(e).__name__}

    def credentials(self) -> dict:
        return json.loads((self.lab_dir / "credentials.json").read_text())

    def trust_file(self, tenant="lab-alpha") -> Path:
        return self.lab_dir / ("trust.json" if tenant == "lab-alpha" else f"trust-{tenant}.json")

    def psql(self, db: str, sql: str) -> str:
        cmd = (f"/usr/lib/postgresql/16/bin/psql -h {self.lab_dir}/pgsock -p 55432 -U postgres -At "
               f"-v ON_ERROR_STOP=1 -d {db} -c {json.dumps(sql)}")
        return subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c", cmd], capture_output=True, text=True,
                              check=True).stdout.strip()
