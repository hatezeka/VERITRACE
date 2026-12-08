"""F04.01 fixtures. Requires the dedicated cluster: security/f04_01/tools/adm_cluster.sh init|start."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import admlab  # noqa: E402

PROC = admlab.F0401 / "probes" / "adm_proc.py"


@pytest.fixture(scope="session", autouse=True)
def cluster():
    st = subprocess.run([str(admlab.CLUSTER), "status"], capture_output=True, text=True)
    if "server is running" not in st.stdout:
        pytest.exit("F04.01 cluster not running: security/f04_01/tools/adm_cluster.sh init", returncode=4)
    admlab.ensure_roles_and_db()
    yield


@pytest.fixture
def fresh():
    admlab.apply_schema()
    yield admlab


class Procs:
    """Spawn independent OS processes (python -I, own connection), release them together, collect results."""

    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="f0401-procs-"))
        self.go = self.dir / "go"
        self.n = 0

    def run(self, specs: list[list[str]], timeout: float = 120.0, release: bool = True) -> list[dict]:
        procs = []
        for args in specs:
            self.n += 1
            out = self.dir / f"p{self.n}.json"
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            procs.append((subprocess.Popen([sys.executable, str(PROC), *args, "--go", str(self.go), "--out", str(out)],
                                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE), out))
        deadline = time.monotonic() + 30
        while release and not all(Path(str(o) + ".ready").exists() or p.poll() is not None for p, o in procs):
            if time.monotonic() > deadline:
                raise TimeoutError("processes did not connect")
            time.sleep(0.01)
        if release:
            self.go.write_text("go")
        results = []
        for p, out in procs:
            try:
                p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                raise
            err = p.stderr.read().decode()[-800:]
            if not out.exists():
                raise RuntimeError(f"process wrote no result (exit {p.returncode}): {err}")
            r = json.loads(out.read_text())
            r["exit_code"] = p.returncode
            results.append(r)
        self.go.unlink(missing_ok=True)
        return results


@pytest.fixture
def procs():
    return Procs()
