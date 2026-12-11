"""The demo-video presenter must never write to a genuine Registry and must report tampered recorded evidence.

These run without a laboratory: a loopback stub answers /health/ready and records every other request.
"""
from __future__ import annotations

import http.server
import importlib.util
import json
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "video_demo.py"


def _load():
    spec = importlib.util.spec_from_file_location("video_demo", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Stub(http.server.BaseHTTPRequestHandler):
    ready: dict = {}
    seen: list = []

    def _answer(self):
        type(self).seen.append((self.command, self.path))
        body = json.dumps(type(self).ready).encode() if self.path == "/health/ready" else b"{}"
        self.send_response(200 if self.path == "/health/ready" else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


@pytest.fixture()
def stub():
    _Stub.seen = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()


def _run(base: str, tmp: Path) -> subprocess.CompletedProcess:
    creds = tmp / "credentials.json"
    creds.write_text(json.dumps({"tenants": {}}))
    trust = tmp / "trust.json"
    trust.write_text(json.dumps({"networks": []}))
    return subprocess.run([sys.executable, str(SCRIPT), "--base", base, "--credentials", str(creds), "--trust",
                           str(trust), "--out", str(tmp / "out"), "--auto", "0"], capture_output=True, text=True,
                          timeout=60)


@pytest.mark.parametrize("registry", [
    {"genuine_compellio": True, "declared_upstream_kind": "GENUINE_LAB"},
    {"genuine_compellio": False, "declared_upstream_kind": "GENUINE_LAB"},
    {},
])
def test_refuses_anything_but_a_test_double(stub, tmp_path, registry):
    _Stub.ready = {"dependencies": {"registry": registry}}
    p = _run(f"http://127.0.0.1:{stub.server_port}", tmp_path)
    assert p.returncode == 3
    assert "REFUSED_GENUINE_REGISTRY" in p.stderr
    assert _Stub.seen == [("GET", "/health/ready")]  # no login, no evidence, no commitment


def test_refuses_non_loopback_api(tmp_path):
    p = _run("http://192.0.2.10:8780", tmp_path)
    assert p.returncode == 3
    assert "REFUSED_NON_LOOPBACK_API" in p.stderr


def test_recorded_checksums_detect_a_changed_file(tmp_path):
    demo = _load()
    import hashlib
    (tmp_path / "RECORD.json").write_text('{"a": 1}')
    digest = hashlib.sha256(b'{"a": 1}').hexdigest()
    (tmp_path / "SHA256SUMS").write_text(f"{digest}  RECORD.json\n")
    assert demo.Demo.sha256sums(tmp_path) == (1, 1)
    (tmp_path / "RECORD.json").write_text('{"a": 2}')
    assert demo.Demo.sha256sums(tmp_path) == (0, 1)


def test_clip_counts_visible_columns_only(monkeypatch):
    demo = _load()
    monkeypatch.setattr(demo, "width", lambda: 80)
    coloured = f"  {demo.GREEN}✔{demo.RESET} " + "x" * 74  # 78 visible columns
    assert demo.clip(coloured) == coloured
    long = coloured + "y" * 10
    visible = re.sub(r"\033\[[0-9;]*m", "", demo.clip(long))
    assert len(visible) == 80 and visible.endswith("…")
