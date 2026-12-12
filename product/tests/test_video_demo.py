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


def _write(d, name, text):
    import hashlib as h
    (d / name).write_text(text)
    with open(d / "SHA256SUMS", "a") as f:
        f.write(f"{h.sha256(text.encode()).hexdigest()}  {name}\n")


def test_scene4_shows_every_genuine_record_format_and_prefers_the_later_run(tmp_path, monkeypatch, capsys):
    """Scene 4 on c862971 showed only COMPETITION_GENUINE_PROFILE: the AUTH-02 record (COMPETITION_GENUINE), the
    BCBCTI submission output (summary.json) and a run that stopped before its record (run-context only) were
    skipped. A later complete run (``*_V4``) must replace the earlier PARTIAL one of the same kind."""
    demo = _load()
    ev = tmp_path / "docs" / "evidence"
    for n in ("COMPETITION_GENUINE", "BCBCTI_PRODUCT_SUBMISSION_GENUINE", "BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4",
              "COMPETITION_TESTNET"):
        (ev / n).mkdir(parents=True)
    _write(ev / "COMPETITION_GENUINE", "RECORD.json", json.dumps(
        {"label": "GENUINE_COMPELLIO_REGISTRY_LOCAL_LAB_CHAIN", "statement": "s",
         "intent": {"created_at": "2026-12-10T02:08:22Z", "tar_id": "urn:tar:x", "state": "VERIFIED",
                    "bindings": [{"block_number": 1, "tx_hash": "0x1"}]}}))
    for n, failures, state in (("BCBCTI_PRODUCT_SUBMISSION_GENUINE", 2, "STATUS_PENDING"),
                               ("BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4", 0, "MANIFEST_PENDING")):
        _write(ev / n, "summary.json", json.dumps(
            {"steps": 10, "failures": failures, "statement": n,
             "submission": {"created_at": "2026-12-12T10:00:00Z", "state": state, "external_writes": 1,
                            "dispatch": {"http_status": 202}},
             "reconciliation": {"binding": {"binding": "INDETERMINATE", "reason": "R"}}}))
    rc = ev / "COMPETITION_TESTNET" / "run-context"
    rc.mkdir()
    _write(rc, "RUN_CONTEXT.json", json.dumps(
        {"result": "PARTIAL", "statement": "p", "network": {"name": "Etherlink Shadownet"},
         "profileTar": {"tar_id": "urn:tar:eip155.127823:0xf2", "block": 7800786, "transaction": "0x18",
                        "receiptStatus": 1, "requestedAt": "2026-12-12T07:44:13Z"},
         "stop": {"step": "5d", "observed": "MANUAL_REVIEW", "reason": "BLOCKCHAIN_UNAVAILABLE"}}))
    monkeypatch.setattr(demo, "REPO", tmp_path)
    monkeypatch.setattr(demo, "EVIDENCE", ev)
    fake = type("A", (), {"auto": 0, "records": None})()
    d = demo.Demo.__new__(demo.Demo)
    d.a = fake
    d.s4_recorded()
    out = re.sub(r"\033\[[0-9;]*m", "", capsys.readouterr().out)
    assert "docs/evidence/COMPETITION_GENUINE\n" in out and "2026-12-10" in out
    assert "COMPETITION_TESTNET" in out and "ETHERLINK SHADOWNET · PARTIAL" in out
    assert "BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4" in out and "GENUINE_V4\n" in out
    assert "docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE\n" not in out    # the later complete run replaces it
    assert "LOCAL LAB CHAIN]" in out and "✘ checksums" not in out


def test_scene4_prefers_the_v5_records_and_shows_a_verified_bcbcti_binding(tmp_path, monkeypatch, capsys):
    """After AUTH-08 and AUTH-09 (12 Dec 2026) the v5 records exist next to the v4 ones. Scene 4 must show the v5
    runs, and a BCBCTI binding VERIFIED by M12 must be shown as a pass, not as a failure of the old INDETERMINATE
    expectation."""
    demo = _load()
    ev = tmp_path / "docs" / "evidence"
    for n in ("BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4", "BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5",
              "COMPETITION_TESTNET_V4", "COMPETITION_TESTNET_V5"):
        (ev / n).mkdir(parents=True)
    for n, b in (("BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4", {"binding": "INDETERMINATE", "reason": "R"}),
                 ("BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5",
                  {"binding": "VERIFIED", "reason": "M12_REGISTRY_AND_CHAIN_VERIFIED",
                   "m12": {"registry": {"outcome": "MATCH"}, "chain": {"classification": "BOUND", "block_number": 1}}})):
        _write(ev / n, "summary.json", json.dumps(
            {"steps": 10, "failures": 0, "statement": n,
             "submission": {"created_at": "2026-12-12T14:46:29Z", "state": "MANIFEST_PENDING", "external_writes": 1,
                            "dispatch": {"http_status": 202}},
             "reconciliation": {"binding": b}}))
    rc = ev / "COMPETITION_TESTNET_V4" / "run-context"
    rc.mkdir()
    _write(rc, "RUN_CONTEXT.json", json.dumps({"result": "PARTIAL", "statement": "p", "network": {"name": "x"}}))
    _write(ev / "COMPETITION_TESTNET_V5", "RECORD.json", json.dumps(
        {"label": "GENUINE_COMPELLIO_REGISTRY_PUBLIC_TESTNET", "statement": "complete",
         "intent": {"created_at": "2026-12-12T14:53:00Z", "tar_id": "urn:tar:eip155.127823:0x0c", "state": "VERIFIED",
                    "bindings": [{"block_number": 7805128, "tx_hash": "0x2"}]},
         "independent_verifier": {"disposition": "VERIFIED", "exit_code": 0, "genuine_anchoring": True}}))
    monkeypatch.setattr(demo, "REPO", tmp_path)
    monkeypatch.setattr(demo, "EVIDENCE", ev)
    d = demo.Demo.__new__(demo.Demo)
    d.a = type("A", (), {"auto": 0, "records": None})()
    d.s4_recorded()
    out = re.sub(r"\033\[[0-9;]*m", "", capsys.readouterr().out)
    assert "BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5" in out and "GENUINE_V4\n" not in out
    assert "COMPETITION_TESTNET_V5" in out and "COMPETITION_TESTNET_V4" not in out
    assert "GENUINE_COMPELLIO_REGISTRY_PUBLIC_TESTNET" in out
    line = next(ln for ln in out.splitlines() if "manifest TAR binding" in ln or "manifest reconciliation" in ln)
    assert "VERIFIED M12_REGISTRY_AND_CHAIN_VERIFIED" in line and "✔" in line, line
