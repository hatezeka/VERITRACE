"""WP5: reviewer bring-up against a caller-supplied Registry and RPC (``lab-up.sh fresh --registry U --rpc U``).

The observer reads the upstream's network identity (chain ID, genesis) and, when a reference TAR is named, the
contract runtime and creation code, then writes them as LABELLED LABORATORY PINS. Readiness can become genuine only
when the observed Registry does not identify as the TEST DOUBLE.

The TEST DOUBLE is used here as an "external" endpoint: it is started independently and only its URLs are passed;
the observer has no access to its identity file. The classification stub below is an UNLABELLED STUB that exists
only to exercise the observer's non-double branch; it is neither the Registry nor the TEST DOUBLE and nothing it
returns is evidence of anything.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ROOT

GENUINE_RUNTIME_SHA256 = "20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29"
GENUINE_CREATION_SHA256 = "e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08"
GENUINE_CREATION_LENGTH = 8690
STUB_GENESIS = "0x" + "5a" * 32


def observe(tmp_path, *args):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env_out, record_out = tmp_path / "upstream.env", tmp_path / "upstream-pins.json"
    proc = subprocess.run([sys.executable, "-B", "-m", "veritrace.registry.upstream_observation", *args,
                           "--env-out", str(env_out), "--record-out", str(record_out)],
                          capture_output=True, text=True, timeout=60, env=env, cwd=ROOT)
    return proc, env_out, record_out


def env_lines(path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if line and not line.startswith("#"))


@pytest.fixture()
def external_double():
    from registry_double import RegistryDouble
    d = RegistryDouble().start()
    yield d
    d.stop()


class _Stub:
    """UNLABELLED CLASSIFICATION STUB (not a Registry, not the TEST DOUBLE)."""

    def __init__(self, chain_id=31337, control_route=False):
        stub = self

        class Reg(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/swagger/v1/swagger.json":
                    body, status = b'{"openapi":"3.0.1","info":{"title":"stub"}}', 200
                elif self.path == "/__double/requests" and control_route:
                    body, status = b'{"tar_posts":0}', 200
                else:
                    body, status = b"{}", 404
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Rpc(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                stub.rpc_methods.append(req["method"])
                result = {"eth_chainId": hex(chain_id), "eth_blockNumber": "0x0",
                          "eth_getBlockByNumber": {"number": "0x0", "hash": STUB_GENESIS, "transactions": []}
                          }.get(req["method"])
                body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.rpc_methods: list[str] = []
        self.servers = [ThreadingHTTPServer(("127.0.0.1", 0), h) for h in (Reg, Rpc)]
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.registry_url, self.rpc_url = (f"http://127.0.0.1:{s.server_address[1]}" for s in self.servers)

    def stop(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


@pytest.fixture()
def stub_factory():
    made = []

    def make(**kw):
        made.append(_Stub(**kw))
        return made[-1]
    yield make
    for s in made:
        s.stop()


def test_wp5_external_double_is_observed_and_pinned_as_test_double(tmp_path, external_double):
    d = external_double
    proc, env_out, record_out = observe(tmp_path, "--registry", d.registry_url, "--rpc", d.rpc_url)
    assert proc.returncode == 0, proc.stderr
    env = env_lines(env_out)
    assert env == {
        "VERITRACE_REGISTRY_BASE_URL": d.registry_url, "VERITRACE_RPC_URL": d.rpc_url, "VERITRACE_CHAIN_ID": "31337",
        "VERITRACE_UPSTREAM_KIND": "TEST_DOUBLE", "VERITRACE_GENESIS_HASH": d.genesis_hash,
        "VERITRACE_EXPECTED_TAR_CODE_SHA256": d.code_sha256,
        "VERITRACE_EXPECTED_CREATION_CODE_SHA256": d.creation_code_sha256,
        "VERITRACE_CREATION_CODE_LENGTH": str(d.creation_code_length)}
    assert "LABORATORY PINS" in env_out.read_text().splitlines()[0]
    rec = json.loads(record_out.read_text())
    assert rec["upstreamKind"] == "TEST_DOUBLE" and rec["genuineReadinessPossible"] is False
    assert rec["label"].startswith("LABORATORY PINS")
    assert "registry:x-test-double-header" in rec["testDoubleSignals"]
    assert "rpc:x-test-double-header" in rec["testDoubleSignals"]
    pins = rec["pins"]
    assert pins["VERITRACE_CHAIN_ID"] == {"value": 31337, "provenance": "OBSERVED_AT_SETUP"}
    assert pins["VERITRACE_GENESIS_HASH"]["provenance"] == "OBSERVED_AT_SETUP_TRUST_ON_FIRST_USE"
    for name in ("VERITRACE_EXPECTED_TAR_CODE_SHA256", "VERITRACE_EXPECTED_CREATION_CODE_SHA256",
                 "VERITRACE_CREATION_CODE_LENGTH"):
        assert pins[name]["provenance"] == "TEST_DOUBLE_SOURCE_CONSTANT", name
    out = proc.stdout
    assert "TEST DOUBLE" in out and "NOT GENUINE COMPELLIO" in out and "LABORATORY PINS" in out
    assert d.genesis_hash in out and d.code_sha256 in out
    # The observer is read-only: it never wrote to the Registry.
    assert d.state.tar_posts == 0 and d.state.tar_puts == 0 and not d.state.txs


def test_wp5_written_pins_load_into_settings(tmp_path, external_double):
    from veritrace.config import load_settings
    d = external_double
    proc, env_out, _ = observe(tmp_path, "--registry", d.registry_url, "--rpc", d.rpc_url)
    assert proc.returncode == 0, proc.stderr
    s = load_settings({"VERITRACE_ENV_FILE": str(env_out), "VERITRACE_DB_APP_PASSWORD": "unused",
                       "VERITRACE_DATA_DIR": str(tmp_path / "data")})
    assert s.registry_configured and s.upstream_kind == "TEST_DOUBLE" and s.chain_id == 31337
    assert s.genesis_hash == d.genesis_hash and s.expected_tar_code_sha256 == d.code_sha256
    assert s.expected_creation_code_sha256 == d.creation_code_sha256
    assert s.creation_code_length == d.creation_code_length


def test_wp5_reference_tar_runtime_and_creation_code_are_observed(tmp_path, external_double):
    d = external_double
    with d.state.lock:
        address = d.state.deploy("ab" * 32)
    tar = f"urn:tar:eip155.31337:{address}"
    proc, env_out, record_out = observe(tmp_path, "--registry", d.registry_url, "--rpc", d.rpc_url,
                                        "--reference-tar", tar)
    assert proc.returncode == 0, proc.stderr
    rec = json.loads(record_out.read_text())
    ref = rec["referenceTar"]
    assert ref["tarId"] == tar
    assert ref["runtimeCode"]["sha256"] == d.code_sha256 and ref["runtimeCode"]["matchesPin"] is True
    assert ref["creationCode"]["sha256"] == d.creation_code_sha256 and ref["creationCode"]["matchesPin"] is True
    assert ref["creationCode"]["decompositionConsistent"] is True
    pins = rec["pins"]
    assert pins["VERITRACE_EXPECTED_TAR_CODE_SHA256"]["observed"] == d.code_sha256
    assert pins["VERITRACE_EXPECTED_CREATION_CODE_SHA256"]["observed"] == d.creation_code_sha256
    assert env_lines(env_out)["VERITRACE_EXPECTED_TAR_CODE_SHA256"] == d.code_sha256


def test_wp5_reference_tar_code_mismatch_is_refused_and_nothing_is_written(tmp_path, external_double):
    d = external_double
    with d.state.lock:
        address = d.state.deploy("cd" * 32)
        d.state.contracts[address]["code"] = b"\x60\x80other-runtime"
    proc, env_out, record_out = observe(tmp_path, "--registry", d.registry_url, "--rpc", d.rpc_url,
                                        "--reference-tar", f"urn:tar:eip155.31337:{address}")
    assert proc.returncode == 65, proc.stdout + proc.stderr
    assert "RUNTIME_CODE_MISMATCH" in proc.stderr
    assert not env_out.exists() and not record_out.exists()


def test_wp5_non_double_endpoint_is_pinned_genuine_lab_with_reference_code_pins(tmp_path, stub_factory):
    stub = stub_factory()
    proc, env_out, record_out = observe(tmp_path, "--registry", stub.registry_url, "--rpc", stub.rpc_url,
                                        "--expect-genesis", STUB_GENESIS)
    assert proc.returncode == 0, proc.stderr
    env = env_lines(env_out)
    assert env["VERITRACE_UPSTREAM_KIND"] == "GENUINE_LAB" and env["VERITRACE_GENESIS_HASH"] == STUB_GENESIS
    assert env["VERITRACE_EXPECTED_TAR_CODE_SHA256"] == GENUINE_RUNTIME_SHA256
    assert env["VERITRACE_EXPECTED_CREATION_CODE_SHA256"] == GENUINE_CREATION_SHA256
    assert env["VERITRACE_CREATION_CODE_LENGTH"] == str(GENUINE_CREATION_LENGTH)
    rec = json.loads(record_out.read_text())
    assert rec["upstreamKind"] == "GENUINE_LAB" and rec["testDoubleSignals"] == []
    assert rec["genuineReadinessPossible"] is True
    assert rec["pins"]["VERITRACE_GENESIS_HASH"]["provenance"] == "OBSERVED_AND_MATCHED_PROVISIONING_RECORD"
    code_pin = rec["pins"]["VERITRACE_EXPECTED_TAR_CODE_SHA256"]
    assert code_pin["provenance"] == "REFERENCE_PIN_DCAP_WEB_341DDD7A" and code_pin["observed"] is None
    assert any("first commitment" in lim for lim in rec["limitations"])
    # Setup never claims genuineness: it only reports the absence of a double signal.
    assert "no TEST DOUBLE signal observed" in proc.stdout
    assert "GENUINE COMPELLIO CONFIRMED" not in proc.stdout
    assert set(stub.rpc_methods) <= {"eth_chainId", "eth_blockNumber", "eth_getBlockByNumber"}


def test_wp5_double_control_route_without_banner_is_still_a_test_double(tmp_path, stub_factory):
    stub = stub_factory(control_route=True)
    proc, env_out, record_out = observe(tmp_path, "--registry", stub.registry_url, "--rpc", stub.rpc_url)
    assert proc.returncode == 0, proc.stderr
    assert env_lines(env_out)["VERITRACE_UPSTREAM_KIND"] == "TEST_DOUBLE"
    rec = json.loads(record_out.read_text())
    assert rec["testDoubleSignals"] == ["registry:double-control-route"]
    assert rec["genuineReadinessPossible"] is False


def test_wp5_genesis_mismatch_against_provisioning_record_is_refused(tmp_path, external_double):
    d = external_double
    proc, env_out, record_out = observe(tmp_path, "--registry", d.registry_url, "--rpc", d.rpc_url,
                                        "--expect-genesis", "0x" + "00" * 32)
    assert proc.returncode == 65 and "GENESIS_MISMATCH" in proc.stderr
    assert not env_out.exists() and not record_out.exists()


def test_wp5_chain_other_than_the_laboratory_chain_is_refused(tmp_path, stub_factory):
    stub = stub_factory(chain_id=11155111)
    proc, env_out, record_out = observe(tmp_path, "--registry", stub.registry_url, "--rpc", stub.rpc_url)
    assert proc.returncode == 65 and "CHAIN_NOT_LABORATORY" in proc.stderr
    assert not env_out.exists() and not record_out.exists()


@pytest.mark.parametrize("registry,rpc", [
    ("http://192.0.2.10:26060", "http://127.0.0.1:28545"),
    ("http://127.0.0.1:26060", "https://rpc.example.org"),
    ("ftp://127.0.0.1:26060", "http://127.0.0.1:28545"),
])
def test_wp5_non_loopback_or_unsupported_urls_are_refused_before_any_contact(tmp_path, registry, rpc):
    proc, env_out, record_out = observe(tmp_path, "--registry", registry, "--rpc", rpc)
    assert proc.returncode == 64 and "LOOPBACK" in proc.stderr
    assert not env_out.exists() and not record_out.exists()


def test_wp5_unreachable_upstream_writes_nothing(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc, env_out, record_out = observe(tmp_path, "--registry", f"http://127.0.0.1:{port}",
                                        "--rpc", f"http://127.0.0.1:{port}")
    assert proc.returncode == 69 and "UNAVAILABLE" in proc.stderr
    assert not env_out.exists() and not record_out.exists()


def test_wp5_lab_up_accepts_registry_and_rpc_and_allows_observed_test_double_kind():
    script = (ROOT / "scripts" / "lab-up.sh").read_text()
    assert "--registry" in script and "--rpc" in script
    assert "veritrace.registry.upstream_observation" in script
    # The upstream.env kind check accepts exactly the two declared kinds.
    assert "^VERITRACE_UPSTREAM_KIND=(GENUINE_LAB|TEST_DOUBLE)$" in script


def test_wp5_single_tar_is_recorded_as_an_operator_decision_not_an_observation():
    script = (ROOT / "scripts" / "lab-up.sh").read_text()
    assert "--single-tar" in script
    assert "Operator decision, not an observation" in script and "VERITRACE_BATCH_ANCHORING=false" in script
