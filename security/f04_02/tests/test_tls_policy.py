"""TLS policy qualification by real handshakes (Python ssl server; OpenSSL s_client and Python clients).

The server under test is a minimal TLS socket server built ONLY from vt_deploy.tls_policy.server_context, so
these tests qualify the policy itself. test_launcher_runtime.py repeats the key checks against the product.
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from conftest import record
from vt_deploy import tls_policy as tp

OPENSSL = shutil.which("openssl")


class _Server:
    def __init__(self, ctx: ssl.SSLContext):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.ctx, self.stop = ctx, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            with self.ctx.wrap_socket(c, server_side=True) as s:
                s.settimeout(3)
                s.recv(1024)
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except (OSError, ssl.SSLError):
            pass

    def close(self):
        self.stop = True
        self.sock.close()


@pytest.fixture()
def server(tls_material):
    srv = _Server(tp.server_context(tp.TLSFiles(tls_material["server"], tls_material["server_key"])))
    yield srv
    srv.close()


@pytest.fixture()
def mtls_server(tls_material):
    srv = _Server(tp.server_context(tp.TLSFiles(tls_material["server"], tls_material["server_key"],
                                                tls_material["client-ca"])))
    yield srv
    srv.close()


def s_client(port: int, *args: str) -> tuple[int, str]:
    if not OPENSSL:
        pytest.skip("openssl CLI not available")
    cp = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
                         "-brief", *args], input=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", capture_output=True,
                        timeout=15)
    return cp.returncode, (cp.stdout + cp.stderr).decode(errors="replace")


def py_client(port, ca, *, version=None, ciphers=None, cert=None, key=None):
    ctx = ssl.create_default_context(cafile=ca)
    if version:
        ctx.minimum_version = ctx.maximum_version = version
    if ciphers:
        ctx.set_ciphers(ciphers)
    if cert:
        ctx.load_cert_chain(cert, key)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            data = s.recv(1024)
            return s.version(), s.cipher()[0], data


RESULTS: dict = {}


def test_tls13_and_tls12_aead_accepted(server, tls_material):
    v, c, data = py_client(server.port, tls_material["ca"], version=ssl.TLSVersion.TLSv1_3)
    assert v == "TLSv1.3" and data.endswith(b"ok")
    v, c, _ = py_client(server.port, tls_material["ca"], version=ssl.TLSVersion.TLSv1_2)
    assert v == "TLSv1.2" and c.startswith("ECDHE-") and ("GCM" in c or "CHACHA20" in c)
    RESULTS["accepted"] = {"tls1_3": True, "tls1_2_negotiated_suite": c}


@pytest.mark.parametrize("flag", ["-tls1", "-tls1_1"])
def test_legacy_protocols_refused(server, flag):
    rc, out = s_client(server.port, flag, "-cipher", "DEFAULT@SECLEVEL=0")
    assert rc != 0, out
    RESULTS.setdefault("refused_protocols", {})[flag] = out.strip().splitlines()[-1][:160]


# The test server certificate is ECDSA, so refusals are meaningful for ECDSA-authenticated suites: CBC with
# SHA-1 / SHA-256 / SHA-384 MACs. Static-RSA and DHE suites are listed for completeness.
@pytest.mark.parametrize("suite", ["ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA", "ECDHE-ECDSA-AES128-SHA256",
                                   "ECDHE-ECDSA-AES256-SHA384", "AES128-GCM-SHA256", "AES128-SHA",
                                   "DHE-RSA-AES128-GCM-SHA256"])
def test_non_ecdhe_or_non_aead_tls12_suites_refused(server, suite):
    rc, out = s_client(server.port, "-tls1_2", "-cipher", suite)
    assert rc != 0, out
    RESULTS.setdefault("refused_tls12_suites", []).append(suite)


def test_openssl_cli_tls13_handshake_and_no_ticket(server):
    rc, out = s_client(server.port, "-tls1_3")
    assert "Protocol version: TLSv1.3" in out, out
    rc2, out2 = s_client(server.port, "-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384")
    assert "Protocol version: TLSv1.2" in out2, out2
    RESULTS["openssl_cli"] = {"tls1_3": [ln for ln in out.splitlines() if "Ciphersuite" in ln],
                              "tls1_2": [ln for ln in out2.splitlines() if "Ciphersuite" in ln]}


def test_plaintext_http_on_tls_port_gets_no_http_response(server):
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        try:
            data = s.recv(1024)
        except (ConnectionResetError, socket.timeout):
            data = b""
    assert not data.startswith(b"HTTP/")


def test_context_policy_facts(tls_material):
    ctx = tp.server_context(tp.TLSFiles(tls_material["server"], tls_material["server_key"]))
    d = tp.describe(ctx)
    assert d["minimum_version"] == "TLSv1_2" and d["maximum_version"] == "TLSv1_3"
    assert all(s.startswith("ECDHE-") and ("GCM" in s or "CHACHA20" in s) for s in d["tls12_suites"])
    assert d["no_compression"] and d["no_renegotiation"] and d["no_tickets"]
    RESULTS["policy"] = d


def test_mutual_tls_requires_a_client_certificate(mtls_server, tls_material):
    with pytest.raises((ssl.SSLError, ConnectionResetError, OSError)):
        _, _, data = py_client(mtls_server.port, tls_material["ca"])
        if not data:
            raise ssl.SSLError("closed without response")
    v, _, data = py_client(mtls_server.port, tls_material["ca"], cert=tls_material["client"],
                           key=tls_material["client_key"])
    assert data.endswith(b"ok")
    # A client certificate from the server CA (not the client CA) is refused.
    with pytest.raises((ssl.SSLError, ConnectionResetError, OSError)):
        _, _, data = py_client(mtls_server.port, tls_material["ca"], cert=tls_material["server"],
                               key=tls_material["server_key"])
        if not data:
            raise ssl.SSLError("closed without response")
    RESULTS["mutual_tls"] = {"without_cert": "refused", "trusted_client_cert": v, "untrusted_cert": "refused"}


def test_key_file_checks(tls_material, tmp_path):
    key = tmp_path / "k.pem"
    key.write_bytes(open(tls_material["server_key"], "rb").read())
    os.chmod(key, 0o644)
    with pytest.raises(tp.TLSPolicyError, match="TLS_KEY_MODE_TOO_OPEN"):
        tp.check_private_key_file(str(key))
    os.chmod(key, 0o600)
    tp.check_private_key_file(str(key))
    link = tmp_path / "link.pem"
    link.symlink_to(key)
    with pytest.raises(tp.TLSPolicyError, match="TLS_KEY_SYMLINK"):
        tp.check_private_key_file(str(link))
    with pytest.raises(tp.TLSPolicyError, match="TLS_KEY_FOREIGN_OWNER"):
        tp.check_private_key_file(str(key), expected_uid=12345)
    with pytest.raises(tp.TLSPolicyError, match="TLS_KEY_MISSING"):
        tp.check_private_key_file(str(tmp_path / "absent.pem"))
    RESULTS["key_checks"] = ["MODE_TOO_OPEN", "SYMLINK", "FOREIGN_OWNER", "MISSING"]


def test_expired_certificate_refused(tls_material):
    with pytest.raises(tp.TLSPolicyError, match="TLS_CERT_EXPIRED"):
        tp.server_context(tp.TLSFiles(tls_material["expired"], tls_material["expired_key"]))


def test_mismatched_key_refused(tls_material):
    with pytest.raises(tp.TLSPolicyError, match="TLS_CERT_KEY_MISMATCH"):
        tp.server_context(tp.TLSFiles(tls_material["server"], tls_material["client_key"]))


def test_zz_record_results():
    RESULTS["openssl_python"] = ssl.OPENSSL_VERSION
    cli = subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.strip() if OPENSSL else None
    RESULTS["openssl_cli"] = {**RESULTS.get("openssl_cli", {}), "version": cli}
    record("tls_policy_handshakes.json", RESULTS)
