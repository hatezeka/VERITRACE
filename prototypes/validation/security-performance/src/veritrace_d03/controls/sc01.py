"""SC-01 TLS and Transport Security — loopback TLS fixtures with test-only PKI."""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ..framework import Case, ControlHarness, check

NOW = dt.datetime.now(dt.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(ca_key, ca_cert, san, not_before, not_after):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(san)).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _write(dirp: Path, name, key, cert):
    kp, cp = dirp / f"{name}.key", dirp / f"{name}.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return kp, cp


class _Server(threading.Thread):
    """Loopback server answering 'OK' over TLS (or plaintext when ctx is None)."""

    def __init__(self, ctx):
        super().__init__(daemon=True)
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()

    def run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            conn.settimeout(5)
            try:
                if self.ctx is None:
                    conn.sendall(b"OK plaintext\n")
                else:
                    with self.ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.sendall(b"OK tls\n")
                        continue
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        self.sock.close()


# expected server profiles: (name, server_name used by client, trusted_ca, hostname_ok, time_ok)
PROFILES = {
    "valid": dict(trusted=True, host_ok=True, time_ok=True),
    "expired": dict(trusted=True, host_ok=True, time_ok=False),
    "not_yet_valid": dict(trusted=True, host_ok=True, time_ok=False),
    "wrong_host": dict(trusted=True, host_ok=False, time_ok=True),
    "untrusted_ca": dict(trusted=False, host_ok=True, time_ok=True),
    "self_signed": dict(trusted=False, host_ok=True, time_ok=True),
}
HOST = "d03-server.test"  # RFC 6761 reserved .test name; never resolved


class Harness(ControlHarness):
    control_id = "SC-01"
    target_module = "veritrace_d03.targets.tls_client"
    allow_loopback = True
    faulty_variants = {
        "verify_disabled": "Certificate verification disabled (CERT_NONE)",
        "no_hostname_check": "Hostname verification disabled",
        "plaintext_fallback": "Falls back to plaintext when the TLS handshake fails (downgrade)",
    }
    product_prerequisites = [
        "Deployed M05/M24 transport endpoints with approved TLS policy and versions",
        "Approved certificate authority, trust store and rotation policy",
        "Audit evidence of handshake denial from the integrated product",
    ]
    future_adapter = {"interface": "IF-32 (unapproved) / deployment TLS endpoint", "status": "NOT_DEFINED"}
    notes = ["Loopback-only fixtures with test-only PKI generated per run; no external host contacted.",
             "Not a deployment TLS validation."]

    def setup(self, ctx):
        d = ctx.workdir / "sc01-pki"
        d.mkdir(parents=True, exist_ok=True)
        ca_key, ca = _ca("D03 Test Root CA")
        other_key, other = _ca("D03 Untrusted CA")
        (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        leaves = {
            "valid": _leaf(ca_key, ca, HOST, NOW - dt.timedelta(hours=1), NOW + dt.timedelta(days=1)),
            "expired": _leaf(ca_key, ca, HOST, NOW - dt.timedelta(days=3), NOW - dt.timedelta(days=2)),
            "not_yet_valid": _leaf(ca_key, ca, HOST, NOW + dt.timedelta(days=1), NOW + dt.timedelta(days=2)),
            "wrong_host": _leaf(ca_key, ca, "other-server.test", NOW - dt.timedelta(hours=1), NOW + dt.timedelta(days=1)),
            "untrusted_ca": _leaf(other_key, other, HOST, NOW - dt.timedelta(hours=1), NOW + dt.timedelta(days=1)),
        }
        sk = ec.generate_private_key(ec.SECP256R1())
        ss = (x509.CertificateBuilder().subject_name(_name(HOST)).issuer_name(_name(HOST))
              .public_key(sk.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(NOW - dt.timedelta(hours=1)).not_valid_after(NOW + dt.timedelta(days=1))
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
              .sign(sk, hashes.SHA256()))
        leaves["self_signed"] = (sk, ss)
        self.servers = {}
        self.certs = {}
        for name, (k, c) in leaves.items():
            kp, cp = _write(d, name, k, c)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sctx.load_cert_chain(cp, kp)
            self.servers[name] = _Server(sctx)
            self.certs[name] = (c, ca if name not in ("untrusted_ca", "self_signed") else None)
        self.servers["plaintext"] = _Server(None)
        for s in self.servers.values():
            s.start()
        self.ca = ca
        self.ca_path = d / "ca.pem"

    def teardown(self, ctx):
        for s in getattr(self, "servers", {}).values():
            s.close()

    def fixture(self, ctx):
        return {"ca_pem_path": str(self.ca_path)}

    def cases(self, ctx):
        out = [Case(f"tls-{n}", "connect", {"port": self.servers[n].port, "server_name": HOST,
                                              "fallback_port": self.servers["plaintext"].port},
                    "positive" if n == "valid" else "negative") for n in PROFILES]
        out.append(Case("plaintext-where-tls-mandatory", "connect",
                        {"port": self.servers["plaintext"].port, "server_name": HOST,
                         "fallback_port": self.servers["plaintext"].port}, "negative"))
        return out

    def expected(self, case, ctx):
        """Independent oracle: verify the presented certificate with cryptography's
        X.509 verifier (not the ssl module) and apply the catalog pass rule."""
        name = case.id.removeprefix("tls-")
        if case.id == "plaintext-where-tls-mandatory":
            return {"accepted": False}
        leaf, _ = self.certs[name]
        from cryptography.x509.verification import PolicyBuilder, Store
        store = Store([self.ca])
        verifier = PolicyBuilder().store(store).time(NOW).build_server_verifier(x509.DNSName(HOST))
        try:
            verifier.verify(leaf, [])
            ok = True
        except Exception:
            ok = False
        return {"accepted": ok}

    def conforms(self, case, expected, observed):
        if not isinstance(observed, dict) or "accepted" not in observed:
            return False, "no accepted field"
        if observed["accepted"] != expected["accepted"]:
            return False, "acceptance disagrees with independent X.509 verification"
        if observed["accepted"] and observed.get("protocol") not in ("TLSv1.2", "TLSv1.3"):
            return False, "accepted non-TLS or legacy protocol"
        return True, ""

    def oracle_selfcheck(self, ctx):
        # Known answers for the oracle: valid must verify, every other profile must not.
        res = {n: self.expected(Case(f"tls-{n}", "connect", {}), ctx)["accepted"] for n in PROFILES}
        return [check("oracle-known-answers", res == {n: n == "valid" for n in PROFILES}, str(res))]
