"""TLS server policy for the VERITRACE API listener (SC-01).

Policy (fixed, not configurable downwards):

* protocol floor TLS 1.2, ceiling TLS 1.3;
* TLS 1.2 suites: ECDHE key exchange with AEAD only (AES-GCM, ChaCha20-Poly1305); no RSA key exchange,
  no CBC, no SHA-1 MACs, no PSK/SRP/anonymous;
* TLS 1.3 suites: the library defaults (all AEAD);
* no compression, no renegotiation, no session tickets, server cipher preference off for TLS 1.3;
* optional mutual TLS: when ``client_ca`` is given, a client certificate is REQUIRED and verified.

The private key file must be a regular file, not a symlink, owned by the current effective user and not
readable by group or others. The certificate must not be expired at load time.

This module only builds contexts. It does not decide where TLS terminates: see the F04.02 deployment report.
"""
from __future__ import annotations

import datetime as _dt
import os
import ssl
import stat
from dataclasses import dataclass

TLS12_SUITES = ":".join([
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
])


class TLSPolicyError(ValueError):
    """Raised when key material or certificates do not meet the policy. Message is safe to log."""


@dataclass(frozen=True)
class TLSFiles:
    certfile: str
    keyfile: str
    client_ca: str | None = None


def check_private_key_file(path: str, *, expected_uid: int | set[int] | None = None) -> None:
    """Refuse a key that is a symlink, not a regular file, group/other-accessible, or foreign-owned.

    ``expected_uid`` may be a set (for example {0, service_uid} when a root-started launcher reads the key
    before dropping privileges)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError as e:
        raise TLSPolicyError(f"TLS_KEY_MISSING: {path}") from e
    if stat.S_ISLNK(st.st_mode):
        raise TLSPolicyError(f"TLS_KEY_SYMLINK: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise TLSPolicyError(f"TLS_KEY_NOT_REGULAR: {path}")
    if st.st_mode & 0o077:
        raise TLSPolicyError(f"TLS_KEY_MODE_TOO_OPEN: {path} mode {stat.S_IMODE(st.st_mode):04o} (need 0600 or 0400)")
    allowed = {os.geteuid()} if expected_uid is None else (
        {expected_uid} if isinstance(expected_uid, int) else set(expected_uid))
    if st.st_uid not in allowed:
        raise TLSPolicyError(f"TLS_KEY_FOREIGN_OWNER: {path} uid {st.st_uid} (allowed {sorted(allowed)})")


def _check_certificate_validity(certfile: str, now: _dt.datetime | None = None) -> None:
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - cryptography is a product dependency
        return
    with open(certfile, "rb") as fh:
        data = fh.read()
    try:
        cert = x509.load_pem_x509_certificates(data)[0]
    except (ValueError, IndexError) as e:
        raise TLSPolicyError(f"TLS_CERT_UNPARSEABLE: {certfile}") from e
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now < cert.not_valid_before_utc:
        raise TLSPolicyError(f"TLS_CERT_NOT_YET_VALID: {certfile}")
    if now > cert.not_valid_after_utc:
        raise TLSPolicyError(f"TLS_CERT_EXPIRED: {certfile}")


def server_context(files: TLSFiles, *, expected_key_uid: int | set[int] | None = None) -> ssl.SSLContext:
    check_private_key_file(files.keyfile, expected_uid=expected_key_uid)
    _check_certificate_validity(files.certfile)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_ciphers(TLS12_SUITES)
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION | ssl.OP_NO_TICKET
    ctx.options |= ssl.OP_SINGLE_ECDH_USE
    try:
        ctx.load_cert_chain(files.certfile, files.keyfile)
    except ssl.SSLError as e:
        raise TLSPolicyError(f"TLS_CERT_KEY_MISMATCH_OR_INVALID: {e.reason}") from e
    if files.client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=files.client_ca)
    else:
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def describe(ctx: ssl.SSLContext) -> dict:
    """Observable policy facts for evidence (not a substitute for a handshake test)."""
    return {
        "minimum_version": ctx.minimum_version.name,
        "maximum_version": ctx.maximum_version.name,
        "tls12_suites": sorted(c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2"),
        "tls13_suites": sorted(c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.3"),
        "no_compression": bool(ctx.options & ssl.OP_NO_COMPRESSION),
        "no_renegotiation": bool(ctx.options & ssl.OP_NO_RENEGOTIATION),
        "no_tickets": bool(ctx.options & ssl.OP_NO_TICKET),
        "client_cert_required": ctx.verify_mode == ssl.CERT_REQUIRED,
        "openssl": ssl.OPENSSL_VERSION,
    }
