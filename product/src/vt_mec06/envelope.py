"""Authenticated, bounded collector submission envelopes (M05 CAP-05-02, IF-05/IF-06, SC-01, SC-09, SC-12).

A collector signs the exact RFC 8785 (JCS) bytes of a small envelope with its enrolled Ed25519 key:

    signature = Ed25519(sk, b"VERITRACE/COLLECTOR-SUBMISSION/v1\\x00" || JCS(envelope))

The receiver accepts only the canonical bytes it verified (a non-canonical but equivalent rendering is
refused, so two parsers can never disagree about what was signed), parses them with the strict JCS parser
(duplicate members, non-finite numbers, BOM and invalid UTF-8 are refused) and validates every field against
a closed schema before anything else happens. The payload is bound by digest and size; the payload bytes
themselves travel separately and are hashed by the receiver.

Envelope kinds: DATA (evidence bytes), HEARTBEAT (liveness, no payload) and RESTART (signed restart evidence
proposing a new epoch). The envelope is transport authentication of the collector; it is *not* the M07
evidence manifest, which the product still seals after durable acceptance.

Keys here are synthetic laboratory keys. Generating, storing or distributing production collector
credentials is PD-01/PD-03/PD-04 territory and is not implemented.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from veritrace_math import jcs

from .policy import LAB_BOUNDS

SCHEMA = "veritrace.collector-submission/v1"
DOMAIN = b"VERITRACE/COLLECTOR-SUBMISSION/v1\x00"
KINDS = ("DATA", "HEARTBEAT", "RESTART")
RESTART_REASONS = ("COLLECTOR_RESTART", "SOURCE_RESET", "SPOOL_LOSS", "CREDENTIAL_ROTATION", "UNKNOWN")

SOURCE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")   # same domain as product vt.intake.source_id
STREAM_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
ACQ_RE = re.compile(r"^[A-Za-z0-9._:-]{8,64}$")
MEDIA_RE = re.compile(r"^[a-z0-9!#$&^_.+-]{1,63}/[a-z0-9!#$&^_.+-]{1,63}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class EnvelopeError(ValueError):
    """Typed, non-revealing rejection. ``reason`` is a stable code safe to return to the collector."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def fingerprint(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise EnvelopeError("PUBLIC_KEY_LENGTH")
    return hashlib.sha256(b"VERITRACE/COLLECTOR-KEY/v1\x00" + public_key).hexdigest()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str, *, max_len: int) -> bytes:
    if not isinstance(text, str) or len(text) > (max_len * 4) // 3 + 4 or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise EnvelopeError("ENCODING")
    try:
        out = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as e:
        raise EnvelopeError("ENCODING") from e
    if len(out) > max_len:
        raise EnvelopeError("ENVELOPE_TOO_LARGE")
    return out


# ------------------------------------------------------------------ synthetic collector key (lab only)
class LabCollectorKey:
    """Synthetic Ed25519 collector key for laboratory fixtures. Never use for real endpoints."""

    def __init__(self, sk: Ed25519PrivateKey | None = None):
        self._sk = sk or Ed25519PrivateKey.generate()
        self.public_key = self._sk.public_key().public_bytes(serialization.Encoding.Raw,
                                                             serialization.PublicFormat.Raw)
        self.fingerprint = fingerprint(self.public_key)

    def sign(self, canonical: bytes) -> bytes:
        return self._sk.sign(DOMAIN + canonical)

    def sign_domain(self, domain: bytes, data: bytes) -> bytes:
        if not domain.endswith(b"\x00") or domain == DOMAIN:
            raise ValueError("a distinct, NUL-terminated domain is required")
        return self._sk.sign(domain + data)


# ------------------------------------------------------------------ validation helpers
def _int(v: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not v.is_integer()):
        raise EnvelopeError(f"FIELD_TYPE:{name}")
    n = int(v)
    if not lo <= n <= hi:
        raise EnvelopeError(f"FIELD_RANGE:{name}")
    return n


def _opt_int(v: Any, name: str, lo: int, hi: int) -> int | None:
    return None if v is None else _int(v, name, lo, hi)


def _str(v: Any, name: str, pattern: re.Pattern) -> str:
    if not isinstance(v, str) or not pattern.match(v):
        raise EnvelopeError(f"FIELD_FORMAT:{name}")
    return v


def _uuid(v: Any, name: str) -> str:
    try:
        u = uuid.UUID(v) if isinstance(v, str) else None
    except ValueError:
        u = None
    if u is None or str(u) != v:
        raise EnvelopeError(f"FIELD_FORMAT:{name}")
    return v


def _time(v: Any, name: str) -> dt.datetime | None:
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > 40:
        raise EnvelopeError(f"FIELD_FORMAT:{name}")
    try:
        t = dt.datetime.fromisoformat(v)
    except ValueError as e:
        raise EnvelopeError(f"FIELD_FORMAT:{name}") from e
    if t.tzinfo is None:
        raise EnvelopeError(f"FIELD_FORMAT:{name}")
    return t


def _closed(obj: Any, name: str, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(obj, dict):
        raise EnvelopeError(f"FIELD_TYPE:{name}")
    keys = set(obj)
    if not required <= keys:
        raise EnvelopeError(f"FIELD_MISSING:{name}")
    if keys - required - optional:
        raise EnvelopeError(f"FIELD_UNKNOWN:{name}")
    return obj


_TOP = {"schema", "kind", "tenant_id", "collector_id", "enrollment_version", "source_id", "stream_id",
        "profile_version", "epoch_no", "sequence", "acquisition_id", "payload", "clocks"}


@dataclass(frozen=True)
class Submission:
    """A verified-shape envelope. ``canonical`` are the exact signed bytes."""

    kind: str
    tenant_id: str
    collector_id: str
    enrollment_version: int
    source_id: str
    stream_id: str
    profile_version: int
    epoch_no: int
    sequence: int | None
    acquisition_id: str
    payload_sha256: bytes | None
    payload_size: int | None
    media_type: str | None
    acquired_at_claimed: dt.datetime | None
    emitted_at_claimed: dt.datetime | None
    restart: dict | None
    canonical: bytes

    @property
    def envelope_sha256(self) -> bytes:
        return hashlib.sha256(self.canonical).digest()


def build(**fields) -> dict:
    """Collector-side helper: produce the envelope object (validated by ``parse_object``)."""
    env = {"schema": SCHEMA, "payload": None, "sequence": None,
           "clocks": {"acquired_at_claimed": None, "emitted_at_claimed": None}}
    env.update(fields)
    parse_object(env, canonical=jcs.canonicalize_value(env))
    return env


def sign(env: dict, key: LabCollectorKey) -> tuple[bytes, bytes]:
    canonical = jcs.canonicalize_value(env)
    if len(canonical) > LAB_BOUNDS["envelope_max_bytes"]:
        raise EnvelopeError("ENVELOPE_TOO_LARGE")
    return canonical, key.sign(canonical)


def parse_object(obj: Any, *, canonical: bytes) -> Submission:
    maxseq = LAB_BOUNDS["sequence_max"]
    o = _closed(obj, "envelope", _TOP | ({"restart"} if isinstance(obj, dict) and obj.get("kind") == "RESTART"
                                         else set()))
    if o["schema"] != SCHEMA:
        raise EnvelopeError("SCHEMA_UNSUPPORTED")
    kind = o["kind"]
    if kind not in KINDS:
        raise EnvelopeError("FIELD_FORMAT:kind")
    clocks = _closed(o["clocks"], "clocks", {"acquired_at_claimed", "emitted_at_claimed"})
    payload = o["payload"]
    psha = psize = media = None
    if kind == "DATA":
        p = _closed(payload, "payload", {"sha256", "size", "media_type"})
        psha = bytes.fromhex(_str(p["sha256"], "payload.sha256", HEX64))
        psize = _int(p["size"], "payload.size", 0, LAB_BOUNDS["payload_max_bytes"])
        media = _str(p["media_type"], "payload.media_type", MEDIA_RE)
    elif payload is not None:
        raise EnvelopeError("PAYLOAD_NOT_PERMITTED")
    restart = None
    if kind == "RESTART":
        r = _closed(o["restart"], "restart", {"prior_epoch_no", "prior_last_sequence", "new_epoch_no", "reason",
                                              "observed_at_claimed"})
        restart = {
            "prior_epoch_no": _opt_int(r["prior_epoch_no"], "restart.prior_epoch_no", 1, 1 << 31),
            "prior_last_sequence": _opt_int(r["prior_last_sequence"], "restart.prior_last_sequence", 0, maxseq),
            "new_epoch_no": _int(r["new_epoch_no"], "restart.new_epoch_no", 1, 1 << 31),
            "reason": r["reason"] if r["reason"] in RESTART_REASONS else None,
            "observed_at_claimed": r["observed_at_claimed"],
        }
        if restart["reason"] is None:
            raise EnvelopeError("FIELD_FORMAT:restart.reason")
        _time(r["observed_at_claimed"], "restart.observed_at_claimed")
        if restart["prior_epoch_no"] is not None and restart["new_epoch_no"] <= restart["prior_epoch_no"]:
            raise EnvelopeError("EPOCH_NOT_INCREASING")
    seq = _opt_int(o["sequence"], "sequence", 0, maxseq)
    if kind == "RESTART" and seq is not None:
        raise EnvelopeError("SEQUENCE_NOT_PERMITTED")
    return Submission(
        kind=kind, tenant_id=_uuid(o["tenant_id"], "tenant_id"), collector_id=_uuid(o["collector_id"], "collector_id"),
        enrollment_version=_int(o["enrollment_version"], "enrollment_version", 1, 1 << 31),
        source_id=_str(o["source_id"], "source_id", SOURCE_RE), stream_id=_str(o["stream_id"], "stream_id", STREAM_RE),
        profile_version=_int(o["profile_version"], "profile_version", 1, 1 << 31),
        epoch_no=_int(o["epoch_no"], "epoch_no", 1, 1 << 31), sequence=seq,
        acquisition_id=_str(o["acquisition_id"], "acquisition_id", ACQ_RE),
        payload_sha256=psha, payload_size=psize, media_type=media,
        acquired_at_claimed=_time(clocks["acquired_at_claimed"], "clocks.acquired_at_claimed"),
        emitted_at_claimed=_time(clocks["emitted_at_claimed"], "clocks.emitted_at_claimed"),
        restart=restart, canonical=canonical)


def parse_and_verify(canonical: bytes, signature: bytes, public_key: bytes) -> Submission:
    """Receiver side. Order: bound, signature over exact bytes, strict parse, canonical identity, schema."""
    if len(canonical) > LAB_BOUNDS["envelope_max_bytes"]:
        raise EnvelopeError("ENVELOPE_TOO_LARGE")
    if len(signature) != 64:
        raise EnvelopeError("SIGNATURE_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + canonical)
    except (InvalidSignature, ValueError) as e:
        raise EnvelopeError("SIGNATURE_INVALID") from e
    try:
        obj = jcs.parse_strict(canonical)
    except jcs.JCSError as e:
        raise EnvelopeError("ENVELOPE_MALFORMED") from e
    try:
        if jcs.canonicalize_value(obj) != canonical:
            raise EnvelopeError("ENVELOPE_NOT_CANONICAL")
    except jcs.JCSError as e:
        raise EnvelopeError("ENVELOPE_MALFORMED") from e
    return parse_object(obj, canonical=canonical)


def peek_identity(canonical: bytes) -> tuple[str, str, int]:
    """Read (tenant_id, collector_id, enrollment_version) *before* signature verification, only to select the
    enrolled key. Nothing read here is trusted; the full check runs in ``parse_and_verify``."""
    if len(canonical) > LAB_BOUNDS["envelope_max_bytes"]:
        raise EnvelopeError("ENVELOPE_TOO_LARGE")
    try:
        obj = jcs.parse_strict(canonical)
    except jcs.JCSError as e:
        raise EnvelopeError("ENVELOPE_MALFORMED") from e
    if not isinstance(obj, dict):
        raise EnvelopeError("ENVELOPE_MALFORMED")
    return (_uuid(obj.get("tenant_id"), "tenant_id"), _uuid(obj.get("collector_id"), "collector_id"),
            _int(obj.get("enrollment_version"), "enrollment_version", 1, 1 << 31))
