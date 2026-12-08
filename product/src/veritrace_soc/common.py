"""Shared validation, identity, time and digest helpers (no clock reads, no network)."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid
from typing import Any, Callable, Iterable

from veritrace.errors import BadRequest
from veritrace_math import jcs

UTC = dt.timezone.utc
NAMESPACE = uuid.UUID("6f1c7d2e-5b8a-5c33-9a0e-2d4f9b7c1e60")  # SOC-CTI.01 deterministic identity namespace
MAX_ID = 256
MAX_TEXT = 4000
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+#|=-]{0,255}")
_RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})")

Clock = Callable[[], dt.datetime]


def system_clock() -> dt.datetime:
    return dt.datetime.now(UTC)


class ValidationFailed(BadRequest):
    code = "VALIDATION_FAILED"

    def __init__(self, reasons: Iterable[str], message: str | None = None):
        reasons = sorted(set(reasons))
        super().__init__(message or "The input failed validation.", detail={"reason": ",".join(reasons)})
        self.reasons = tuple(reasons)


def require_id(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValidationFailed([f"INVALID_{what.upper()}"])
    return value


def require_text(value: Any, what: str, *, max_len: int = MAX_TEXT, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise ValidationFailed([f"INVALID_{what.upper()}"])
    if any(ord(c) < 0x20 and c not in "\n\t" for c in value) or "\x7f" in value:
        raise ValidationFailed([f"INVALID_{what.upper()}"])
    return value


def require_enum(value: Any, allowed: Iterable[str], what: str) -> str:
    allowed = frozenset(allowed)
    if not isinstance(value, str) or value not in allowed:
        raise ValidationFailed([f"INVALID_{what.upper()}"])
    return value


def require_aware(value: Any, what: str) -> dt.datetime:
    if not isinstance(value, dt.datetime) or value.tzinfo is None:
        raise ValidationFailed([f"INVALID_{what.upper()}"])
    return value.astimezone(UTC)


def parse_rfc3339(value: Any) -> dt.datetime | None:
    """Strict RFC 3339 with explicit offset; returns aware UTC or None. Never guesses a zone."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    m = _RFC3339.fullmatch(value)
    if not m:
        return None
    frac = (m.group(7) or "")[1:]
    micro = int((frac + "000000")[:6]) if frac else 0
    try:
        base = dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)),
                           int(m.group(6)), micro)
    except ValueError:
        return None
    z = m.group(8)
    if z == "Z":
        tz = UTC
    else:
        sign = 1 if z[0] == "+" else -1
        hh, mm = int(z[1:3]), int(z[4:6])
        if hh > 23 or mm > 59:
            return None
        tz = dt.timezone(sign * dt.timedelta(hours=hh, minutes=mm))
    return base.replace(tzinfo=tz).astimezone(UTC)


def iso(t: dt.datetime | None) -> str | None:
    return None if t is None else t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def to_ms(t: dt.datetime) -> int:
    return int(t.timestamp() * 1000)


def strict_json(data: bytes | str) -> Any:
    """Parse at the strict C01 JCS boundary (no duplicate members, BOM, lone surrogates, non-finite or
    silently-rounded numbers), then return the value with JSON integers kept as Python ``int``.

    ``veritrace_math.jcs.parse_strict`` returns every number as a double (I-JSON); STIX ``confidence``,
    TAXII counts and stream sequence numbers are integers, so the accepted text is re-read with integers
    preserved. Both reads see the same accepted text.
    """
    jcs.parse_strict(data)
    import json as _json
    return _json.loads(data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data)


def canonical(value: Any) -> bytes:
    """RFC 8785 canonical bytes via the qualified C01 JCS engine (veritrace_math.jcs)."""
    return jcs.canonicalize_value(value)


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def bytes_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def stable_id(*parts: Any) -> str:
    """Deterministic UUIDv5 over the JCS encoding of the identity parts (idempotency keys)."""
    return str(uuid.uuid5(NAMESPACE, canonical([str(p) if not isinstance(p, (int, str)) else p for p in parts])
                          .decode("utf-8")))


def new_id() -> str:
    return str(uuid.uuid4())
