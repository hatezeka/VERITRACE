"""Observable normalization reusing the qualified B02 validators (veritrace_b02, byte-identical vendor).

Normalization is syntactic. A normalized value is well-formed, not malicious. The B02 validation state is
kept beside the value; a reserved or unlisted TLD (RFC 2606 ``.invalid``, ``.example``) keeps its B02
``REJECTED`` state but still normalizes structurally so exact matching remains deterministic.
"""

from __future__ import annotations

import ipaddress
import re

from veritrace_b02.indicators import refang, validate_domain
from veritrace_b02.stix_export import sco_id

OBSERVABLE_TYPES = ("domain-name", "ipv4-addr", "ipv6-addr", "url", "email-addr", "file:SHA-256", "file:SHA-1",
                    "file:MD5")
HASH_LEN = {"SHA-256": 64, "SHA-1": 40, "MD5": 32}
_HEX = re.compile(r"[0-9a-f]+")


def normalize_domain(value: str) -> tuple[str | None, dict]:
    if not isinstance(value, str) or not 0 < len(value) <= 253 or any(c.isspace() for c in value):
        return None, {"state": "REJECTED", "reasons": ["NOT_A_DOMAIN_STRING"]}
    state, norm, reasons, _attrs = validate_domain(refang(value))
    if norm:
        return norm, {"state": state, "reasons": list(reasons)}
    d = value.rstrip(".").lower()
    labels = d.split(".")
    if len(labels) < 2 or any(not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return None, {"state": "REJECTED", "reasons": list(reasons)}
    try:
        ascii_d = ".".join(lbl if lbl.isascii() else lbl.encode("idna").decode("ascii") for lbl in labels)
    except UnicodeError:
        return None, {"state": "REJECTED", "reasons": list(reasons) + ["INVALID_IDNA_LABEL"]}
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", ascii_d):
        return None, {"state": "REJECTED", "reasons": list(reasons)}
    return ascii_d, {"state": state, "reasons": list(reasons) + ["STRUCTURAL_NORMALIZATION_ONLY"]}


def normalize_email(value: str) -> str | None:
    if not isinstance(value, str) or value.count("@") != 1 or len(value) > 320:
        return None
    local, dom = value.split("@")
    nd, _ = normalize_domain(dom)
    if not local or len(local) > 64 or nd is None or any(c.isspace() for c in local):
        return None
    return f"{local}@{nd}"


def normalize(obs_type: str, value) -> tuple[str | None, dict]:
    """Return (canonical value, validation) for a supported observable type."""
    if obs_type == "domain-name":
        return normalize_domain(value)
    if obs_type in ("ipv4-addr", "ipv6-addr"):
        try:
            ip = ipaddress.ip_address(value) if isinstance(value, str) else None
        except ValueError:
            ip = None
        if ip is None or (ip.version == 4) != (obs_type == "ipv4-addr"):
            return None, {"state": "REJECTED", "reasons": ["INVALID_IP"]}
        return str(ip), {"state": "VALID", "reasons": []}
    if obs_type == "url":
        if isinstance(value, str) and 0 < len(value) <= 4096 and re.match(r"(?i)^[a-z][a-z0-9+.-]*://", value) \
                and not any(c.isspace() for c in value):
            return value, {"state": "VALID", "reasons": []}
        return None, {"state": "REJECTED", "reasons": ["INVALID_URL"]}
    if obs_type == "email-addr":
        n = normalize_email(value)
        return n, {"state": "VALID" if n else "REJECTED", "reasons": [] if n else ["INVALID_EMAIL"]}
    if obs_type.startswith("file:"):
        alg = obs_type.split(":", 1)[1]
        v = value.lower() if isinstance(value, str) else None
        if v is not None and len(v) == HASH_LEN.get(alg, -1) and _HEX.fullmatch(v):
            return v, {"state": "VALID", "reasons": []}
        return None, {"state": "REJECTED", "reasons": ["INVALID_HASH"]}
    return None, {"state": "REJECTED", "reasons": ["UNSUPPORTED_OBSERVABLE_TYPE"]}


def deterministic_sco_id(obs_type: str, canonical_value: str) -> str:
    """STIX 2.1 §2.9 deterministic SCO id (B02 ``sco_id``: UUIDv5 over JCS ID-contributing properties)."""
    if obs_type.startswith("file:"):
        return sco_id("file", {"hashes": {obs_type.split(":", 1)[1]: canonical_value}})
    return sco_id(obs_type, {"value": canonical_value})


# Normalized event field -> observable type used for event-to-intelligence correlation.
EVENT_FIELD_OBSERVABLE = {
    "source.ip": None, "destination.ip": None,        # resolved to ipv4-addr / ipv6-addr by value
    "dns.question.name": "domain-name", "url.domain": "domain-name", "url.full": "url",
    "email.from": "email-addr", "file.sha256": "file:SHA-256", "file.sha1": "file:SHA-1", "file.md5": "file:MD5",
}


def event_field_observable(field: str, value) -> str | None:
    if field not in EVENT_FIELD_OBSERVABLE:
        return None
    t = EVENT_FIELD_OBSERVABLE[field]
    if t is None and isinstance(value, str):
        try:
            return "ipv4-addr" if ipaddress.ip_address(value).version == 4 else "ipv6-addr"
        except ValueError:
            return None
    return t
