"""Canonical asset identification and as-of alias resolution (M04 CAP-04-01/02, IF-04, ENT-ASSET).

Domain rules only; persistence and authorization live in ``store`` and ``service``. This module does not
create identities or tenants: an asset is ``(tenant_id, asset_id, version)`` inside the product tenant, and
every alias is an *untrusted hint* that is normalized, typed and bounded before it is compared.

* Uniqueness is per tenant, asset type, alias kind and effective interval.
* An alias that overlaps another asset's alias in the same interval is recorded as DISPUTED, never merged,
  and resolution over that interval returns CONFLICTING with the competing permitted references.
* Historical alias revisions are kept; a later revision never rewrites an earlier resolution.
* Source-to-asset attribution is *attributed context*, separate from proof of origin.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from dataclasses import dataclass

ASSET_TYPES = ("HOST", "NETWORK_DEVICE", "CLOUD_RESOURCE", "APPLICATION", "IDENTITY_STORE", "LOG_SOURCE", "OTHER")
ALIAS_KINDS = ("HOSTNAME", "FQDN", "IPV4", "IPV6", "MAC", "SERIAL", "CLOUD_ID", "LABEL")
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_MAC = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")
_TOKEN = re.compile(r"^[A-Za-z0-9._:/@+-]{1,256}$")


class AliasError(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def normalize_alias(kind: str, value: str) -> str:
    if kind not in ALIAS_KINDS:
        raise AliasError("ALIAS_KIND_UNSUPPORTED")
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(c) < 0x21 or ord(c) == 0x7f
                                                                           for c in value):
        raise AliasError("ALIAS_VALUE_INVALID")
    v = value.strip()
    if kind in ("HOSTNAME", "FQDN"):
        v = v.lower().rstrip(".")
        if not _HOST.match(v) or (kind == "FQDN" and "." not in v):
            raise AliasError("ALIAS_VALUE_INVALID")
        return v
    if kind in ("IPV4", "IPV6"):
        try:
            ip = ipaddress.ip_address(v)
        except ValueError as e:
            raise AliasError("ALIAS_VALUE_INVALID") from e
        if (kind == "IPV4") != (ip.version == 4):
            raise AliasError("ALIAS_VALUE_INVALID")
        return ip.compressed
    if kind == "MAC":
        v = v.lower()
        if not _MAC.match(v):
            raise AliasError("ALIAS_VALUE_INVALID")
        return v.replace("-", ":")
    if not _TOKEN.match(v):
        raise AliasError("ALIAS_VALUE_INVALID")
    return v.upper() if kind == "SERIAL" else v


@dataclass(frozen=True)
class AliasRevision:
    alias_id: str
    asset_id: str
    asset_type: str
    kind: str
    value: str                          # normalized
    valid_from: dt.datetime
    valid_to: dt.datetime | None        # exclusive; None = open
    status: str                         # ACTIVE / DISPUTED / RETIRED
    revision: int

    def covers(self, at: dt.datetime) -> bool:
        return self.valid_from <= at and (self.valid_to is None or at < self.valid_to)

    def overlaps(self, start: dt.datetime, end: dt.datetime | None) -> bool:
        a_end = self.valid_to or dt.datetime.max.replace(tzinfo=dt.timezone.utc)
        b_end = end or dt.datetime.max.replace(tzinfo=dt.timezone.utc)
        return self.valid_from < b_end and start < a_end

    def ref(self) -> dict:
        return {"alias_id": self.alias_id, "asset_id": self.asset_id, "revision": self.revision,
                "status": self.status, "valid_from": self.valid_from.isoformat(),
                "valid_to": self.valid_to.isoformat() if self.valid_to else None}


def registration_disposition(existing: list[AliasRevision], *, asset_id: str, asset_type: str, kind: str,
                             value: str, valid_from: dt.datetime, valid_to: dt.datetime | None
                             ) -> tuple[str, list[dict]]:
    """Return (ACTIVE | DISPUTED | DUPLICATE, competing refs) for a proposed alias revision."""
    if valid_to is not None and valid_to <= valid_from:
        raise AliasError("ALIAS_INTERVAL_EMPTY")
    competing, same = [], []
    for a in existing:
        if a.kind != kind or a.value != value or a.asset_type != asset_type or a.status == "RETIRED":
            continue
        if not a.overlaps(valid_from, valid_to):
            continue
        (same if a.asset_id == asset_id else competing).append(a)
    if competing:
        return "DISPUTED", [a.ref() for a in competing]
    if any(a.valid_from == valid_from and a.valid_to == valid_to for a in same):
        return "DUPLICATE", [a.ref() for a in same]
    return "ACTIVE", []


def resolve(aliases: list[AliasRevision], *, kind: str, value: str, at: dt.datetime,
            asset_type: str | None = None) -> dict:
    """As-of resolution. Never merges assets; returns every eligible competing reference."""
    if at.tzinfo is None:
        raise AliasError("RESOLUTION_TIME_NEEDS_OFFSET")
    hits = [a for a in aliases if a.kind == kind and a.value == value and a.status != "RETIRED" and a.covers(at)
            and (asset_type is None or a.asset_type == asset_type)]
    assets = {a.asset_id for a in hits}
    disputed = [a for a in hits if a.status == "DISPUTED"]
    if not hits:
        status = "UNRESOLVED"
    elif len(assets) == 1 and not disputed:
        status = "RESOLVED"
    else:
        status = "CONFLICTING"
    return {"status": status, "as_of": at.isoformat(), "alias_kind": kind, "alias_value": value,
            "candidates": sorted((a.ref() for a in hits), key=lambda r: (r["asset_id"], r["revision"])),
            "asset_id": next(iter(assets)) if status == "RESOLVED" else None}
