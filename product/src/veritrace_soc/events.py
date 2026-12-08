"""Validated normalized security events (ENT-EVENT, M13/M06 boundary; CAP-13-01, US-M13-001).

A normalized event is a *revision* derived from an exact raw record by an exact source profile version.
Field values are source claims. Source time and receipt time are kept apart with a clock-quality label;
an absent or unparseable mapped field stays ``None`` with a recorded parse issue, never a default value.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from veritrace.errors import StateNotReady
from veritrace_math import jcs

from . import authz
from .audit import AuditSink
from .common import (UTC, strict_json, ValidationFailed, bytes_digest, digest, iso, parse_rfc3339, require_aware, require_enum,
                     require_id, stable_id)
from .model import CLOCK_QUALITY, Actor, EvidenceRef, SourceAttribution, Uncertainty
from .store import MemoryRepository, page

MAX_PAYLOAD = 64 * 1024
MAX_DEPTH = 16
MAX_WINDOW = dt.timedelta(days=31)
_PATH = re.compile(r"[A-Za-z0-9_@$-]{1,64}(\.[A-Za-z0-9_@$-]{1,64}){0,7}")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_HEX = re.compile(r"[0-9a-fA-F]+")

OUTCOMES = ("VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE")

# Canonical normalized field catalogue (ECS-style names) -> value type.
FIELD_TYPES: dict[str, str] = {
    "event.type": "token", "event.action": "token", "event.outcome": "event_outcome",
    "user.name": "text", "user.id": "text", "host.name": "text", "host.id": "text",
    "source.ip": "ip", "destination.ip": "ip", "destination.port": "port",
    "dns.question.name": "domain", "url.full": "url", "url.domain": "domain", "email.from": "email",
    "file.name": "text", "file.sha256": "sha256", "file.sha1": "sha1", "file.md5": "md5",
    "process.name": "text", "privilege.change": "token", "config.change": "token",
    "integrity.outcome": "verifier_outcome", "signature.outcome": "verifier_outcome",
    "evidence.id": "text",
}


def _coerce(kind: str, v: Any) -> tuple[Any, str | None]:
    """Return (normalized value, issue code). Never invents a value."""
    if v is None:
        return None, "FIELD_NULL"
    if kind == "text":
        if isinstance(v, str) and 0 < len(v) <= 1024 and "\x00" not in v:
            return v, None
        return None, "TYPE_MISMATCH"
    if kind == "token":
        if isinstance(v, str) and _TOKEN.fullmatch(v):
            return v.lower(), None
        return None, "TYPE_MISMATCH"
    if kind == "event_outcome":
        if isinstance(v, str) and v.lower() in ("success", "failure", "unknown"):
            return v.lower(), None
        return None, "UNKNOWN_VOCABULARY"
    if kind == "verifier_outcome":
        if isinstance(v, str) and v.upper() in OUTCOMES:
            return v.upper(), None
        return None, "UNKNOWN_VOCABULARY"
    if kind == "ip":
        if isinstance(v, str):
            try:
                return str(ipaddress.ip_address(v)), None
            except ValueError:
                pass
        return None, "INVALID_IP"
    if kind == "port":
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 65535:
            return v, None
        return None, "INVALID_PORT"
    if kind in ("sha256", "sha1", "md5"):
        n = {"sha256": 64, "sha1": 40, "md5": 32}[kind]
        if isinstance(v, str) and len(v) == n and _HEX.fullmatch(v):
            return v.lower(), None
        return None, "INVALID_HASH"
    if kind == "domain":
        from .observables import normalize_domain
        if isinstance(v, str):
            norm, _state = normalize_domain(v)
            if norm:
                return norm, None
        return None, "INVALID_DOMAIN"
    if kind == "url":
        if isinstance(v, str) and 0 < len(v) <= 4096 and re.match(r"(?i)^[a-z][a-z0-9+.-]*://", v) \
                and not any(c.isspace() for c in v):
            return v, None
        return None, "INVALID_URL"
    if kind == "email":
        from .observables import normalize_email
        if isinstance(v, str):
            norm = normalize_email(v)
            if norm:
                return norm, None
        return None, "INVALID_EMAIL"
    raise AssertionError(kind)


@dataclass(frozen=True)
class SourceProfile:
    """Approved, versioned source profile (ENT-SOURCE + parser profile). Immutable per version."""

    tenant_id: str
    source_id: str
    profile_id: str
    version: str
    field_map: dict[str, str]
    time_path: str | None
    time_format: str                     # rfc3339 | epoch_ms
    clock_declared: str                  # SYNCHRONIZED | RECEIPT_ONLY | UNKNOWN
    skew_tolerance_ms: int
    asset_path: str | None = None
    asset_aliases: dict[str, str] = field(default_factory=dict)
    stream_id: str | None = None
    sequence_path: str | None = None
    required_fields: tuple[str, ...] = ()
    epoch_path: str | None = None

    def validate(self) -> None:
        reasons = []
        for name, what in ((self.tenant_id, "tenant_id"), (self.source_id, "source_id"),
                           (self.profile_id, "profile_id"), (self.version, "profile_version")):
            try:
                require_id(name, what)
            except ValidationFailed as e:
                reasons += e.reasons
        if not isinstance(self.field_map, dict) or not 1 <= len(self.field_map) <= len(FIELD_TYPES):
            reasons.append("INVALID_FIELD_MAP")
        else:
            for k, p in self.field_map.items():
                if k not in FIELD_TYPES:
                    reasons.append("UNKNOWN_NORMALIZED_FIELD")
                if not isinstance(p, str) or not _PATH.fullmatch(p):
                    reasons.append("INVALID_SOURCE_PATH")
        for p in (self.time_path, self.asset_path, self.sequence_path, self.epoch_path):
            if p is not None and (not isinstance(p, str) or not _PATH.fullmatch(p)):
                reasons.append("INVALID_SOURCE_PATH")
        if self.time_format not in ("rfc3339", "epoch_ms"):
            reasons.append("INVALID_TIME_FORMAT")
        if self.clock_declared not in ("SYNCHRONIZED", "RECEIPT_ONLY", "UNKNOWN"):
            reasons.append("INVALID_CLOCK_DECLARATION")
        if not isinstance(self.skew_tolerance_ms, int) or isinstance(self.skew_tolerance_ms, bool) \
                or not 0 <= self.skew_tolerance_ms <= 3_600_000:
            reasons.append("INVALID_SKEW_TOLERANCE")
        if not isinstance(self.asset_aliases, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) for k, v in self.asset_aliases.items()):
            reasons.append("INVALID_ASSET_ALIASES")
        if (self.stream_id is None) != (self.sequence_path is None):
            reasons.append("STREAM_AND_SEQUENCE_PATH_TOGETHER")
        if any(f not in (self.field_map or {}) for f in self.required_fields):
            reasons.append("REQUIRED_FIELD_NOT_MAPPED")
        if reasons:
            raise ValidationFailed(reasons)

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["required_fields"] = list(self.required_fields)
        return d

    @staticmethod
    def from_dict(d: dict) -> "SourceProfile":
        d = dict(d)
        d["required_fields"] = tuple(d.get("required_fields", ()))
        return SourceProfile(**d)


@dataclass(frozen=True)
class RawRecord:
    tenant_id: str
    source_id: str
    observation_id: str
    receipt_time: dt.datetime
    payload: bytes
    evidence_ref: EvidenceRef | None = None
    collector_id: str | None = None


def _walk(obj: Any, path: str) -> tuple[bool, Any]:
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def _depth(v: Any, d: int = 0) -> int:
    if d > MAX_DEPTH:
        return d
    if isinstance(v, dict):
        return max([_depth(x, d + 1) for x in v.values()] or [d + 1])
    if isinstance(v, list):
        return max([_depth(x, d + 1) for x in v] or [d + 1])
    return d


def normalize(profile: SourceProfile, raw: RawRecord) -> dict:
    """Pure function: exact raw bytes + exact profile version -> normalized event revision content."""
    receipt = require_aware(raw.receipt_time, "receipt_time")
    issues: list[dict] = []
    fields: dict[str, Any] = {k: None for k in sorted(profile.field_map)}
    status = "PARSED"
    payload: Any = None
    if not isinstance(raw.payload, (bytes, bytearray)) or len(raw.payload) > MAX_PAYLOAD:
        status = "UNSUPPORTED"
        issues.append({"field": None, "path": None, "code": "PAYLOAD_SIZE_OR_TYPE"})
    else:
        try:
            payload = strict_json(bytes(raw.payload))
        except Exception:  # noqa: BLE001 - any parse failure is an UNSUPPORTED record, never an exception
            payload = None
        if not isinstance(payload, dict) or _depth(payload) > MAX_DEPTH:
            status = "UNSUPPORTED"
            issues.append({"field": None, "path": None, "code": "NOT_A_BOUNDED_JSON_OBJECT"})
            payload = None
    if payload is not None:
        for name in sorted(profile.field_map):
            path = profile.field_map[name]
            found, v = _walk(payload, path)
            if not found:
                issues.append({"field": name, "path": path, "code": "FIELD_ABSENT"})
                continue
            value, code = _coerce(FIELD_TYPES[name], v)
            fields[name] = value
            if code:
                issues.append({"field": name, "path": path, "code": code})
        # An optional mapped field absent from the record is recorded (FIELD_ABSENT) but is not a parse failure;
        # a present field that fails typed coercion, or an absent *required* field, makes the revision PARTIAL.
        if any(i["field"] and i["code"] != "FIELD_ABSENT" for i in issues):
            status = "PARTIAL"
        if any(fields.get(f) is None for f in profile.required_fields):
            status = "PARTIAL"
    # times: source and receipt kept separate
    source_time = None
    if payload is not None and profile.time_path:
        found, tv = _walk(payload, profile.time_path)
        if profile.time_format == "rfc3339":
            source_time = parse_rfc3339(tv) if found else None
        elif found and isinstance(tv, int) and not isinstance(tv, bool) and 0 <= tv < 10 ** 14:
            source_time = dt.datetime.fromtimestamp(tv / 1000, UTC)
        if source_time is None:
            issues.append({"field": "@time", "path": profile.time_path,
                           "code": "TIME_ABSENT" if not found else "TIME_UNPARSEABLE"})
            if status == "PARSED":
                status = "PARTIAL"
    skew_ms = None
    if profile.clock_declared == "UNKNOWN":
        clock = "UNKNOWN"
    elif source_time is None or profile.clock_declared == "RECEIPT_ONLY":
        clock = "RECEIPT_ONLY"
    else:
        skew_ms = int((source_time - receipt).total_seconds() * 1000)
        clock = "SKEWED" if abs(skew_ms) > profile.skew_tolerance_ms else "SYNCHRONIZED"
    effective, basis = (source_time, "SOURCE") if clock == "SYNCHRONIZED" else (receipt, "RECEIPT")
    # asset attribution (M04 alias history is the canonical owner; aliases here are the profile's snapshot)
    asset_id, resolution = None, "NOT_APPLICABLE"
    if profile.asset_path:
        resolution = "UNRESOLVED"
        if payload is not None:
            found, av = _walk(payload, profile.asset_path)
            if found and isinstance(av, str) and av in profile.asset_aliases:
                asset_id, resolution = profile.asset_aliases[av], "RESOLVED"
    epoch = None
    if payload is not None and profile.epoch_path:
        found, epv = _walk(payload, profile.epoch_path)
        epoch = epv if found and isinstance(epv, str) and 0 < len(epv) <= 128 else None
    sequence = None
    if payload is not None and profile.sequence_path:
        found, sv = _walk(payload, profile.sequence_path)
        if found and isinstance(sv, int) and not isinstance(sv, bool) and 0 <= sv < 2 ** 64:
            sequence = sv
        else:
            issues.append({"field": "@sequence", "path": profile.sequence_path, "code": "SEQUENCE_ABSENT_OR_INVALID"})
    reasons = []
    if status == "PARTIAL":
        reasons.append("PARTIAL_INPUT")
    if clock != "SYNCHRONIZED":
        reasons.append("TIMING_UNQUALIFIED")
    if resolution == "UNRESOLVED":
        reasons.append("ASSET_UNRESOLVED")
    attribution = SourceAttribution(profile.source_id, profile.profile_id, profile.version, raw.collector_id,
                                    asset_id, resolution)
    return {
        "status": status, "fields": fields,
        "field_sources": {k: profile.field_map[k] for k in sorted(profile.field_map)},
        "parse_issues": issues,
        "times": {"source_time": iso(source_time), "receipt_time": iso(receipt), "clock_quality": clock,
                  "skew_ms": skew_ms, "effective_time": iso(effective), "effective_basis": basis},
        "attribution": attribution.to_dict(),
        "stream": {"stream_id": profile.stream_id, "sequence": sequence, "epoch": epoch},
        "raw": {"digest": bytes_digest(bytes(raw.payload)) if isinstance(raw.payload, (bytes, bytearray)) else None,
                "size": len(raw.payload) if isinstance(raw.payload, (bytes, bytearray)) else None,
                "evidence_ref": raw.evidence_ref.to_dict() if raw.evidence_ref else None},
        "uncertainty": Uncertainty.from_reasons(reasons).to_dict(),
    }


@dataclass
class IngestResult:
    outcome: str        # ACCEPTED | DUPLICATE | NEW_REVISION | CONFLICT
    event: dict
    sequence_observation: dict | None = None


class EventService:
    """M13 event intake and query. Engine H is consulted through ``sequence_hook`` and ``coverage``."""

    def __init__(self, repo: MemoryRepository, audit: AuditSink, *,
                 sequence_hook: Callable[[Actor, dict], dict | None] | None = None,
                 coverage: Callable[[str, str, dt.datetime, dt.datetime], dict] | None = None,
                 on_event: Callable[[Actor, dict], None] | None = None):
        self.repo, self.audit = repo, audit
        self.sequence_hook, self.coverage, self.on_event = sequence_hook, coverage, on_event

    # -------------------------------------------------------------- profiles
    def register_profile(self, actor: Actor, profile: SourceProfile, *, correlation_id: str) -> dict:
        authz.require(actor, "soc.profile.manage")
        if profile.tenant_id != actor.tenant_id:
            raise ValidationFailed(["TENANT_MISMATCH"])
        profile.validate()
        key = f"{profile.source_id}@{profile.version}"
        with self.repo.transaction(actor.tenant_id) as tx:
            existing = tx.get("source_profile", key)
            if existing is not None:
                if existing["profile"] != profile.to_dict():
                    raise ValidationFailed(["PROFILE_VERSION_IMMUTABLE"])
                return existing
            for p in tx.scan("source_profile", lambda r: r["profile"]["source_id"] == profile.source_id
                             and r["state"] == "ACTIVE"):
                p["state"] = "SUPERSEDED"
                tx.update("source_profile", f"{p['profile']['source_id']}@{p['profile']['version']}", p,
                          expected_revision=p["revision"])
            rec = {"profile": profile.to_dict(), "state": "ACTIVE", "digest": digest(profile.to_dict()),
                   "approved_by": actor.principal_id}
            tx.insert("source_profile", key, rec)
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.profile.register",
                          resource_type="source_profile", resource_id=key, outcome="SUCCESS",
                          correlation_id=correlation_id, detail={"digest": rec["digest"]})
        return self.repo.read(actor.tenant_id, "source_profile", key)

    def active_profile(self, tenant_id: str, source_id: str) -> SourceProfile | None:
        rows = self.repo.scan(tenant_id, "source_profile",
                              lambda r: r["profile"]["source_id"] == source_id and r["state"] == "ACTIVE")
        return SourceProfile.from_dict(rows[0]["profile"]) if rows else None

    # ---------------------------------------------------------------- intake
    def ingest(self, actor: Actor, raw: RawRecord, *, correlation_id: str) -> IngestResult:
        authz.require(actor, "soc.event.ingest")
        if raw.tenant_id != actor.tenant_id:
            raise ValidationFailed(["TENANT_MISMATCH"])
        require_id(raw.source_id, "source_id")
        require_id(raw.observation_id, "observation_id")
        profile = self.active_profile(actor.tenant_id, raw.source_id)
        if profile is None:
            self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.event.ingest",
                              resource_type="source", resource_id=raw.source_id, outcome="HELD",
                              correlation_id=correlation_id, detail={"reason": "NO_APPROVED_PROFILE"})
            raise StateNotReady(detail={"reason": "NO_APPROVED_PROFILE"})
        content = normalize(profile, raw)
        event_id = stable_id("event", actor.tenant_id, raw.source_id, raw.observation_id)
        with self.repo.transaction(actor.tenant_id) as tx:
            revs, n = [], 1
            while (r := tx.get("event", f"{event_id}#{n}")) is not None:  # O(revisions), keyed probe
                revs.append(r)
                n += 1
            same_parser = [r for r in revs if r["parser"]["version"] == profile.version]
            if revs and revs[0]["raw"]["digest"] != content["raw"]["digest"]:
                conflict_id = stable_id("event-conflict", event_id, content["raw"]["digest"])
                if tx.get("event_conflict", conflict_id) is None:
                    tx.insert("event_conflict", conflict_id, {
                        "conflict_id": conflict_id, "event_id": event_id, "observation_id": raw.observation_id,
                        "original_digest": revs[0]["raw"]["digest"], "competing_digest": content["raw"]["digest"],
                        "recorded_at": iso(raw.receipt_time), "state": "OPEN"})
                outcome, ev = "CONFLICT", revs[-1]
            elif same_parser:
                outcome, ev = "DUPLICATE", same_parser[-1]
            else:
                n = (revs[-1]["event_revision"] + 1) if revs else 1
                ev = {"event_id": event_id, "event_revision": n, "tenant_id": actor.tenant_id,
                      "observation_id": raw.observation_id,
                      "parser": {"profile_id": profile.profile_id, "version": profile.version},
                      "state": "CURRENT", "superseded_by": None, **content}
                ev["digest"] = digest({k: ev[k] for k in ("event_id", "event_revision", "fields", "times",
                                                          "attribution", "raw", "status", "parse_issues")})
                ev["sequence_observation"] = None
                if self.sequence_hook is not None and content["stream"]["stream_id"] is not None:
                    ev["sequence_observation"] = self.sequence_hook(actor, ev)
                tx.insert("event", f"{event_id}#{n}", ev)
                for prev in revs:
                    if prev["state"] == "CURRENT":
                        prev["state"], prev["superseded_by"] = "SUPERSEDED", n
                        tx.update("event", f"{event_id}#{prev['event_revision']}", prev,
                                  expected_revision=prev["revision"])
                tx.enqueue("SOC_DETECT_EVALUATE", f"{event_id}#{n}", ev["digest"])
                outcome = "NEW_REVISION" if revs else "ACCEPTED"
                ev = tx.get("event", f"{event_id}#{n}")
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.event.ingest",
                          resource_type="event", resource_id=event_id, outcome=outcome,
                          correlation_id=correlation_id, detail={"status": ev["status"], "digest": ev["digest"]})
        if outcome in ("ACCEPTED", "NEW_REVISION") and self.on_event is not None:
            self.on_event(actor, ev)
        return IngestResult(outcome, ev, ev.get("sequence_observation"))

    # ----------------------------------------------------------------- reads
    def get(self, actor: Actor, event_id: str, revision: int | None = None) -> dict:
        authz.require(actor, "soc.event.read", resource_scoped=True)
        rows = self.repo.scan(actor.tenant_id, "event", lambda r: r["event_id"] == event_id)
        if not rows:
            from veritrace.errors import NotVisible
            raise NotVisible()
        rows.sort(key=lambda r: r["event_revision"])
        if revision is None:
            return rows[-1]
        for r in rows:
            if r["event_revision"] == revision:
                return r
        from veritrace.errors import NotVisible
        raise NotVisible()

    def query(self, actor: Actor, *, start: dt.datetime, end: dt.datetime, filters: dict | None = None,
              source_ids: list[str] | None = None, include_superseded: bool = False, limit: int = 50,
              cursor: str | None = None, correlation_id: str = "-") -> dict:
        """Bounded, tenant-scoped query. Authorization and tenant scope apply before filtering and ordering.

        The response states what was searched (window, sources, filters, profile versions) and the coverage of
        each in-scope source; an empty result under incomplete coverage is labelled, never a clean negative.
        """
        authz.require(actor, "soc.event.read")
        start, end = require_aware(start, "start"), require_aware(end, "end")
        if not start < end or end - start > MAX_WINDOW:
            raise ValidationFailed(["INVALID_TIME_RANGE"])
        filters = dict(filters or {})
        for k, v in filters.items():
            if k not in FIELD_TYPES or not isinstance(v, (str, int)) or isinstance(v, bool):
                raise ValidationFailed(["INVALID_FILTER"])
        if source_ids is not None:
            source_ids = [require_id(s, "source_id") for s in source_ids]
        s_iso, e_iso = iso(start), iso(end)

        def pred(r: dict) -> bool:
            if not include_superseded and r["state"] != "CURRENT":
                return False
            if source_ids is not None and r["attribution"]["source_id"] not in source_ids:
                return False
            t = r["times"]["effective_time"]
            if not s_iso <= t < e_iso:
                return False
            return all(r["fields"].get(k) == (v.lower() if isinstance(v, str) and FIELD_TYPES[k] in
                                              ("token", "event_outcome", "domain", "sha256", "sha1", "md5")
                                              else v) for k, v in filters.items())

        rows = self.repo.scan(actor.tenant_id, "event", pred)
        items, nxt = page(rows, sort_key=lambda r: (r["times"]["effective_time"], r["event_id"], r["event_revision"]),
                          limit=limit, cursor=cursor, cursor_key=lambda r: f"{r['event_id']}#{r['event_revision']}")
        profiles = self.repo.scan(actor.tenant_id, "source_profile", lambda r: r["state"] == "ACTIVE")
        in_scope = sorted({p["profile"]["source_id"] for p in profiles
                           if source_ids is None or p["profile"]["source_id"] in source_ids})
        coverage = {}
        for sid in in_scope:
            coverage[sid] = (self.coverage(actor.tenant_id, sid, start, end) if self.coverage
                             else {"status": "NOT_OBSERVABLE", "reason": "NO_COVERAGE_PROVIDER"})
        statuses = {c["status"] for c in coverage.values()}
        overall = "COMPLETE" if statuses == {"COMPLETE"} else ("NO_SOURCES" if not statuses else "PARTIAL")
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="soc.event.query",
                          resource_type="event", resource_id=None, outcome="SUCCESS", correlation_id=correlation_id,
                          detail={"returned": len(items), "coverage": overall})
        return {
            "items": items, "next_cursor": nxt,
            "searched": {"start": s_iso, "end": e_iso, "filters": filters, "source_ids": in_scope,
                         "profile_versions": {p["profile"]["source_id"]: p["profile"]["version"] for p in profiles
                                              if p["profile"]["source_id"] in in_scope},
                         "include_superseded": include_superseded},
            "coverage": {"overall": overall, "sources": coverage},
            "empty_result_meaning": ("NO_MATCHING_EVENTS_IN_COMPLETE_COVERAGE" if overall == "COMPLETE"
                                     else "NOT_A_CLEAN_NEGATIVE_COVERAGE_INCOMPLETE"),
        }
