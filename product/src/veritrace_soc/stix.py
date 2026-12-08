"""Strict STIX 2.1 admission for private CTI and BCBCTI submission intents (CAP-16-01, US-M16-001, M17).

The genuine BCBCTI laboratory (P04.02.02) accepted objects that STIX 2.1 forbids: a missing indicator
``pattern`` (N04), a non-UUID identifier (N05), an identifier whose prefix differs from ``type`` (N07) and an
unknown object type (N08); it also accepted same-version conflicting content (C) and an older version (D).
Admission here refuses all of them locally, before any intent exists. Digests use RFC 8785 (the qualified C01
JCS engine), so a key-reordered resubmission (B) is the same object. Indicator patterns are parsed with a
deliberately small STIX-patterning subset; a valid pattern outside the subset is kept but marked
non-matchable rather than rejected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from veritrace_math import jcs

from .common import strict_json
from .observables import deterministic_sco_id, normalize

_TYPE = r"[a-z][a-z0-9-]{0,248}[a-z0-9]"
ID_RE = re.compile(rf"({_TYPE})--([0-9a-f]{{8}}-[0-9a-f]{{4}}-[1-8][0-9a-f]{{3}}-[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}})")
TS_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?Z")
CUSTOM_RE = re.compile(r"x_[a-z0-9_]{1,250}")
MAX_OBJECT_BYTES = 64 * 1024
MAX_ENVELOPE_BYTES = 1024 * 1024
MAX_ENVELOPE_OBJECTS = 100

COMMON_SDO = {"type", "spec_version", "id", "created", "modified", "created_by_ref", "revoked", "labels",
              "confidence", "lang", "external_references", "object_marking_refs", "granular_markings", "extensions"}
SDO_PROPS: dict[str, tuple[set[str], set[str]]] = {   # type -> (required specific, optional specific)
    "indicator": ({"pattern", "pattern_type", "valid_from"},
                  {"name", "description", "indicator_types", "pattern_version", "valid_until", "kill_chain_phases"}),
    "malware": ({"is_family"}, {"name", "description", "malware_types", "aliases", "first_seen", "last_seen",
                                "operating_system_refs", "architecture_execution_envs", "implementation_languages",
                                "capabilities", "sample_refs", "kill_chain_phases"}),
    "threat-actor": ({"name"}, {"description", "threat_actor_types", "aliases", "first_seen", "last_seen", "roles",
                                "goals", "sophistication", "resource_level", "primary_motivation",
                                "secondary_motivations", "personal_motivations"}),
    "intrusion-set": ({"name"}, {"description", "aliases", "first_seen", "last_seen", "goals", "resource_level",
                                 "primary_motivation", "secondary_motivations"}),
    "campaign": ({"name"}, {"description", "aliases", "first_seen", "last_seen", "objective"}),
    "attack-pattern": ({"name"}, {"description", "aliases", "kill_chain_phases"}),
    "tool": ({"name"}, {"description", "tool_types", "aliases", "kill_chain_phases", "tool_version"}),
    "vulnerability": ({"name"}, {"description"}),
    "identity": ({"name"}, {"description", "roles", "identity_class", "sectors", "contact_information"}),
    "report": ({"name", "published", "object_refs"}, {"description", "report_types"}),
    "relationship": ({"relationship_type", "source_ref", "target_ref"}, {"description", "start_time", "stop_time"}),
    "sighting": ({"sighting_of_ref"}, {"description", "first_seen", "last_seen", "count", "observed_data_refs",
                                       "where_sighted_refs", "summary"}),
    "note": ({"content", "object_refs"}, {"abstract", "authors"}),
}
SCO_PROPS: dict[str, tuple[set[str], set[str]]] = {
    "domain-name": ({"value"}, {"resolves_to_refs"}),
    "ipv4-addr": ({"value"}, {"resolves_to_refs", "belongs_to_refs"}),
    "ipv6-addr": ({"value"}, {"resolves_to_refs", "belongs_to_refs"}),
    "url": ({"value"}, set()),
    "email-addr": ({"value"}, {"display_name", "belongs_to_ref"}),
    "file": (set(), {"hashes", "size", "name", "name_enc", "magic_number_hex", "mime_type"}),
}
COMMON_SCO = {"type", "spec_version", "id", "object_marking_refs", "granular_markings", "defanged", "extensions"}
SUPPORTED_TYPES = frozenset(SDO_PROPS) | frozenset(SCO_PROPS)
REF_PROPS = {"created_by_ref", "source_ref", "target_ref", "sighting_of_ref", "belongs_to_ref"}
REF_LIST_PROPS = {"object_refs", "object_marking_refs", "resolves_to_refs", "belongs_to_refs", "sample_refs",
                  "operating_system_refs", "observed_data_refs", "where_sighted_refs"}
PATH_OBSERVABLE = {("domain-name", ("value",)): "domain-name", ("ipv4-addr", ("value",)): "ipv4-addr",
                   ("ipv6-addr", ("value",)): "ipv6-addr", ("url", ("value",)): "url",
                   ("email-addr", ("value",)): "email-addr", ("file", ("hashes", "SHA-256")): "file:SHA-256",
                   ("file", ("hashes", "SHA-1")): "file:SHA-1", ("file", ("hashes", "MD5")): "file:MD5"}


def valid_timestamp(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    m = TS_RE.fullmatch(v)
    if not m:
        return False
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    import datetime as _dt
    try:
        _dt.datetime(y, mo, d, h, mi, s)
    except ValueError:
        return False
    return True


def ts_key(v: str) -> tuple:
    """Sortable key for valid STIX timestamps (sub-second precision compared numerically)."""
    m = TS_RE.fullmatch(v)
    frac = (m.group(7) or ".0")[1:]
    return tuple(int(m.group(i)) for i in range(1, 7)) + (int((frac + "000000000")[:9]),)


# ----------------------------------------------------------------------------------- pattern subset

class PatternUnsupported(Exception):
    pass


_TOKEN = re.compile(r"\s*(?:(\[|\]|\(|\)|:|\.|!=|=)|'((?:[^'\\]|\\.)*)'|([A-Za-z_][A-Za-z0-9_-]*)|(-?\d+))")


def _tokens(s: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i < len(s):
        if s[i:].strip() == "":
            break
        m = _TOKEN.match(s, i)
        if not m:
            raise PatternUnsupported(f"unexpected character at {i}")
        if m.group(1):
            out.append(("sym", m.group(1)))
        elif m.group(2) is not None:
            out.append(("str", re.sub(r"\\(.)", r"\1", m.group(2))))
        elif m.group(3):
            out.append(("id", m.group(3)))
        else:
            out.append(("int", m.group(4)))
        i = m.end()
    return out


def parse_pattern(pattern: str) -> dict:
    """Parse ``[a:b = 'v' OR ...] OR [...]``. Returns comparisons and whether matching is conjunctive."""
    toks = _tokens(pattern)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else ("eof", "")

    def take(kind=None, val=None):
        t = peek()
        if (kind and t[0] != kind) or (val and t[1] != val):
            raise PatternUnsupported(f"expected {val or kind}, got {t[1] or t[0]}")
        pos[0] += 1
        return t

    observations, joins = [], []
    while True:
        take("sym", "[")
        comps, inner = [], []
        while True:
            obj = take("id")[1]
            take("sym", ":")
            path = [take("id")[1]]
            while peek() == ("sym", "."):
                take("sym", ".")
                t = peek()
                if t[0] in ("id", "str"):
                    path.append(take()[1])
                else:
                    raise PatternUnsupported("bad path")
            op = take("sym")[1]
            if op not in ("=", "!="):
                raise PatternUnsupported(f"operator {op}")
            t = peek()
            if t[0] not in ("str", "int"):
                raise PatternUnsupported("value")
            take()
            comps.append({"object": obj, "path": tuple(path), "op": op, "value": t[1]})
            if peek() == ("id", "AND") or peek() == ("id", "OR"):
                inner.append(take()[1])
                continue
            break
        take("sym", "]")
        observations.append({"comparisons": comps, "inner": inner})
        if peek() in (("id", "AND"), ("id", "OR")):
            joins.append(take()[1])
            continue
        break
    if peek()[0] != "eof":
        raise PatternUnsupported(f"trailing token {peek()[1]}")
    return {"observations": observations, "joins": joins}


def pattern_observables(pattern: str) -> tuple[list[dict], list[str]]:
    """Equality observables usable for exact matching, plus notes. Never raises for valid STIX shapes."""
    notes: list[str] = []
    try:
        parsed = parse_pattern(pattern)
    except PatternUnsupported as e:
        return [], [f"PATTERN_OUTSIDE_MATCHING_SUBSET:{e}"]
    conj = "AND" in parsed["joins"] or any("AND" in o["inner"] for o in parsed["observations"])
    out = []
    for o in parsed["observations"]:
        for c in o["comparisons"]:
            key = (c["object"], c["path"])
            otype = PATH_OBSERVABLE.get(key)
            if c["op"] != "=":
                notes.append("NEGATED_COMPARISON_NOT_MATCHED")
                continue
            if otype is None:
                notes.append(f"UNSUPPORTED_OBJECT_PATH:{c['object']}:{'.'.join(c['path'])}")
                continue
            norm, validation = normalize(otype, c["value"])
            if norm is None:
                notes.append(f"OBSERVABLE_NOT_NORMALIZABLE:{otype}")
                continue
            out.append({"type": otype, "value": norm, "validation": validation,
                        "sco_id": deterministic_sco_id(otype, norm), "conjunctive": conj})
    if conj:
        notes.append("CONJUNCTIVE_PATTERN_SINGLE_TERM_MATCH_IS_PARTIAL")
    return out, sorted(set(notes))


# ----------------------------------------------------------------------------------- admission

@dataclass
class Admission:
    ok: bool
    stix_id: str | None
    stix_type: str | None
    version: str | None
    digest: str | None
    issues: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    observables: list[dict] = field(default_factory=list)
    canonical: dict | None = None

    def to_dict(self) -> dict:
        return {"ok": self.ok, "stix_id": self.stix_id, "type": self.stix_type, "version": self.version,
                "digest": self.digest, "issues": self.issues, "warnings": self.warnings,
                "observables": self.observables}


def _ref_ok(v: Any) -> bool:
    return isinstance(v, str) and ID_RE.fullmatch(v) is not None


def admit_object(obj: Any) -> Admission:
    issues: list[str] = []
    warnings: list[str] = []
    if not isinstance(obj, dict):
        return Admission(False, None, None, None, None, ["OBJECT_NOT_JSON_OBJECT"])
    try:
        canon_bytes = jcs.canonicalize_value(obj)
    except Exception:  # noqa: BLE001 - unrepresentable values are an admission failure
        return Admission(False, None, None, None, None, ["NOT_CANONICALIZABLE"])
    if len(canon_bytes) > MAX_OBJECT_BYTES:
        issues.append("OBJECT_TOO_LARGE")
    t, oid = obj.get("type"), obj.get("id")
    if not isinstance(t, str):
        t = None  # any non-string type is INVALID_TYPE below; never used as a lookup key
    m = ID_RE.fullmatch(oid) if isinstance(oid, str) else None
    if t is None or not re.fullmatch(_TYPE, t):
        issues.append("INVALID_TYPE")
    elif t not in SUPPORTED_TYPES:
        issues.append("UNSUPPORTED_TYPE")
    if m is None:
        issues.append("INVALID_IDENTIFIER")
    elif isinstance(t, str) and m.group(1) != t:
        issues.append("IDENTIFIER_TYPE_MISMATCH")
    if obj.get("spec_version") != "2.1":
        issues.append("SPEC_VERSION_NOT_2_1")
    is_sco = t in SCO_PROPS
    required, optional = (SCO_PROPS.get(t) or SDO_PROPS.get(t) or (set(), set()))
    common = COMMON_SCO if is_sco else COMMON_SDO
    for k in obj:
        if k in common or k in required or k in optional:
            continue
        if not CUSTOM_RE.fullmatch(k):
            issues.append("UNKNOWN_PROPERTY")
    for k in required:
        if k not in obj:
            issues.append(f"MISSING_REQUIRED_{k.upper()}")
    version = None
    if not is_sco and t in SDO_PROPS:
        for k in ("created", "modified"):
            if not valid_timestamp(obj.get(k)):
                issues.append(f"INVALID_{k.upper()}")
        if valid_timestamp(obj.get("created")) and valid_timestamp(obj.get("modified")) \
                and ts_key(obj["modified"]) < ts_key(obj["created"]):
            issues.append("MODIFIED_BEFORE_CREATED")
        version = obj.get("modified") if valid_timestamp(obj.get("modified")) else None
    elif is_sco:
        version = "unversioned-sco"
        if t == "file" and not obj.get("hashes") and not obj.get("name"):
            issues.append("FILE_REQUIRES_HASHES_OR_NAME")
    if "confidence" in obj:
        c = obj["confidence"]
        if not isinstance(c, int) or isinstance(c, bool) or not 0 <= c <= 100:
            issues.append("INVALID_CONFIDENCE")
    if "revoked" in obj and not isinstance(obj["revoked"], bool):
        issues.append("INVALID_REVOKED")
    if "labels" in obj and (not isinstance(obj["labels"], list) or
                            any(not isinstance(x, str) or not x for x in obj["labels"])):
        issues.append("INVALID_LABELS")
    for k in REF_PROPS & set(obj):
        if not _ref_ok(obj[k]):
            issues.append(f"INVALID_REF_{k.upper()}")
    for k in REF_LIST_PROPS & set(obj):
        v = obj[k]
        if not isinstance(v, list) or (k == "object_refs" and not v) or any(not _ref_ok(x) for x in v):
            issues.append(f"INVALID_REF_LIST_{k.upper()}")
    if "created_by_ref" in obj and _ref_ok(obj["created_by_ref"]) and not obj["created_by_ref"].startswith("identity--"):
        issues.append("CREATED_BY_REF_NOT_IDENTITY")
    if "external_references" in obj and (not isinstance(obj["external_references"], list) or any(
            not isinstance(x, dict) or not isinstance(x.get("source_name"), str) for x in obj["external_references"])):
        issues.append("INVALID_EXTERNAL_REFERENCES")
    observables: list[dict] = []
    if t == "indicator":
        if "valid_from" in obj and not valid_timestamp(obj["valid_from"]):
            issues.append("INVALID_VALID_FROM")
        if "valid_until" in obj:
            if not valid_timestamp(obj["valid_until"]):
                issues.append("INVALID_VALID_UNTIL")
            elif valid_timestamp(obj.get("valid_from")) and ts_key(obj["valid_until"]) <= ts_key(obj["valid_from"]):
                issues.append("VALID_UNTIL_NOT_AFTER_VALID_FROM")
        pt, p = obj.get("pattern_type"), obj.get("pattern")
        if "pattern_type" in obj and (not isinstance(pt, str) or not pt):
            issues.append("INVALID_PATTERN_TYPE")
        if "pattern" in obj:
            if not isinstance(p, str) or not p.strip() or len(p) > 16384:
                issues.append("INVALID_PATTERN")
            elif pt == "stix":
                s = p.strip()
                if not (s.startswith("[") and s.endswith("]")):
                    issues.append("INVALID_STIX_PATTERN")
                else:
                    observables, notes = pattern_observables(s)
                    warnings += notes
            else:
                warnings.append("NON_STIX_PATTERN_NOT_MATCHABLE")
    elif t == "malware" and "is_family" in obj:
        if not isinstance(obj["is_family"], bool):
            issues.append("INVALID_IS_FAMILY")
        elif obj["is_family"] and "name" not in obj:
            issues.append("MISSING_REQUIRED_NAME")
    elif t == "relationship":
        rt = obj.get("relationship_type")
        if not isinstance(rt, str) or not re.fullmatch(r"[a-z0-9-]{1,250}", rt):
            issues.append("INVALID_RELATIONSHIP_TYPE")
    elif t == "report" and "published" in obj and not valid_timestamp(obj["published"]):
        issues.append("INVALID_PUBLISHED")
    elif is_sco and t != "file":
        otype = t
        norm, validation = normalize(otype, obj.get("value"))
        if norm is None:
            issues.append("INVALID_OBSERVABLE_VALUE")
        else:
            observables = [{"type": otype, "value": norm, "validation": validation,
                            "sco_id": deterministic_sco_id(otype, norm), "conjunctive": False}]
    elif t == "file" and isinstance(obj.get("hashes"), dict):
        for alg, hv in obj["hashes"].items():
            norm, validation = normalize(f"file:{alg}", hv)
            if norm is None and alg in ("SHA-256", "SHA-1", "MD5"):
                issues.append("INVALID_FILE_HASH")
            elif norm is not None:
                observables.append({"type": f"file:{alg}", "value": norm, "validation": validation,
                                    "sco_id": deterministic_sco_id(f"file:{alg}", norm), "conjunctive": False})
    ok = not issues
    return Admission(ok, oid if isinstance(oid, str) else None, t if isinstance(t, str) else None, version,
                     "sha256:" + __import__("hashlib").sha256(canon_bytes).hexdigest(), sorted(set(issues)),
                     sorted(set(warnings)), observables, obj if ok else None)


@dataclass
class EnvelopeAdmission:
    ok: bool
    issues: list[str]
    items: list[Admission]


def admit_envelope(data: bytes | str) -> EnvelopeAdmission:
    """TAXII 2.1 envelope ``{"objects": [...]}`` with strict JSON (duplicate keys refused)."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_ENVELOPE_BYTES:
        return EnvelopeAdmission(False, ["ENVELOPE_TOO_LARGE_OR_NOT_BYTES"], [])
    try:
        env = strict_json(bytes(raw))
    except Exception:  # noqa: BLE001
        return EnvelopeAdmission(False, ["MALFORMED_JSON"], [])
    if not isinstance(env, dict) or not isinstance(env.get("objects"), list):
        return EnvelopeAdmission(False, ["INVALID_ENVELOPE"], [])
    if set(env) - {"objects", "more", "next"}:
        return EnvelopeAdmission(False, ["UNKNOWN_ENVELOPE_PROPERTY"], [])
    objs = env["objects"]
    if not 1 <= len(objs) <= MAX_ENVELOPE_OBJECTS:
        return EnvelopeAdmission(False, ["ENVELOPE_OBJECT_COUNT"], [])
    items = [admit_object(o) for o in objs]
    ids = [(i.stix_id, i.version) for i in items if i.stix_id]
    issues = ["DUPLICATE_ID_VERSION_IN_ENVELOPE"] if len(ids) != len(set(ids)) else []
    return EnvelopeAdmission(not issues and all(i.ok for i in items), issues, items)
