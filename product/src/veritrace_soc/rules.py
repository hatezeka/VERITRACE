"""Configurable deterministic detection rules (ENT-RULE; CAP-13-02, US-M13-002).

A rule is a bounded declarative predicate over the normalized field catalogue. Evaluation is pure and
three-valued: a field the rule needs that is absent (``None``) yields UNKNOWN, never a match or a clean
non-match. Aggregation counts matches per group inside a window; a window negative is only NOT_MATCHED when
every in-scope source had COMPLETE observable coverage (Engine H), otherwise it is INDETERMINATE.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from .common import ValidationFailed, digest, require_id, require_text
from .events import FIELD_TYPES
from .model import Severity

FAMILIES = ("EVENT_SIGNATURE", "BEHAVIOR", "EVIDENCE_TRUST", "CONTEXT")
OPS = frozenset({"eq", "ne", "in", "prefix", "suffix", "contains", "gt", "gte", "lt", "lte", "exists", "cidr"})
MAX_NODES, MAX_DEPTH, MAX_IN = 64, 8, 256
MAX_WINDOW_S = 7 * 86400
T, F, U = True, False, None  # three-valued logic


def _validate_pred(p: Any, depth: int, counter: list[int], fields: set[str], reasons: list[str]) -> None:
    counter[0] += 1
    if counter[0] > MAX_NODES or depth > MAX_DEPTH:
        reasons.append("CONDITION_TOO_LARGE")
        return
    if not isinstance(p, dict) or len(p) == 0:
        reasons.append("CONDITION_NOT_OBJECT")
        return
    if set(p) == {"all"} or set(p) == {"any"}:
        items = p.get("all", p.get("any"))
        if not isinstance(items, list) or not 1 <= len(items) <= 32:
            reasons.append("BOOLEAN_ARITY")
            return
        for it in items:
            _validate_pred(it, depth + 1, counter, fields, reasons)
        return
    if set(p) == {"not"}:
        _validate_pred(p["not"], depth + 1, counter, fields, reasons)
        return
    if not {"field", "op"} <= set(p) or set(p) - {"field", "op", "value"}:
        reasons.append("COMPARISON_SHAPE")
        return
    f, op = p["field"], p["op"]
    if f not in FIELD_TYPES:
        reasons.append("UNKNOWN_FIELD")
        return
    if op not in OPS:
        reasons.append("UNKNOWN_OPERATOR")
        return
    fields.add(f)
    v = p.get("value")
    kind = FIELD_TYPES[f]
    if op == "exists":
        if "value" in p:
            reasons.append("EXISTS_TAKES_NO_VALUE")
    elif op == "in":
        if not isinstance(v, list) or not 1 <= len(v) <= MAX_IN or any(
                not isinstance(x, (str, int)) or isinstance(x, bool) for x in v):
            reasons.append("IN_VALUE")
    elif op in ("gt", "gte", "lt", "lte"):
        if kind != "port" or not isinstance(v, int) or isinstance(v, bool):
            reasons.append("ORDERING_ON_NON_NUMERIC")
    elif op == "cidr":
        try:
            if kind != "ip" or not isinstance(v, str):
                raise ValueError
            ipaddress.ip_network(v, strict=True)
        except ValueError:
            reasons.append("CIDR_VALUE")
    else:
        if not isinstance(v, (str, int)) or isinstance(v, bool) or (isinstance(v, str) and len(v) > 1024):
            reasons.append("COMPARISON_VALUE")


def validate_definition(d: Any) -> tuple[dict, list[str]]:
    """Return (canonical definition, reasons). Reasons non-empty -> the rule is quarantined, never executable."""
    reasons: list[str] = []
    if not isinstance(d, dict):
        return {}, ["DEFINITION_NOT_OBJECT"]
    allowed = {"rule_id", "version", "title", "family", "severity", "severity_basis", "scope", "condition",
               "aggregate", "dedup", "description"}
    if set(d) - allowed:
        reasons.append("UNKNOWN_DEFINITION_KEY")
    try:
        require_id(d.get("rule_id"), "rule_id")
    except ValidationFailed:
        reasons.append("INVALID_RULE_ID")
    if not isinstance(d.get("version"), int) or isinstance(d.get("version"), bool) or not 1 <= d["version"] <= 10**6:
        reasons.append("INVALID_RULE_VERSION")
    for k in ("title", "severity_basis"):
        try:
            require_text(d.get(k), k, max_len=300)
        except ValidationFailed:
            reasons.append(f"INVALID_{k.upper()}")
    if d.get("family") not in FAMILIES:
        reasons.append("INVALID_FAMILY")
    if d.get("severity") not in {s.value for s in Severity}:
        reasons.append("INVALID_SEVERITY")
    scope = d.get("scope", {})
    if not isinstance(scope, dict) or set(scope) - {"source_ids", "event_types"}:
        reasons.append("INVALID_SCOPE")
    else:
        for k in ("source_ids", "event_types"):
            v = scope.get(k)
            if v is not None and (not isinstance(v, list) or not 1 <= len(v) <= 64
                                  or any(not isinstance(x, str) or not x for x in v)):
                reasons.append("INVALID_SCOPE")
    fields: set[str] = set()
    _validate_pred(d.get("condition"), 0, [0], fields, reasons)
    agg = d.get("aggregate")
    if agg is not None:
        if not isinstance(agg, dict) or set(agg) - {"group_by", "window_seconds", "threshold", "distinct_field"}:
            reasons.append("INVALID_AGGREGATE")
        else:
            gb = agg.get("group_by", [])
            if not isinstance(gb, list) or len(gb) > 4 or any(g not in FIELD_TYPES and g != "@source" for g in gb):
                reasons.append("INVALID_GROUP_BY")
            ws, th = agg.get("window_seconds"), agg.get("threshold")
            if not isinstance(ws, int) or isinstance(ws, bool) or not 1 <= ws <= MAX_WINDOW_S:
                reasons.append("INVALID_WINDOW")
            if not isinstance(th, int) or isinstance(th, bool) or not 1 <= th <= 10_000:
                reasons.append("INVALID_THRESHOLD")
            df = agg.get("distinct_field")
            if df is not None and df not in FIELD_TYPES and df != "@source":
                reasons.append("INVALID_DISTINCT_FIELD")
            fields |= {g for g in gb if g != "@source"}
            if df and df != "@source":
                fields.add(df)
    dd = d.get("dedup")
    if not isinstance(dd, dict) or set(dd) - {"key_fields", "window_seconds"}:
        reasons.append("INVALID_DEDUP")
    else:
        kf = dd.get("key_fields", [])
        if not isinstance(kf, list) or len(kf) > 4 or any(k not in FIELD_TYPES and k != "@source" for k in kf):
            reasons.append("INVALID_DEDUP_KEYS")
        ws = dd.get("window_seconds")
        if not isinstance(ws, int) or isinstance(ws, bool) or not 1 <= ws <= MAX_WINDOW_S:
            reasons.append("INVALID_DEDUP_WINDOW")
    if reasons:
        return d, sorted(set(reasons))
    canon = {k: d[k] for k in sorted(d)}
    canon["required_fields"] = sorted(fields)
    return canon, []


def definition_digest(d: dict) -> str:
    return digest({k: v for k, v in d.items() if k != "required_fields"})


# ------------------------------------------------------------------------------------------- evaluation

def _cmp(op: str, have: Any, want: Any) -> bool:
    have_l = have.lower() if isinstance(have, str) else have
    want_l = want.lower() if isinstance(want, str) else want
    if op == "eq":
        return have_l == want_l
    if op == "ne":
        return have_l != want_l
    if op == "in":
        return have_l in [w.lower() if isinstance(w, str) else w for w in want]
    if op == "prefix":
        return isinstance(have_l, str) and isinstance(want_l, str) and have_l.startswith(want_l)
    if op == "suffix":
        return isinstance(have_l, str) and isinstance(want_l, str) and have_l.endswith(want_l)
    if op == "contains":
        return isinstance(have_l, str) and isinstance(want_l, str) and want_l in have_l
    if op in ("gt", "gte", "lt", "lte"):
        if not isinstance(have, int):
            return False
        return {"gt": have > want, "gte": have >= want, "lt": have < want, "lte": have <= want}[op]
    if op == "cidr":
        try:
            return ipaddress.ip_address(have) in ipaddress.ip_network(want)
        except (ValueError, TypeError):
            return False
    raise AssertionError(op)


def evaluate_predicate(p: dict, fields: dict, missing: set[str]) -> bool | None:
    if "all" in p:
        vals = [evaluate_predicate(x, fields, missing) for x in p["all"]]
        return F if F in vals else (U if U in vals else T)
    if "any" in p:
        vals = [evaluate_predicate(x, fields, missing) for x in p["any"]]
        return T if T in vals else (U if U in vals else F)
    if "not" in p:
        v = evaluate_predicate(p["not"], fields, missing)
        return U if v is U else (not v)
    have = fields.get(p["field"])
    if p["op"] == "exists":
        return have is not None
    if have is None:
        missing.add(p["field"])
        return U
    return _cmp(p["op"], have, p.get("value"))


@dataclass(frozen=True)
class EventEvaluation:
    outcome: str            # MATCHED | NOT_MATCHED | MISSING_FIELDS | NOT_APPLICABLE | INDETERMINATE
    missing_fields: tuple[str, ...] = ()
    reason: str | None = None


def evaluate_event(rule: dict, event: dict) -> EventEvaluation:
    scope = rule.get("scope", {})
    if scope.get("source_ids") and event["attribution"]["source_id"] not in scope["source_ids"]:
        return EventEvaluation("NOT_APPLICABLE", reason="SOURCE_OUT_OF_SCOPE")
    if event["status"] == "UNSUPPORTED":
        return EventEvaluation("INDETERMINATE", reason="UNPARSED_INPUT")
    if scope.get("event_types"):
        et = event["fields"].get("event.type")
        if et is None:
            return EventEvaluation("MISSING_FIELDS", ("event.type",), "SCOPE_FIELD_MISSING")
        if et not in [x.lower() for x in scope["event_types"]]:
            return EventEvaluation("NOT_APPLICABLE", reason="EVENT_TYPE_OUT_OF_SCOPE")
    missing: set[str] = set()
    v = evaluate_predicate(rule["condition"], event["fields"], missing)
    if v is T:
        return EventEvaluation("MATCHED")
    if v is F:
        return EventEvaluation("NOT_MATCHED")
    return EventEvaluation("MISSING_FIELDS", tuple(sorted(missing)), "REQUIRED_FIELD_ABSENT")


def group_value(event: dict, name: str) -> Any:
    return event["attribution"]["source_id"] if name == "@source" else event["fields"].get(name)
