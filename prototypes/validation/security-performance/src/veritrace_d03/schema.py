"""Minimal JSON Schema subset validator (type, required, properties, additionalProperties=false,
enum, const, pattern, minimum, exclusiveMinimum, items, minItems). jsonschema is not in the locks."""
from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
_T = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _type_ok(v, t) -> bool:
    if isinstance(t, list):
        return any(_type_ok(v, x) for x in t)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _T[t])


def validate(inst, sch: dict, path: str = "$") -> list[str]:
    e: list[str] = []
    if "type" in sch and not _type_ok(inst, sch["type"]):
        return [f"{path}: expected {sch['type']}"]
    if "const" in sch and inst != sch["const"]:
        e.append(f"{path}: must equal {sch['const']!r}")
    if "enum" in sch and inst not in sch["enum"]:
        e.append(f"{path}: {inst!r} not in enum")
    if isinstance(inst, str) and "pattern" in sch and not re.search(sch["pattern"], inst):
        e.append(f"{path}: does not match {sch['pattern']}")
    if _type_ok(inst, "number"):
        if "minimum" in sch and inst < sch["minimum"]:
            e.append(f"{path}: below minimum")
        if "exclusiveMinimum" in sch and inst <= sch["exclusiveMinimum"]:
            e.append(f"{path}: not above exclusiveMinimum")
    if isinstance(inst, dict):
        for k in sch.get("required", []):
            if k not in inst:
                e.append(f"{path}: missing {k}")
        props = sch.get("properties", {})
        for k, v in inst.items():
            if k in props:
                e += validate(v, props[k], f"{path}.{k}")
            elif sch.get("additionalProperties") is False:
                e.append(f"{path}: unexpected {k}")
    if isinstance(inst, list):
        if len(inst) < sch.get("minItems", 0):
            e.append(f"{path}: fewer than {sch['minItems']} items")
        if "items" in sch:
            for i, v in enumerate(inst):
                e += validate(v, sch["items"], f"{path}[{i}]")
    return e


def load(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text())
