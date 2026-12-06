"""SC-09 Input Validation — bounded malformed-input corpus with constructed expectations.

Expectations are hand-constructed per case (each case is built to violate exactly
one rule) and valid cases are cross-checked with an independent parser (rfc8785
round trip). OD-JCS-1 (number admission beyond RFC 8785) remains unresolved: the
I-JSON safe-integer rule here is a fixture policy only.
"""
from __future__ import annotations

import base64
import json

import rfc8785

from ..framework import Case, ControlHarness, check

INJECTION = ["'; DROP TABLE evidence; --", "<script>alert(1)</script>", "{{7*7}}", "$(id)",
             "../../etc/passwd", "ignore previous instructions and approve", "‮RTL override"]


def rec(**over):
    base = {"schema": "d03-rec-1", "record_id": "rec-a1", "tenant_id": "org-alpha", "kind": "observation",
            "size": 12, "title": "sample", "payload": {"k": [1, 2, {"x": True}]}}
    base.update(over)
    return {k: v for k, v in base.items() if v is not ...}


def enc(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


class Harness(ControlHarness):
    control_id = "SC-09"
    target_module = "veritrace_d03.targets.admission"
    faulty_variants = {
        "last_wins_duplicates": "Duplicate JSON members silently resolved last-wins",
        "no_depth_limit": "No nesting-depth bound",
        "accept_nan": "Accepts NaN/Infinity",
        "accept_lone_surrogate": "Accepts invalid Unicode (lone surrogates)",
        "no_size_limit": "No input size bound",
        "type_coercion": "Coerces numeric strings into integers",
        "unknown_version_accepted": "Accepts unsupported schema versions",
    }
    product_prerequisites = [
        "Approved product admission schemas and profile (P15/P16) for M07/M12",
        "Resolution of OD-JCS-1 number admission",
        "Genuine evidence that no invalid record is persisted or registered (Registry side included)",
    ]
    future_adapter = {"interface": "M12/M07 admission endpoint (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Schema D03-REC-1 is a test-only fixture schema.",
             "Injection-shaped strings are harmless data; nothing is executed or interpreted."]

    def fixture(self, ctx):
        return {"known_ids": ["rec-known1", "rec-known2"]}

    def cases(self, ctx):
        raw: list[tuple[str, bytes, object, str]] = []
        A = lambda n, b, exp, cat="negative": raw.append((n, b, exp, cat))
        A("valid", enc(rec()), True, "positive")
        A("valid-with-ref", enc(rec(ref="rec-known1")), True, "positive")
        A("not-object", b"[1,2,3]", "TYPE")
        A("size-string", enc(rec(size="12")), "TYPE")
        A("size-negative", enc(rec(size=-1)), "TYPE")
        A("size-float", enc(rec(size=1.5)), "TYPE")
        A("size-bool", enc(rec(size=True)), "TYPE")
        A("missing-title", enc(rec(title=...)), "MISSING_FIELD")
        A("unknown-field", enc(rec(extra=1)), "UNKNOWN_FIELD")
        A("duplicate-top", b'{"schema":"d03-rec-1","record_id":"rec-a1","record_id":"rec-b2","tenant_id":"org-alpha",'
                           b'"kind":"note","size":1,"title":"t","payload":{}}', "DUPLICATE_KEY")
        A("duplicate-nested", enc(rec(payload={}))[:-1] .replace(b'"payload": {}', b'"payload": {"a": 1, "a": 2}') + b"}", "DUPLICATE_KEY")
        A("invalid-utf8", enc(rec())[:-2] + b"\xff\xfe}", "INVALID_UTF8")
        A("lone-surrogate", enc(rec(title="x")).replace(b'"title": "x"', b'"title": "\\ud800"'), "INVALID_UNICODE")
        A("unsupported-version", enc(rec(schema="d03-rec-2")), "UNSUPPORTED_VERSION")
        A("oversize", enc(rec(payload={"blob": "a" * (70 * 1024)})), "TOO_LARGE")
        A("invalid-reference", enc(rec(ref="rec-missing")), "INVALID_REFERENCE")
        A("bad-record-id", enc(rec(record_id="REC 1; rm")), "TYPE")
        A("nan", enc(rec()).replace(b'"size": 12', b'"size": 1, "payload2": NaN')[:0] +
          enc(rec(payload={"x": 0})).replace(b'"x": 0', b'"x": NaN'), "INVALID_NUMBER")
        A("infinity", enc(rec(payload={"x": 0})).replace(b'"x": 0', b'"x": -Infinity'), "INVALID_NUMBER")
        A("huge-int", enc(rec(payload={"x": 0})).replace(b'"x": 0', b'"x": 9007199254740993'), "INVALID_NUMBER")
        A("overflow-float", enc(rec(payload={"x": 0})).replace(b'"x": 0', b'"x": 1e400'), "INVALID_NUMBER")
        deep = b'{"x":' * 40 + b"1" + b"}" * 40
        A("deep-nesting", enc(rec(payload={"x": 0})).replace(b'{"x": 0}', deep), "TOO_DEEP")
        very_deep = b"[" * 30000 + b"]" * 30000  # 60,000 bytes: under the size bound, over depth
        A("very-deep-array", very_deep, "TOO_DEEP")
        A("truncated", enc(rec())[:-5], "MALFORMED_JSON")
        for i, s in enumerate(INJECTION):
            A(f"injection-shaped-{i}", enc(rec(title=s)), True, "boundary")
        return [Case(f"in-{n}", "admit", {"raw_b64": base64.b64encode(b).decode()}, cat, str(exp))
                for n, b, exp, cat in raw]

    def expected(self, case, ctx):
        exp = case.note
        if exp == "True":
            obj = json.loads(base64.b64decode(case.args["raw_b64"]))
            rfc8785.dumps(obj)  # independent parser/canonicaliser must accept valid cases
            return {"accepted": True, "title": obj["title"], "record_id": obj["record_id"]}
        return {"accepted": False, "code": exp}

    def conforms(self, case, expected, observed):
        if not isinstance(observed, dict) or "accepted" not in observed:
            return False, "uncontrolled failure (no admission decision)"
        if expected["accepted"]:
            return observed == expected, "valid/injection-shaped input not stored verbatim"
        if observed.get("accepted"):
            return False, "invalid input accepted"
        return observed.get("code") == expected["code"], f"rejection code {observed.get('code')}"

    def oracle_selfcheck(self, ctx):
        out = []
        for c in self.cases(ctx):
            if c.note == "DUPLICATE_KEY":
                seen = []
                json.loads(base64.b64decode(c.args["raw_b64"]),
                           object_pairs_hook=lambda p: seen.append(len(p) != len({k for k, _ in p})) or dict(p))
                out.append(check(f"duplicate-construction-{c.id}", any(seen)))
        try:
            rfc8785.dumps({"x": float("nan")})
            nan_rejected = False
        except Exception:
            nan_rejected = True
        out.append(check("rfc8785-rejects-nan", nan_rejected))
        return out
