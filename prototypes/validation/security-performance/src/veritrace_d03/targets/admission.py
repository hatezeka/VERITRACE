"""SC-09 fixture: strict admission of a test-only record schema D03-REC-1 (not a product schema)."""
import base64
import json
import math
import re

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
MAX_BYTES = 64 * 1024
MAX_DEPTH = 16
SAFE_INT = 2**53 - 1
ID_RE = re.compile(r"^rec-[a-z0-9]{1,32}$")
TENANT_RE = re.compile(r"^org-[a-z]{1,32}$")


class Reject(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def depth_of(text):
    d = m = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            d += 1
            m = max(m, d)
        elif ch in "]}":
            d -= 1
    return m


class Admission:
    def __init__(self, variant, fx):
        self.v = variant
        self.known = set(fx["known_ids"])

    def _pairs(self, pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)) and self.v != "last_wins_duplicates":
            raise Reject("DUPLICATE_KEY")
        return dict(pairs)

    def _const(self, name):
        if self.v == "accept_nan":
            return float(name.replace("Infinity", "inf").replace("-inf", "-inf"))
        raise Reject("INVALID_NUMBER")

    def _check_numbers(self, obj):
        if isinstance(obj, bool):
            return
        if isinstance(obj, int) and abs(obj) > SAFE_INT:
            raise Reject("INVALID_NUMBER")
        if isinstance(obj, float) and not math.isfinite(obj) and self.v != "accept_nan":
            raise Reject("INVALID_NUMBER")
        if isinstance(obj, dict):
            for v in obj.values():
                self._check_numbers(v)
        if isinstance(obj, list):
            for v in obj:
                self._check_numbers(v)

    def _check_strings(self, obj):
        if isinstance(obj, str):
            try:
                obj.encode("utf-8")
            except UnicodeEncodeError:
                if self.v != "accept_lone_surrogate":
                    raise Reject("INVALID_UNICODE")
        elif isinstance(obj, dict):
            for k, v in obj.items():
                self._check_strings(k)
                self._check_strings(v)
        elif isinstance(obj, list):
            for v in obj:
                self._check_strings(v)

    def admit(self, raw):
        if len(raw) > MAX_BYTES and self.v != "no_size_limit":
            raise Reject("TOO_LARGE")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Reject("INVALID_UTF8")
        if self.v != "no_depth_limit" and depth_of(text) > MAX_DEPTH:
            raise Reject("TOO_DEEP")
        try:
            obj = json.loads(text, object_pairs_hook=self._pairs, parse_constant=self._const)
        except Reject:
            raise
        except ValueError:
            raise Reject("MALFORMED_JSON")
        if not isinstance(obj, dict):
            raise Reject("TYPE")
        self._check_strings(obj)
        self._check_numbers(obj)
        allowed = {"schema", "record_id", "tenant_id", "kind", "size", "title", "payload", "ref"}
        for k in ("schema", "record_id", "tenant_id", "kind", "size", "title", "payload"):
            if k not in obj:
                raise Reject("MISSING_FIELD")
        if set(obj) - allowed:
            raise Reject("UNKNOWN_FIELD")
        if obj["schema"] != "d03-rec-1" and self.v != "unknown_version_accepted":
            raise Reject("UNSUPPORTED_VERSION")
        size = obj["size"]
        if self.v == "type_coercion" and isinstance(size, str) and size.isdigit():
            size = int(size)
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise Reject("TYPE")
        if not isinstance(obj["record_id"], str) or not ID_RE.match(obj["record_id"]):
            raise Reject("TYPE")
        if not isinstance(obj["tenant_id"], str) or not TENANT_RE.match(obj["tenant_id"]):
            raise Reject("TYPE")
        if obj["kind"] not in ("observation", "note"):
            raise Reject("TYPE")
        if not isinstance(obj["title"], str) or len(obj["title"]) > 256:
            raise Reject("TYPE")
        if not isinstance(obj["payload"], dict):
            raise Reject("TYPE")
        if "ref" in obj and (not isinstance(obj["ref"], str) or obj["ref"] not in self.known):
            raise Reject("INVALID_REFERENCE")
        return {"accepted": True, "title": obj["title"], "record_id": obj["record_id"]}

    def handle(self, op, a):
        if op != "admit":
            raise ValueError(op)
        try:
            return self.admit(base64.b64decode(a["raw_b64"]))
        except Reject as r:
            return {"accepted": False, "code": r.code}


def make(variant, fixture):
    return Admission(variant, fixture)
