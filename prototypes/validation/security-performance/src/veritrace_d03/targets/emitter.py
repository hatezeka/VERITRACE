"""SC-08 fixture: log and export emitter that must not leak credentials."""
import json
import re

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
SECRET_KEYS = re.compile(r"(?i)(password|secret|token|api_key|private_key|credential)")
VALUE_RX = re.compile(r"D03-CANARY-[0-9A-F]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")


class Emitter:
    def __init__(self, variant):
        self.v = variant

    def redact(self, obj):
        if self.v == "no_redaction":
            return obj
        out = {}
        for k, val in obj.items():
            if isinstance(val, dict):
                out[k] = self.redact(val)
            elif self.v == "redact_password_only" and k == "password":
                out[k] = "[redacted]"
            elif self.v != "redact_password_only" and SECRET_KEYS.search(k):
                out[k] = "[redacted]"
            elif isinstance(val, str) and self.v != "key_only_redaction":
                out[k] = VALUE_RX.sub("[redacted]", val)
            else:
                out[k] = val
        return out

    def handle(self, op, a):
        if op == "log":
            return {"text": "event " + json.dumps(self.redact(a["event"]), sort_keys=True)}
        if op == "export":
            return {"text": json.dumps(self.redact(a["record"]), sort_keys=True, indent=1)}
        if op == "error":
            msg = f"connection failed for {a['service']}"
            if self.v == "debug_error_dump":
                msg += " config=" + json.dumps(a["config"], sort_keys=True)
            return {"text": msg}
        raise ValueError(op)


def make(variant, fixture):
    return Emitter(variant)
