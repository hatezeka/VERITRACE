"""BB-02 fixture targets: content integrity verification."""
from __future__ import annotations

from .common import Base, b64d, h

def compose(checks: dict) -> str:
    vals = list(checks.values())
    if "INVALID" in vals:
        return "FAILED_INVALID"
    if "UNTRUSTED" in vals:
        return "FAILED_UNTRUSTED"
    if all(v == "VALID" for v in vals):
        return "VERIFIED"
    return "UNRESOLVED"


class Correct(Base):
    TARGET_ID = "bb02-correct"

    def content_check(self, data: bytes, recorded: str, declared: int) -> str:
        return "VALID" if h(data) == recorded else "INVALID"

    def disposition(self, checks: dict) -> str:
        return compose(checks)

    def op_verify_content(self, p, m):
        data = b64d(p["contentB64"])
        recorded = p.get("recordedSha256")
        if not isinstance(recorded, str) or len(recorded) != 64:
            content = "MISSING"
        else:
            content = self.content_check(data, recorded.lower(), p.get("declaredByteLength"))
        checks = {"content": content, **{k: v for k, v in (p.get("priorChecks") or {}).items()}}
        return {"checks": checks, "disposition": self.disposition(checks)}


class SizeOnly(Correct):
    """Treats a matching declared byte length as content integrity."""

    def content_check(self, data, recorded, declared):
        return "VALID" if len(data) == declared else "INVALID"


class PrefixHash4K(Correct):
    """Chunked-read defect: only the first 4 KiB chunk reaches the hash function."""

    def content_check(self, data, recorded, declared):
        return "VALID" if h(data[:4096]) == recorded else "INVALID"


class DeclaredLengthWindow(Correct):
    """Hashes only the first declaredByteLength bytes, ignoring appended data."""

    def content_check(self, data, recorded, declared):
        if isinstance(declared, int):
            data = data[:declared]
        return "VALID" if h(data) == recorded else "INVALID"


class DispositionOverride(Correct):
    """A positive signature dimension overrides a failed content-integrity check."""

    def disposition(self, checks):
        if checks.get("signature") == "VALID" and checks.get("custody") == "VALID":
            return "VERIFIED"
        return compose(checks)
