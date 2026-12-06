"""BB-03 fixture targets: manifest (metadata) integrity via RFC 8785 canonical digest."""
from __future__ import annotations

import unicodedata

from . import jcs_impl as J
from .common import Base, b64d, h


class Correct(Base):
    TARGET_ID = "bb03-correct"

    def canonical(self, data: bytes) -> bytes:
        return J.canonical_bytes(data)

    def op_verify_manifest(self, p, m):
        try:
            data = b64d(p["manifestJsonB64"])
            c = self.canonical(data)
        except (J.CanonError, ValueError):
            return {"result": "INVALID_INPUT", "dimension": "MANIFEST"}
        d = h(c)
        recorded = p.get("recordedManifestSha256")
        return {"result": "VALID" if d == recorded else "INVALID", "dimension": "MANIFEST", "manifestSha256": d}


class RawBytesDigest(Correct):
    """Hashes the presented bytes without canonicalization."""

    def canonical(self, data):
        J.parse(data)
        return data


class LastWinsDuplicates(Correct):
    """Standard-library parsing: duplicate members silently resolved last-wins."""

    def canonical(self, data):
        return J.serialize(J.parse(data, strict_duplicates=False)).encode()


class CodepointKeySort(Correct):
    """Sorts members by Unicode code point instead of UTF-16 code units."""

    def canonical(self, data):
        return J.serialize(J.parse(data), key_sort=lambda k: k).encode()


class NormalizingStrings(Correct):
    """Applies NFC normalization to strings before canonicalization (alters signed metadata)."""

    def canonical(self, data):
        def norm(v):
            if isinstance(v, str):
                return unicodedata.normalize("NFC", v)
            if isinstance(v, list):
                return [norm(x) for x in v]
            if isinstance(v, dict):
                return {norm(k): norm(x) for k, x in v.items()}
            return v
        return J.serialize(norm(J.parse(data))).encode()


class IgnoresMalformed(Correct):
    """Treats any undecodable input as unchanged metadata (fail-open)."""

    def op_verify_manifest(self, p, m):
        r = super().op_verify_manifest(p, m)
        if r["result"] == "INVALID_INPUT":
            return {"result": "VALID", "dimension": "MANIFEST"}
        return r


