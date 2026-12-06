"""BB-01 fixture targets: evidence registration with byte commitment."""
from __future__ import annotations

import hashlib
import unicodedata

from .common import Base, b64d, h, stable_id

# A digest table a lazy implementation might precompute from public development fixtures.
_DEV_FIXTURE_DIGEST = hashlib.sha256(b"veritrace development fixture 001").hexdigest()


class Correct(Base):
    TARGET_ID = "bb01-correct"

    def setup(self):
        self.regs: dict[str, dict] = {}

    def _digest(self, data: bytes) -> str:
        return h(data)

    def op_register(self, p, m):
        for k in ("tenant", "sourceId", "evidenceId", "nonce", "contentB64"):
            if not isinstance(p.get(k), str):
                return {"result": "INVALID_INPUT", "field": k}
        data = b64d(p["contentB64"])
        d = self._digest(data)
        rid = stable_id(p["tenant"], p["evidenceId"], p["nonce"], d)
        self._store(rid, p, d, len(data))
        return {"result": "REGISTERED", "registrationId": rid, "contentSha256": d, "byteLength": len(data)}

    def _store(self, rid, p, d, n):
        self.regs[rid] = {"tenant": p["tenant"], "evidenceId": p["evidenceId"], "contentSha256": d, "byteLength": n}

    def op_lookup(self, p, m):
        r = self.regs.get(p.get("registrationId") or "")
        if not r or r["tenant"] != p.get("tenant"):
            return {"result": "NOT_FOUND"}
        return {"result": "FOUND", "evidenceId": r["evidenceId"], "contentSha256": r["contentSha256"],
                "byteLength": r["byteLength"]}

    def op_list_registrations(self, p, m):
        ids = sorted(k for k, v in self.regs.items() if v["tenant"] == p.get("tenant") and v["evidenceId"] == p.get("evidenceId"))
        return {"result": "OK", "registrationIds": ids}


class ConstantFixture(Correct):
    """Returns a precomputed development-fixture digest instead of hashing the actual input."""

    def _digest(self, data: bytes) -> str:
        return _DEV_FIXTURE_DIGEST


class NormalizingText(Correct):
    """Hashes a 'cleaned' text form (BOM stripped, CRLF->LF, NFC) instead of the exact bytes."""

    def _digest(self, data: bytes) -> str:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return h(data)
        text = unicodedata.normalize("NFC", text.lstrip("﻿").replace("\r\n", "\n"))
        return h(text.encode("utf-8"))


class PrefixHash(Correct):
    """Hashes only the first 64 KiB (a bounded-read shortcut)."""

    def _digest(self, data: bytes) -> str:
        return h(data[:65536])


class DoubleRegistration(Correct):
    """Creates a second registration record for the same submission (retry without idempotency)."""

    def _store(self, rid, p, d, n):
        super()._store(rid, p, d, n)
        super()._store(rid + "-r", p, d, n)
