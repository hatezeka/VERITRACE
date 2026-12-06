"""BB-05 fixture targets: controlled rejection of invalid inputs without stored mutation."""
from __future__ import annotations

import base64
import binascii
import json
import re

from . import merkle_impl as MK
from .common import Base

ID_RE = {"tenant": re.compile(r"^tnt-[0-9a-f]{16}$"), "evidenceId": re.compile(r"^ev-[0-9a-f]{16}$"),
         "sourceId": re.compile(r"^src-[0-9a-f]{16}$")}
MAX_CONTENT = 65536
VERSION = "fixture-ingest/1"


class Reject(Exception):
    def __init__(self, result, field=None):
        super().__init__(result)
        self.result, self.field = result, field


def _dup_reject(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Reject("INVALID_INPUT", "duplicate-member")
    return dict(pairs)


class Correct(Base):
    TARGET_ID = "bb05-correct"

    def setup(self):
        self.records: list[dict] = []

    def decode_body(self, raw: bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Reject("INVALID_INPUT", "encoding") from None
        if text.startswith("﻿"):
            raise Reject("INVALID_INPUT", "encoding")
        try:
            return json.loads(text, object_pairs_hook=_dup_reject)
        except Reject:
            raise
        except ValueError:
            raise Reject("INVALID_INPUT", "json") from None

    def check_version(self, body):
        if body.get("schemaVersion") != VERSION:
            raise Reject("UNSUPPORTED_VERSION", "schemaVersion")

    def content(self, body):
        c = body.get("contentB64")
        if not isinstance(c, str):
            raise Reject("INVALID_INPUT", "contentB64")
        try:
            data = base64.b64decode(c, validate=True)
        except (binascii.Error, ValueError):
            raise Reject("INVALID_INPUT", "contentB64") from None
        if len(data) > MAX_CONTENT:
            raise Reject("INVALID_INPUT", "content-size")
        return data

    def validate(self, body):
        if not isinstance(body, dict):
            raise Reject("INVALID_INPUT", "body")
        if "schemaVersion" not in body:
            raise Reject("INVALID_INPUT", "schemaVersion")
        self.check_version(body)
        for f, rx in ID_RE.items():
            v = body.get(f)
            if not isinstance(v, str) or not rx.fullmatch(v):
                raise Reject("INVALID_INPUT", f)
        if not isinstance(body.get("mediaType"), str):
            raise Reject("INVALID_INPUT", "mediaType")
        seq = body.get("sequence")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise Reject("INVALID_INPUT", "sequence")
        return self.content(body)

    def store(self, body, data):
        self.records.append({"tenant": body["tenant"], "evidenceId": body["evidenceId"], "n": len(data)})

    def op_ingest(self, p, m):
        try:
            raw = base64.b64decode(p["requestBodyB64"], validate=True)
            body = self.decode_body(raw)
            data = self.validate(body)
        except Reject as r:
            return {"result": r.result, "field": r.field}
        self.store(body, data)
        return {"result": "ACCEPTED"}

    def op_count_records(self, p, m):
        return {"result": "OK", "count": sum(1 for r in self.records if r["tenant"] == p.get("tenant"))}

    def op_verify_inclusion(self, p, m):
        idx, size = p.get("leafIndex"), p.get("treeSize")
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (idx, size)) or size <= 0 or not 0 <= idx < size:
            return {"result": "INVALID_INPUT", "field": "index"}
        try:
            proof = [bytes.fromhex(x) for x in p.get("proofHex") or []]
            leaf, root = bytes.fromhex(p["leafHashHex"]), bytes.fromhex(p["rootHex"])
        except (ValueError, TypeError, KeyError):
            return {"result": "INVALID_INPUT", "field": "hex"}
        if any(len(x) != 32 for x in proof + [leaf, root]):
            return {"result": "INVALID_INPUT", "field": "node-length"}
        r = MK.root_from_inclusion(idx, size, leaf, proof)
        return {"result": "VALID" if r == root else "INVALID_PROOF"}


class LastWinsDuplicates(Correct):
    def decode_body(self, raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise Reject("INVALID_INPUT", "json") from None


class AnyVersion(Correct):
    def check_version(self, body):
        return None


class StoreBeforeValidate(Correct):
    """Persists the record before validation; a rejected request still mutates stored state."""

    def op_ingest(self, p, m):
        try:
            raw = base64.b64decode(p["requestBodyB64"], validate=True)
            body = self.decode_body(raw)
            if isinstance(body, dict) and isinstance(body.get("tenant"), str):
                self.records.append({"tenant": body["tenant"], "evidenceId": body.get("evidenceId"), "n": 0})
            self.validate(body)
        except Reject as r:
            return {"result": r.result, "field": r.field}
        return {"result": "ACCEPTED"}


class CrashOnBadEncoding(Correct):
    """No guard around decoding: invalid encodings raise an unhandled exception."""

    def decode_body(self, raw):
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_dup_reject)


class TruncatesOversize(Correct):
    """Silently truncates oversized content to the limit and accepts it."""

    def content(self, body):
        c = body.get("contentB64")
        if not isinstance(c, str):
            raise Reject("INVALID_INPUT", "contentB64")
        try:
            return base64.b64decode(c, validate=True)[:MAX_CONTENT]
        except (binascii.Error, ValueError):
            raise Reject("INVALID_INPUT", "contentB64") from None


class ProofIndexUnchecked(Correct):
    """Index/size bounds not validated; an out-of-range index is reported as a proof failure."""

    def op_verify_inclusion(self, p, m):
        idx, size = p.get("leafIndex"), p.get("treeSize")
        if isinstance(idx, int) and isinstance(size, int) and not 0 <= idx < size:
            return {"result": "INVALID_PROOF"}
        return super().op_verify_inclusion(p, m)
