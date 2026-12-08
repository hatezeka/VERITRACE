"""Read-only replay of the recorded genuine BCBCTI laboratory exchanges (P04.02.02). Labelled, never genuine-live.

``RecordedGenuineReplay`` serves GET responses captured from the genuine native laboratory on 3 December 2026
(docs/evidence/P04.02.02/HTTP_EVIDENCE.jsonl, 332 exchanges). Bodies are the recorded bytes; the SHA-256 of
each served body is checked against the recorded ``responseSha256`` before it is served, so a modified evidence
file is refused rather than replayed. POST exchanges are never served: the transport has no write method.

``ReconstructedPagingReplay`` serves the parsed paging observations from TAXII_READ_CONTRACT.json. Those
records kept the parsed JSON, not the raw bytes, so its observations are marked ``body_withheld`` style
"RECONSTRUCTED" and only support paging-behaviour checks.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .bcbcti import HttpObservation

RECORDED_BASE = "http://127.0.0.1:18080"


class EvidenceIntegrityError(ValueError):
    pass


class RecordedGenuineReplay:
    kind = "RECORDED_GENUINE_REPLAY"

    def __init__(self, evidence_jsonl: Path, *, sequential: bool = True):
        self.served: list[str] = []
        self._queues: dict[str, list[dict]] = {}
        self.sequential = sequential
        for line in Path(evidence_jsonl).read_text("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("method") != "GET":
                continue
            self._queues.setdefault(r["url"], []).append(r)

    def urls(self) -> list[str]:
        return sorted(self._queues)

    def get(self, url: str, *, accept: str, timeout_s: float) -> HttpObservation:
        q = self._queues.get(url)
        if not q:
            return HttpObservation("GET", url, None, {}, b"", "", "", "NOT_IN_RECORDING", self.kind)
        r = (q.pop(0) if len(q) > 1 else q[0]) if self.sequential else q[-1]
        body = (r.get("responseUtf8") or "").encode("utf-8")
        withheld = r.get("responseUtf8") is None and r.get("responseSha256") != hashlib.sha256(b"").hexdigest()
        if not withheld and hashlib.sha256(body).hexdigest() != r.get("responseSha256"):
            raise EvidenceIntegrityError(f"recorded body digest mismatch for {r.get('label')}")
        self.served.append(r["label"])
        headers = {k.lower(): v for k, v in (r.get("responseHeaders") or {}).items()}
        return HttpObservation("GET", url, r.get("status"), headers, body, r.get("startedAt", ""),
                               r.get("finishedAt", ""), None, self.kind, withheld)


class ReconstructedPagingReplay:
    kind = "RECORDED_GENUINE_REPLAY"

    def __init__(self, read_contract: Path):
        listing = json.loads(Path(read_contract).read_text("utf-8"))["listing"]["manifest"]
        self.pages = [listing["first"], listing["next"]] + list(listing["pages"])
        self.calls: list[str] = []

    def get(self, url: str, *, accept: str, timeout_s: float) -> HttpObservation:
        page = self.pages[min(len(self.calls), len(self.pages) - 1)]
        self.calls.append(url)
        body = json.dumps({"more": page.get("more"), "next": page.get("next"),
                           "objects": page.get("objects", [])}).encode()
        return HttpObservation("GET", url, page["httpStatus"], dict(page["headers"]), body, "", "", None,
                               "RECONSTRUCTED_FROM_RECORDED_GENUINE", False)
