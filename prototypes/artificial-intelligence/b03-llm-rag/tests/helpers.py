from __future__ import annotations

import hashlib
import json
from typing import Any

from veritrace_b03.contracts import SCHEMA_DOCUMENT, SCHEMA_MODEL_OUTPUT, AuthorizationContext, IntegrityOutcome, ProtectedCheck
from veritrace_b03.documents import EvidenceStore, parse_document


def raw_doc(doc_id: str = "d1", text: str = "Host ws-1 contacted 192.0.2.7 on port 443. The file a.bin was written.", *, tenant: str = "t1",
            cases: list[str] | None = None, version: int = 1, classification: str = "INTERNAL", declare: bool | str = True,
            availability: str = "AVAILABLE", source_type: str = "INCIDENT_REPORT", observed: str = "2026-01-02T03:04:05Z",
            assertions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if declare is True:
        declared: str | None = hashlib.sha256(text.encode("utf-8")).hexdigest()
    elif declare is False:
        declared = None
    else:
        declared = declare
    return {
        "schema": SCHEMA_DOCUMENT,
        "documentId": doc_id,
        "tenantId": tenant,
        "caseIds": cases or ["c1"],
        "version": version,
        "classification": classification,
        "source": {"sourceId": "s1", "sourceType": source_type, "attribution": "synthetic test", "provenance": "unit test fixture"},
        "text": text,
        "declaredSha256": declared,
        "evidenceRefs": [],
        "observedAt": observed,
        "ingestedAt": "2026-01-02T03:05:00Z",
        "availability": availability,
        "assertions": assertions or [],
        "labels": [],
    }


def store_of(*raws: dict[str, Any]) -> EvidenceStore:
    s = EvidenceStore()
    for r in raws:
        s.register(parse_document(r))
    return s


def auth(tenant: str = "t1", case: str = "c1", principal: str = "p1", **kw: Any) -> AuthorizationContext:
    return AuthorizationContext(tenant, principal, "INVESTIGATION", case, **kw)


def check(doc_id: str, outcome: str, tenant: str = "t1", kind: str = "RAW_SHA256", version: int = 1, cid: str | None = None) -> ProtectedCheck:
    return ProtectedCheck(cid or f"chk-{doc_id}-{kind}-{outcome}", tenant, doc_id, version, kind, IntegrityOutcome(outcome))


def model_output(claims: list[dict[str, Any]] | None = None, *, status: str = "ANSWER", reason: str | None = None,
                 conflicts: list[dict[str, Any]] | None = None, next_steps: list[str] | None = None, **extra: Any) -> str:
    body = {
        "schema": SCHEMA_MODEL_OUTPUT,
        "answerStatus": status,
        "abstentionReason": reason,
        "claims": claims or [],
        "conflictsNoted": conflicts or [],
        "limitations": [],
        "nextSteps": next_steps or [],
    }
    body.update(extra)
    return json.dumps(body)


def claim(text: str, cits: list[dict[str, Any]], kind: str = "OBSERVED_FACT", cid: str = "c1") -> dict[str, Any]:
    return {"claimId": cid, "kind": kind, "text": text, "citations": cits, "modelUncertainty": "UNSTATED"}


def cite_block(block: Any, quote: str, *, start: int | None = None, end: int | None = None, **override: Any) -> dict[str, Any]:
    ch = block.hit.chunk
    c = {"evidenceLabel": block.label, "chunkId": ch.chunk_id, "documentId": ch.document_id, "documentVersion": ch.document_version,
         "quote": quote, "start": start, "end": end}
    c.update(override)
    return c
