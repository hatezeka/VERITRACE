"""M19 service boundary (IF-25): authorized extraction with exact offsets and attributable relations.

Reuses ``veritrace_b02.pipeline.NLPPipeline`` unchanged and adds:
  * authorization (CAP-19-01 request/execute), tenant and evidence-grant checks, classification scope;
  * an input integrity precondition: SHA-256 of the supplied bytes must equal the evidence record's digest,
    otherwise nothing is extracted (job FAILED, ``INPUT_DIGEST_MISMATCH``);
  * bounded processing (DEF-F02-NLP-02 / SD-B03-01): documents above ``chunk_threshold_chars`` are split at
    paragraph (then sentence, then whitespace) boundaries into chunks of at most ``chunk_max_chars``; any chunk
    that still contains a run of more than ``max_unbroken_chars`` characters without a sentence terminator or
    newline is subdivided into segments of at most ``max_unbroken_chars`` (B02 context analysis is roughly
    quadratic in clause length: measured 0.03 s at 1,000 and 0.58 s at 5,000 unbroken characters). Each
    chunk is processed independently and offsets are remapped to the original document;
  * independent span re-verification against the original bytes (char and UTF-8 byte offsets); any span
    that does not reproduce its surface is WITHHELD (BS-M19-001-B);
  * the F02 assertion supplement (``assertions.py``; original B02 assertion preserved);
  * DEF-F02-NLP-03 annotation: RFC 5737 / RFC 3849 documentation addresses are labelled
    ``DOCUMENTATION_RANGE`` (B02 labels them PRIVATE via ``ipaddress.is_private``); B02's field is kept;
  * mapping to the IN-06 envelope: mentions are TEXTUAL_ASSERTION (never fact), relations are
    MODEL_INTERPRETATION with ``PROPOSED_INFERENCE_UNADJUDICATED`` and require review.
Text from the document is never executed or followed; instruction-like spans are flagged as data.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from typing import Mapping

from veritrace.errors import NotVisible

from veritrace_b02.pipeline import NLPPipeline, PipelineConfig

from .. import authz
from ..audit import AuditSink, MemoryAuditSink
from ..contracts import BLOCKING_OUTCOMES, build_result, canonical_json, require_valid, sha256_hex, span_support
from ..jobs import AnalysisJob
from . import assertions as supp

SERVICE_VERSION = "f02-nlp-service/0.1.0"
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_PARA = re.compile(r"\n\s*\n")
_SENT_END = re.compile(r"[.!?](?=\s)")
_BREAK = re.compile(r"[.!?](?=\s)|\n")


def longest_unbroken_run(text: str) -> int:
    last, best = 0, 0
    for m in _BREAK.finditer(text):
        best = max(best, m.start() - last)
        last = m.end()
    return max(best, len(text) - last)


def _doc_range(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in _DOC_NETS)


def chunk_bounds(text: str, max_chars: int) -> list[tuple[int, int]]:
    """Split ``text`` into contiguous [start, end) chunks of at most ``max_chars`` characters, preferring
    paragraph, then sentence, then whitespace boundaries. Chunks cover the text exactly once."""
    out: list[tuple[int, int]] = []
    pos, n = 0, len(text)
    while pos < n:
        end = min(pos + max_chars, n)
        if end < n:
            window = text[pos:end]
            cut = None
            paras = [m.end() for m in _PARA.finditer(window)]
            if paras and paras[-1] > max_chars // 4:
                cut = paras[-1]
            if cut is None:
                sents = [m.end() for m in _SENT_END.finditer(window)]
                if sents and sents[-1] > max_chars // 4:
                    cut = sents[-1]
            if cut is None:
                ws = window.rfind(" ")
                cut = ws + 1 if ws > max_chars // 4 else len(window)
            end = pos + cut
        out.append((pos, end))
        pos = end
    return out


class NLPService:
    def __init__(self, pipeline: NLPPipeline | None = None, audit: AuditSink | None = None, *,
                 chunk_threshold_chars: int = 100_000, chunk_max_chars: int = 50_000, max_unbroken_chars: int = 2_000):
        self.pipeline = pipeline or NLPPipeline.from_paths(None, None, None, config=PipelineConfig())
        self.audit = audit or MemoryAuditSink()
        self.chunk_threshold_chars = chunk_threshold_chars
        self.chunk_max_chars = chunk_max_chars
        self.max_unbroken_chars = max_unbroken_chars

    def plan_chunks(self, text: str) -> list[tuple[int, int]] | None:
        """None = process whole; otherwise contiguous chunk bounds covering ``text`` exactly once."""
        long_run = longest_unbroken_run(text) > self.max_unbroken_chars
        if len(text) <= self.chunk_threshold_chars and not long_run:
            return None
        out: list[tuple[int, int]] = []
        for s0, e0 in chunk_bounds(text, self.chunk_max_chars):
            if longest_unbroken_run(text[s0:e0]) > self.max_unbroken_chars:
                out += [(s0 + a, s0 + b) for a, b in chunk_bounds(text[s0:e0], self.max_unbroken_chars)]
            else:
                out.append((s0, e0))
        return out

    # ------------------------------------------------------------------ extraction
    def _run_b02(self, text: str, doc_id: str, source_ref: str) -> tuple[dict, list[dict], bool]:
        """Return (representative native result, mentions/relations remapped, chunked flag)."""
        plan = self.plan_chunks(text)
        if plan is None:
            r = self.pipeline.process(text, doc_id=doc_id, source_ref=source_ref)
            return r, [r], False
        parts = []
        for i, (s, e) in enumerate(plan):
            r = self.pipeline.process(text[s:e], doc_id=f"{doc_id}#c{i}", source_ref=source_ref)
            bshift = len(text[:s].encode("utf-8"))
            for m in r["mentions"]:
                m["start"] += s
                m["end"] += s
                m["byteStart"] += bshift
                m["byteEnd"] += bshift
                for c in m["assertion"].get("cues", []):
                    c["start"] += s
                    c["end"] += s
            for rel in r["relations"]:
                es = rel["evidenceSpan"]
                for k in ("charStart", "charEnd", "triggerStart", "triggerEnd"):
                    es[k] += s
                es["byteStart"] += bshift
                es["byteEnd"] += bshift
            for sent in r.get("sentences", []):
                sent["start"] += s
                sent["end"] += s
                sent["index"] = f"c{i}:{sent['index']}"
            for m in r["mentions"]:
                m["sentenceIndex"] = f"c{i}:{m['sentenceIndex']}"
            for rel in r["relations"]:
                rel["sentenceIndex"] = f"c{i}:{rel['sentenceIndex']}"
            for span in r["document"].get("instructionLikeText", []):
                span["start"] += s
                span["end"] += s
            parts.append(r)
        return parts[0], parts, True

    def extract(self, ctx: authz.AIRequestContext, *, evidence: Mapping, content: bytes,
                protected_checks: list[Mapping] = ()) -> dict:
        """``evidence``: {evidenceId, evidenceVersion, tenantId, sha256, classification} from the evidence vault."""
        t0 = time.perf_counter()
        authz.require(ctx, "ai.nlp.extract")
        eid, ever, etenant = str(evidence["evidenceId"]), str(evidence["evidenceVersion"]), str(evidence["tenantId"])
        authz.require_evidence_granted(ctx, eid, etenant)
        if evidence.get("classification", "RESTRICTED") not in ctx.allowed_classifications:
            raise NotVisible()
        checks = [dict(c) for c in protected_checks if c.get("tenantId") == ctx.tenant_id and c.get("evidenceId") == eid]
        blocked = any(c.get("outcome") in BLOCKING_OUTCOMES for c in checks)
        ref = {"evidenceId": eid, "evidenceVersion": ever, "tenantId": etenant, "sha256": evidence.get("sha256")}
        digest = hashlib.sha256(content).hexdigest() if isinstance(content, (bytes, bytearray)) else None
        job = AnalysisJob(ctx.tenant_id, "NLP", "ai.nlp.extract", ctx.principal_id, digest or "-", SERVICE_VERSION)
        job.start()
        reasons: list[str] = []
        if digest is None or digest != evidence.get("sha256"):
            job.to("FAILED", "INPUT_DIGEST_MISMATCH")
            return self._finish(ctx, job, ref, None, [], checks, ["INPUT_DIGEST_MISMATCH"], t0, chunked=False)
        if len(content) > MAX_DOCUMENT_BYTES:
            job.to("FAILED", "DOCUMENT_TOO_LARGE")
            return self._finish(ctx, job, ref, None, [], checks, ["DOCUMENT_TOO_LARGE"], t0, chunked=False)
        try:
            text = bytes(content).decode("utf-8", "strict")
        except UnicodeDecodeError:
            job.to("FAILED", "UNSUPPORTED_ENCODING")
            return self._finish(ctx, job, ref, None, [], checks, ["UNSUPPORTED_ENCODING"], t0, chunked=False)
        if text.startswith("﻿"):
            job.to("FAILED", "BYTE_ORDER_MARK_NOT_SUPPORTED_BY_OFFSET_CONTRACT")
            return self._finish(ctx, job, ref, None, [], checks, ["BYTE_ORDER_MARK_NOT_SUPPORTED_BY_OFFSET_CONTRACT"],
                                t0, chunked=False)
        head, parts, chunked = self._run_b02(text, eid, f"evidence:{eid}@{ever}")
        status = head["status"] if not chunked else ("FAILED" if any(p["status"] == "FAILED" for p in parts) else
                                                     "PARTIAL" if any(p["status"] == "PARTIAL" for p in parts) else
                                                     "RESULT_READY")
        reasons += sorted({x for p in parts for x in p.get("statusReasons", [])})
        if chunked:
            reasons.append("PROCESSED_IN_BOUNDED_CHUNKS")
            if longest_unbroken_run(text) > self.max_unbroken_chars:
                reasons.append("LONG_UNBROKEN_TEXT_SEGMENTED")
        if blocked:
            reasons.append("INTEGRITY_FAILURE_PRESENT")
        if status == "FAILED":
            job.to("FAILED", "B02_FAILED")
        elif status == "ABSTAINED":
            job.to("ABSTAINED", "B02_ABSTAINED")
        else:
            job.to("RESULT_READY", status)
        findings = self._findings(text, parts, eid, ever, job.job_id) if job.state == "RESULT_READY" else []
        return self._finish(ctx, job, ref, (head, parts), findings, checks, reasons, t0, chunked=chunked, text=text)

    def _findings(self, text: str, parts: list[dict], eid: str, ever: str, job_id: str) -> list[dict]:
        findings: list[dict] = []
        encoded = text.encode("utf-8")
        for p in parts:
            eff = supp.apply(text, p)
            instr = [(s["start"], s["end"]) for s in p["document"].get("instructionLikeText", [])]
            for m in p["mentions"]:
                sup = span_support(eid, ever, text, m["start"], m["end"], byte_start=m["byteStart"], byte_end=m["byteEnd"],
                                   encoded=encoded)
                ok = sup["verified"] and text[m["start"]:m["end"]] == m["surface"]
                annotations = {}
                if m["type"] in ("IPV4", "IPV6") and _doc_range(m.get("normalizedValue") or m["surface"]):
                    annotations["f02AddressClass"] = "DOCUMENTATION_RANGE"
                    annotations["f02AddressClassRule"] = "DEF-F02-NLP-03 (RFC 5737 / RFC 3849)"
                in_instr = any(a <= m["start"] < b or m["start"] <= a < m["end"] for a, b in instr)
                e = eff[m["mentionId"]]
                findings.append({
                    "findingId": f"{job_id}:{m['mentionId']}",
                    "findingClass": "TEXTUAL_ASSERTION" if ok else "WITHHELD",
                    "withheldReason": None if ok else "SPAN_VERIFICATION_FAILED",
                    "producer": "MODEL" if m.get("method") == "STATISTICAL" else "RULES",
                    "entityType": m["type"], "surface": m["surface"] if ok else None,
                    "normalizedValue": m.get("normalizedValue"), "validation": m.get("validation"),
                    "assertion": e["effective"], "b02Assertion": m["assertion"],
                    "assertionSupplement": {"id": supp.SUPPLEMENT_ID, "version": supp.SUPPLEMENT_VERSION,
                                            "cues": e["supplementCues"]},
                    "method": m.get("methodId"), "confidence": m.get("confidence"),
                    "confidenceSemantics": m.get("confidenceSemantics"), "attributes": {**m.get("attributes", {}),
                                                                                         **annotations},
                    "inInstructionLikeText": in_instr, "factuality": "TEXTUAL_ASSERTION_UNVERIFIED",
                    "supports": [sup]})
            for r in p["relations"]:
                es = r["evidenceSpan"]
                sup = span_support(eid, ever, text, es["charStart"], es["charEnd"], byte_start=es["byteStart"],
                                   byte_end=es["byteEnd"], encoded=encoded)
                e = eff[r["relationId"]]
                findings.append({
                    "findingId": f"{job_id}:{r['relationId']}",
                    "findingClass": "MODEL_INTERPRETATION" if sup["verified"] else "WITHHELD",
                    "withheldReason": None if sup["verified"] else "SPAN_VERIFICATION_FAILED",
                    "producer": "RULES", "predicate": r["predicate"], "subjectMentionId": r["subjectMentionId"],
                    "objectMentionId": r["objectMentionId"], "basis": r["basis"], "lifecycle": r["lifecycle"],
                    "assertion": e["effective"], "b02Assertion": r["assertion"],
                    "assertionSupplement": {"id": supp.SUPPLEMENT_ID, "version": supp.SUPPLEMENT_VERSION,
                                            "cues": e["supplementCues"]},
                    "method": r["methodId"], "confidence": r["confidence"],
                    "confidenceSemantics": r["confidenceSemantics"], "supports": [sup]})
        return findings

    def _finish(self, ctx, job, ref, native, findings, checks, reasons, t0, *, chunked: bool, text: str | None = None):
        blocked = any(c.get("outcome") in BLOCKING_OUTCOMES for c in checks)
        head, parts = native if native else (None, [])
        withheld = sum(1 for f in findings if f["findingClass"] == "WITHHELD")
        rels = sum(1 for f in findings if f["findingClass"] == "MODEL_INTERPRETATION")
        instr = sum(len(p["document"].get("instructionLikeText", [])) for p in parts)
        review_reasons = (["PROPOSED_RELATIONS_UNADJUDICATED"] if rels else []) + \
                         (["INTEGRITY_FAILURE_PRESENT"] if blocked else []) + \
                         (["INSTRUCTION_LIKE_TEXT_PRESENT"] if instr else []) + \
                         (["SPANS_WITHHELD"] if withheld else [])
        comps = head["job"]["components"] if head else []
        stat = any(c["id"] == "veritrace.b02.perceptron_ner" and c.get("status") == "ENABLED" for c in comps)
        native_ref = {"schema": head["schema"] if head else "veritrace.b02.nlp_result.v1",
                      "digest": sha256_hex(canonical_json([{k: v for k, v in p.items() if k != "job"} for p in parts]))
                      if parts else None,
                      "recipeDigest": head["job"]["recipeDigest"] if head else None,
                      "pipelineVersion": head["job"]["pipelineVersion"] if head else None,
                      "components": comps, "chunks": len(parts), "chunked": chunked,
                      "rejectedCandidates": sum(len(p.get("rejectedCandidates", [])) for p in parts),
                      "documentReferences": [d for p in parts for d in p.get("documentReferences", [])][:500],
                      "instructionLikeText": [s for p in parts for s in p["document"].get("instructionLikeText", [])]}
        limitations = ["Extracted entities and relations are textual assertions of the source, not verified intelligence.",
                       "Statistical NER and ATT&CK gazetteer are unavailable in this build; deterministic rules only "
                       "(unseen names are under-detected)."]
        if chunked:
            limitations.append("Document processed in bounded chunks; entities and relations are not resolved "
                               "across chunk boundaries, and assertion cues do not reach across a boundary.")
        result = build_result(
            discipline="NLP", capability="CAP-19-01", tenant_id=ctx.tenant_id, job_id=job.job_id,
            requested_by=ctx.principal_id, state_history=job.history,
            model={"kind": "NLP", "modelId": "veritrace.b02.nlp", "version":
                   f"b02-{head['job']['pipelineVersion'] if head else 'n/a'}+{SERVICE_VERSION}+"
                   f"{supp.SUPPLEMENT_ID}/{supp.SUPPLEMENT_VERSION}",
                   "runtime": "GENUINE_MODEL" if stat else "DETERMINISTIC_RULES",
                   "trainingData": "UNKNOWN" if stat else "NOT_APPLICABLE", "simulated": False,
                   "recipeDigest": head["job"]["recipeDigest"] if head else None},
            input_refs=[ref], findings=findings,
            confidence={"value": None, "semantics": "RULE_PRIOR_UNCALIBRATED", "calibrated": False,
                        "note": "per-finding priors are uncalibrated rule priors"},
            uncertainty={"withheldSpans": withheld, "rejectedCandidates": native_ref["rejectedCandidates"],
                         "assertionStates": sorted({f["assertion"]["status"] for f in findings if "assertion" in f})},
            limitations=limitations,
            decision_policy={"policyId": "b02-pd-02-provisional", "version": "PARTIAL->RESULT_READY+reason",
                             "note": "B02-PD-02 unresolved: PARTIAL mapped to RESULT_READY with a degradation reason"},
            human_review={"required": bool(review_reasons), "reasons": review_reasons,
                          "priority": "ELEVATED" if blocked or instr else "ROUTINE", "consequential": False},
            evidence_state="INTEGRITY_FAILED" if blocked else
            ("UNVERIFIED" if job.state == "RESULT_READY" else "NOT_APPLICABLE"),
            protected_integrity=checks, native=native_ref, reason_codes=reasons,
            timing={"seconds": round(time.perf_counter() - t0, 6)})
        require_valid(result, sources={(ref["evidenceId"], ref["evidenceVersion"]): text} if text is not None else None)
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.nlp.extract",
                        outcome=job.state, detail={"jobId": job.job_id, "evidenceIds": [ref["evidenceId"]],
                                                   "reasonCodes": reasons, "findingCount": len(findings),
                                                   "withheldCount": withheld, "resultDigest": result["resultDigest"]})
        return result


def adjudicate(ctx: authz.AIRequestContext, result: Mapping, finding_id: str, decision: str, note_code: str) -> dict:
    """CAP-19-02 adjudication record bound to an exact result digest. The source and result are not mutated."""
    authz.require(ctx, "ai.nlp.adjudicate", resource_scoped=True)
    authz.require_same_tenant(ctx, result["tenantId"])
    if decision not in ("CONFIRMED_BY_REVIEWER", "REJECTED_BY_REVIEWER", "UNRESOLVED"):
        raise ValueError("unsupported adjudication decision")
    if not any(f["findingId"] == finding_id for f in result["findings"]):
        raise NotVisible()
    return {"schema": "veritrace.f02.nlp_adjudication.v1", "tenantId": ctx.tenant_id, "resultDigest": result["resultDigest"],
            "findingId": finding_id, "decision": decision, "reviewer": ctx.principal_id, "noteCode": note_code,
            "effect": "Adjudication annotates a proposed relation; it does not convert it into verified intelligence."}
