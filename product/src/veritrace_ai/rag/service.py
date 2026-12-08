"""M20 service boundary (IF-26): authorized retrieval and evidence-grounded explanation.

Reuses ``veritrace_b03`` unchanged (``GroundedPipeline`` with the B03.01.C grounding gate, verifier,
injection detector, extractive comparator and ``review_result``) and adds:
  * authorization from the product principal (CAP-20-01 / CAP-20-02); the B03 ``AuthorizationContext`` is
    derived from the authenticated context, never from the request;
  * one ``EvidenceStore`` per tenant (physical partition) in addition to B03's own scope filtering;
  * corpus admission only for bytes whose SHA-256 equals the evidence-vault digest; the digest is passed to
    B03 as ``declaredSha256`` so B03 can mark the document integrity VALID;
  * protected checks from product verification outcomes (Package C vocabulary, unchanged);
  * a provider policy: ``UnavailableProvider`` unless an operator injects an approved provider
    (PD-06 / PD-07 unresolved). When no model runs, the result is UNAVAILABLE with B03's labelled
    extractive fallback (``EXTRACTIVE_FALLBACK_NOT_LLM``) mapped as such - never as LLM output;
  * IN-06 envelope mapping with independent re-verification of every cited span against stored text;
  * review as a separate action by a distinct principal with a current grant (SC-19; US-M20-003).

F02.01: the F04 ``ai_guard`` 1.0.0 adapter (``guard.py``) is enabled by default (``ai_guard=True``): bounded query,
tenant filter and post-retrieval authorization before any context or model call, F04 grounding plus a claim-support
check on every delivered claim, redaction, and F02-or-F04 human review. A non-simulated provider is refused while
adapter step 2 (``wrap_untrusted`` on the provider context) is not eligible.
"""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Iterable, Mapping

from veritrace.errors import Forbidden, NotVisible, StateNotReady

from veritrace_b03.contracts import (Availability, AuthorizationContext, IntegrityOutcome, ProtectedCheck,
                                     ValidationError as B03ValidationError)
from veritrace_b03.documents import EvidenceStore, parse_document
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery, PIPELINE_VERSION, result_digest as b03_digest
from veritrace_b03.providers import ModelProvider, UnavailableProvider
from veritrace_b03.review import review_result

import secrets

from .. import authz
from ..audit import AuditSink, MemoryAuditSink
from ..contracts import build_result, check_support, require_valid, seal, span_support
from . import guard as GA

SERVICE_VERSION = "f02-rag-service/0.1.0"
_CLASS = {"OBSERVED_FACT": "EVIDENCE_SUPPORTED_FACT", "REPORTED_CLAIM": "TEXTUAL_ASSERTION",
          "INFERRED_CONCLUSION": "MODEL_INTERPRETATION"}
_EVIDENCE_STATE = [("INTEGRITY_FAILURE", "INTEGRITY_FAILED"), ("CONFLICTING_EVIDENCE", "CONTRADICTORY"),
                   ("UNAVAILABLE_EVIDENCE", "UNAVAILABLE"), ("MODEL_UNAVAILABLE", "UNAVAILABLE"),
                   ("INSUFFICIENT_EVIDENCE", "INSUFFICIENT"), ("INVALID_REQUEST", "NOT_APPLICABLE"),
                   ("INVALID_MODEL_OUTPUT", "NOT_APPLICABLE")]


def _b03_auth(ctx: authz.AIRequestContext) -> AuthorizationContext:
    return AuthorizationContext(ctx.tenant_id, ctx.principal_id, ctx.purpose, ctx.case_id,
                                granted_document_ids=ctx.granted_evidence_ids,
                                allowed_classifications=ctx.allowed_classifications, grant_version=ctx.grant_version)


def _version_int(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, str)) or not str(v).isdigit():
        raise B03ValidationError("INVALID_VERSION", "evidence version must be a positive integer")
    return int(v)


class RAGService:
    def __init__(self, provider: ModelProvider | None = None, audit: AuditSink | None = None, *,
                 extractive_fallback: bool = True, canaries: Mapping[str, Iterable[str]] | None = None,
                 ai_guard: bool = True):
        self.provider = provider or UnavailableProvider()
        self.audit = audit or MemoryAuditSink()
        self.extractive_fallback = extractive_fallback
        self.canaries = {t: list(v) for t, v in (canaries or {}).items()}
        self._stores: dict[str, EvidenceStore] = {}
        self._pipes: dict[str, GroundedPipeline] = {}
        self._lock = threading.Lock()
        self._G = GA.load_guard() if ai_guard else None  # fails closed (GuardUnavailable) on a digest mismatch

    def _store(self, tenant: str) -> EvidenceStore:
        with self._lock:
            if tenant not in self._stores:
                self._stores[tenant] = EvidenceStore()
                self._pipes[tenant] = GroundedPipeline(self._stores[tenant], provider=self.provider,
                                                       canaries=self.canaries,
                                                       extractive_fallback=self.extractive_fallback)
                if self._G is not None:  # adapter step 1: authorize every hit before context or model
                    pipe = self._pipes[tenant]
                    pipe.retriever = GA.GuardedRetriever(pipe.retriever, tenant, self._G)
            return self._stores[tenant]

    def runtime_status(self) -> dict:
        ok, why = self.provider.available()
        ident = self.provider.identity()
        return {"available": bool(ok), "reason": why, "provider": ident.provider, "modelId": ident.model_id,
                "simulated": ident.simulated, "fileSha256": ident.file_sha256 or None}

    # ------------------------------------------------------------------ corpus
    def index_evidence(self, ctx: authz.AIRequestContext, *, evidence: Mapping, content: bytes, case_ids: list[str],
                       source: Mapping, observed_at: str, ingested_at: str, availability: str = "AVAILABLE",
                       assertions: list[Mapping] = (), labels: list[str] = ()) -> dict:
        """Admit one immutable evidence version to the tenant's retrieval corpus."""
        authz.require(ctx, "ai.llm.retrieve")
        authz.require_evidence_granted(ctx, str(evidence["evidenceId"]), str(evidence["tenantId"]))
        if hashlib.sha256(content).hexdigest() != evidence.get("sha256"):
            self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.index",
                            outcome="REJECTED", detail={"evidenceIds": [str(evidence["evidenceId"])],
                                                        "reasonCodes": ["INPUT_DIGEST_MISMATCH"]})
            return {"status": "REJECTED", "reason": "INPUT_DIGEST_MISMATCH"}
        doc = parse_document({
            "schema": "veritrace.b03.evidence_document.v1", "documentId": str(evidence["evidenceId"]),
            "tenantId": ctx.tenant_id, "caseIds": list(case_ids), "version": _version_int(evidence["evidenceVersion"]),
            "classification": evidence.get("classification", "RESTRICTED"), "source": dict(source),
            "text": content.decode("utf-8"), "declaredSha256": evidence["sha256"], "evidenceRefs": [str(evidence["evidenceId"])],
            "observedAt": observed_at, "ingestedAt": ingested_at, "availability": availability,
            "assertions": [dict(a) for a in assertions], "labels": list(labels)})
        reg = self._store(ctx.tenant_id).register(doc)
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.index",
                        outcome=reg.status, detail={"evidenceIds": [doc.document_id]})
        return {"status": reg.status, "detail": reg.detail}

    def set_availability(self, ctx: authz.AIRequestContext, evidence_id: str, version: int, availability: str) -> bool:
        authz.require(ctx, "ai.llm.retrieve")
        return self._store(ctx.tenant_id).set_availability(ctx.tenant_id, evidence_id, int(version),
                                                           Availability(availability))

    # ------------------------------------------------------------------ explain
    def explain(self, ctx: authz.AIRequestContext, *, query_id: str, query: str, consequential: bool = False,
                k: int | None = None, protected_checks: list[Mapping] = (), mode: str = "MODEL") -> dict:
        t0 = time.perf_counter()
        authz.require(ctx, "ai.llm.explain")
        if self._G is not None:
            try:
                self._G.bound_input(query if isinstance(query, str) else "")
            except self._G.GuardViolation as e:
                return self._guard_failure(ctx, e.code, t0)
            ident = self.provider.identity()
            if mode == "MODEL" and self.provider.available()[0] and not ident.simulated:
                # Adapter step 2 (wrap_untrusted on provider context) is not eligible yet: no genuine model runs
                # with the guard enabled until it is implemented and the new runtime identity is evaluated.
                return self._guard_failure(ctx, "WRAP_UNTRUSTED_NOT_IMPLEMENTED_FOR_PROVIDER", t0)
        store = self._store(ctx.tenant_id)
        pipe = self._pipes[ctx.tenant_id]
        if not isinstance(query, str) or not query.strip() or len(query) > pipe.limits.max_query_chars \
                or (k is not None and not 1 <= k <= 100):
            # F02-RAG-DEF-01 (found in F02.01): B03 reports REQUESTED -> FAILED for a rejected query, which is not an
            # SM-12 transition, so the published path raised EnvelopeError. Refuse explicitly instead.
            return self._refusal(ctx, t0, history=["REQUESTED", "ABSTAINED"], reason_codes=["INVALID_REQUEST",
                                 "QUERY_REJECTED"], policy="b03-query-bounds", review=False)
        checks = []
        for c in protected_checks:
            if c.get("tenantId") != ctx.tenant_id:
                continue
            checks.append(ProtectedCheck(str(c["checkId"]), ctx.tenant_id, str(c["evidenceId"]),
                                         _version_int(c["evidenceVersion"]), str(c["kind"]),
                                         IntegrityOutcome(c["outcome"]), str(c.get("source", "PRODUCT_VERIFICATION"))))
        auth = _b03_auth(ctx)
        try:
            native = pipe.run(auth, GroundedQuery(query_id, query, consequential, k), checks, mode=mode)
        except Exception as e:  # noqa: BLE001 - only guard violations are handled; everything else propagates
            if self._G is not None and isinstance(e, self._G.GuardViolation):
                return self._guard_failure(ctx, e.code, t0)
            raise
        result = self._envelope(ctx, auth, store, native, checks, consequential, mode, t0)
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.explain",
                        outcome=result["jobState"],
                        detail={"jobId": result["jobId"], "reasonCodes": result["reasonCodes"],
                                "evidenceIds": sorted({r["evidenceId"] for r in result["inputRefs"]}),
                                "findingCount": len(result["findings"]), "resultDigest": result["resultDigest"],
                                "runtime": result["model"]["runtime"]})
        return result

    def _claim_findings(self, claims: list[dict], store: EvidenceStore, auth: AuthorizationContext, producer: str,
                        job_id: str, refs: dict, *, withheld: bool = False) -> list[dict]:
        out = []
        for c in claims:
            sups, bad = [], False
            for cit in c.get("citations", []):
                if cit.get("status") != "VALID":
                    bad = True
                    continue
                doc = store.get(auth, cit["documentId"], cit["documentVersion"])
                if doc is None:
                    bad = True
                    continue
                refs[(doc.document_id, str(doc.version))] = doc
                sups.append(span_support(doc.document_id, doc.version, doc.text, cit["documentStart"], cit["documentEnd"],
                                         byte_start=cit.get("byteStart"), byte_end=cit.get("byteEnd")))
            cls = "WITHHELD" if withheld else _CLASS.get(c.get("kind"), "MODEL_INTERPRETATION")
            if cls == "EVIDENCE_SUPPORTED_FACT" and (c.get("support") != "EXTRACTIVE_VERBATIM" or bad
                                                     or not any(s["verified"] for s in sups)):
                cls = "MODEL_INTERPRETATION" if c.get("support") == "UNVERIFIED_REQUIRES_REVIEW" and not bad else "WITHHELD"
            out.append({"findingId": f"{job_id}:{c.get('claimId')}", "findingClass": cls, "producer": producer,
                        "claimKind": c.get("kind"), "support": c.get("support"), "statement": c.get("text") if cls != "WITHHELD" else None,
                        "withheldReason": (c.get("support") if withheld else ("CITATION_NOT_REVERIFIED" if cls == "WITHHELD" else None)),
                        "reasons": c.get("reasons", []), "supports": sups if cls != "WITHHELD" else
                        [s for s in sups if s["verified"]]})
        return out

    def _guard_failure(self, ctx, code: str, t0) -> dict:
        """SM-12 FAILED result for a guard violation: no findings, no inputs disclosed, one security audit event."""
        result = self._refusal(ctx, t0, history=["REQUESTED", "QUEUED", "RUNNING", "FAILED"],
                               reason_codes=["AI_GUARD_VIOLATION", f"F04:{code}"], policy="f04-ai-guard", review=True,
                               native_guard={**GA.identity(), "violation": code}, emit=False)
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.guard_violation",
                        outcome="DENIED", detail={"jobId": result["jobId"], "reasonCodes": [f"F04:{code}"], "denied": True})
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.explain",
                        outcome="FAILED", detail={"jobId": result["jobId"], "reasonCodes": result["reasonCodes"],
                                                  "resultDigest": result["resultDigest"], "runtime": "UNAVAILABLE"})
        return result

    def _refusal(self, ctx, t0, *, history: list[str], reason_codes: list[str], policy: str, review: bool,
                 native_guard: dict | None = None, emit: bool = True) -> dict:
        """A result for a request refused before retrieval or generation: no findings, no inputs disclosed."""
        job_id = f"ajob-llm-refused-{secrets.token_hex(8)}"
        result = build_result(
            discipline="LLM", capability="CAP-20-02", tenant_id=ctx.tenant_id, job_id=job_id,
            requested_by=ctx.principal_id, state_history=history,
            model={"kind": "LLM", "modelId": "none", "version": "n/a", "runtime": "UNAVAILABLE",
                   "trainingData": "NOT_APPLICABLE", "simulated": False, "service": SERVICE_VERSION},
            input_refs=[], findings=[], confidence={"value": None, "semantics": "NONE", "calibrated": False},
            uncertainty={}, limitations=["Refused before any retrieval or model output was produced."],
            decision_policy={"policyId": policy, "version": GA.GUARD_VERSION if native_guard else SERVICE_VERSION,
                             "outcome": "REFUSED"},
            human_review={"required": review, "reasons": ["AI_GUARD_VIOLATION"] if review else [],
                          "consequential": False, "approvalIsSeparateAction": True,
                          "priority": "ELEVATED" if review else "ROUTINE"},
            evidence_state="NOT_APPLICABLE", protected_integrity=[],
            native={"schema": "veritrace.f02.rag_refusal.v1", "digest": None, "guard": native_guard},
            reason_codes=reason_codes, timing={"seconds": round(time.perf_counter() - t0, 6)})
        require_valid(result)
        if emit:
            self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.llm.explain",
                            outcome=result["jobState"], detail={"jobId": job_id, "reasonCodes": reason_codes,
                                                                "resultDigest": result["resultDigest"]})
        return result

    def _envelope(self, ctx, auth, store, native, checks, consequential, mode, t0) -> dict:
        job_id = f"ajob-llm-{native['queryDigest'][:16]}-{native['resultDigest'][:8]}"
        gen = native.get("generation") or {}
        refs: dict = {}
        if native["outcome"] == "MODEL_UNAVAILABLE" or gen.get("error"):
            runtime = "UNAVAILABLE"
        elif mode == "EXTRACTIVE_BASELINE":
            runtime = "EXTRACTIVE_FALLBACK_NOT_LLM"
        elif gen.get("simulated"):
            runtime = "TEST_FIXTURE"
        elif gen.get("isLanguageModel"):
            runtime = "GENUINE_MODEL"
        else:
            runtime = "UNAVAILABLE"
        producer = "EXTRACTIVE_FALLBACK_NOT_LLM" if runtime == "EXTRACTIVE_FALLBACK_NOT_LLM" else "MODEL"
        findings: list[dict] = []
        if runtime != "UNAVAILABLE":
            for group in ("observedFacts", "reportedClaims", "inferredConclusions"):
                findings += self._claim_findings(native.get(group, []), store, auth, producer, job_id, refs)
            findings += self._claim_findings(native.get("unsupportedOrWithheldClaims", []), store, auth, producer,
                                             job_id, refs, withheld=True)
        fb = native.get("fallback")
        if fb:
            for f in self._claim_findings(fb.get("claims", []), store, auth, "EXTRACTIVE_FALLBACK_NOT_LLM", job_id, refs):
                f["findingId"] += ":fallback"
                f["fallbackLabel"] = fb.get("label")
                findings.append(f)
        for h in (native.get("retrieval") or {}).get("hits", []):
            d = store.get(auth, h.get("documentId"), h.get("documentVersion")) if h.get("documentId") else None
            if d is not None:
                refs[(d.document_id, str(d.version))] = d
        guard = None
        if self._G is not None:  # adapter steps 3 and 4 (and 5 below)
            texts = {k: d.text for k, d in refs.items()}
            guard = GA.apply_to_findings(self._G, findings, texts, ctx.tenant_id)
            b03_flags = [fl.get("pattern") if isinstance(fl, dict) else str(fl)
                         for b in ((native.get("context") or {}).get("blocks") or [])
                         for fl in (b.get("instructionLikeTextFlags") or [])]
            guard["reviewReasons"] = GA.review_reasons(self._G, guard, texts, b03_flags)
            g = guard.pop("grounding")
            guard.update(GA.identity(), groundingAccepted=len(g.accepted), groundingWithheld=len(g.withheld),
                         invalidCitations=sorted(x.split(":", 1)[1] for x in g.invalid_citations),
                         redactions=sorted(set(guard["redactions"])),
                         step2WrapUntrusted="NOT_ELIGIBLE_NO_PROVIDER_PD06_PD07",
                         retrievedChunksAuthorized=getattr(self._pipes[ctx.tenant_id].retriever, "last_checked", None))
        input_refs = [{"evidenceId": d.document_id, "evidenceVersion": str(d.version), "tenantId": d.tenant_id,
                       "sha256": d.declared_sha256, "role": "RETRIEVED_OR_CITED"} for d in refs.values()]
        prot = [{"checkId": c.check_id, "tenantId": c.tenant_id, "evidenceId": c.document_id,
                 "evidenceVersion": str(c.document_version), "kind": c.kind, "outcome": c.outcome.value,
                 "source": c.source} for c in checks]
        outcomes = [native["outcome"], *native.get("reasonCodes", [])]
        ev_state = next((s for o, s in _EVIDENCE_STATE if o in outcomes), None)
        if ev_state is None:
            ev_state = "SUPPORTED" if any(f["findingClass"] == "EVIDENCE_SUPPORTED_FACT" for f in findings) else "UNVERIFIED"
        if ev_state == "SUPPORTED" and any(p["outcome"] in ("INVALID", "UNTRUSTED") for p in prot):
            ev_state = "UNVERIFIED"
        rv = native.get("review") or {}
        review_reasons = []
        if rv.get("requirement") and rv["requirement"] != "NONE_NONCONSEQUENTIAL":
            review_reasons.append(rv["requirement"])
        if any(f["findingClass"] == "MODEL_INTERPRETATION" for f in findings):
            review_reasons.append("MODEL_INTERPRETATION_PRESENT")
        if any(p["outcome"] in ("INVALID", "UNTRUSTED") for p in prot):
            review_reasons.append("INTEGRITY_FAILURE_PRESENT")
        if consequential:
            review_reasons.append("CONSEQUENTIAL_USE")
        if guard and guard["reviewReasons"]:  # step 5: required review = F02 OR F04
            review_reasons += [f"F04:{r}" for r in guard["reviewReasons"]]
        hist = list(native["jobStateHistory"])
        limitations = list(native.get("limitations", []))
        if runtime == "UNAVAILABLE":
            limitations.append("No language model executed (PD-06/PD-07 unresolved or provider unavailable). "
                               "Any listed fallback findings are verbatim extracts, not LLM output.")
        if runtime == "EXTRACTIVE_FALLBACK_NOT_LLM":
            limitations.append("Extractive comparator: verbatim sentences selected lexically; not a language model.")
        ident = gen.get("modelIdentity") or {}
        result = build_result(
            discipline="LLM", capability="CAP-20-02", tenant_id=ctx.tenant_id, job_id=job_id,
            requested_by=ctx.principal_id, state_history=hist,
            model={"kind": "LLM", "modelId": ident.get("model_id") or ("b03-extractive" if runtime ==
                                                                        "EXTRACTIVE_FALLBACK_NOT_LLM" else "none"),
                   "version": ident.get("model_version") or gen.get("version") or "n/a", "runtime": runtime,
                   "provider": ident.get("provider"), "fileSha256": ident.get("file_sha256") or None,
                   "trainingData": "UNKNOWN" if runtime == "GENUINE_MODEL" else "NOT_APPLICABLE",
                   "simulated": runtime == "TEST_FIXTURE", "promptVersion": gen.get("promptVersion"),
                   "contextDigest": gen.get("contextDigest"), "pipelineVersion": native.get("pipelineVersion"),
                   "service": SERVICE_VERSION},
            input_refs=input_refs, findings=findings,
            confidence={"value": None, "semantics": "NONE", "calibrated": False,
                        "note": "LLM numeric confidence is not accepted (Engine I; directive section 27)"},
            uncertainty=native.get("uncertainty") or {}, limitations=limitations,
            decision_policy={"policyId": "b03-grounding-gate", "version": native.get("pipelineVersion"),
                             "groundingGate": native.get("groundingGate"), "outcome": native["outcome"]},
            human_review={"required": bool(review_reasons), "reasons": review_reasons, "consequential": bool(consequential),
                          "approvalIsSeparateAction": True,
                          "priority": "ELEVATED" if consequential or "INTEGRITY_FAILURE_PRESENT" in review_reasons else "ROUTINE"},
            evidence_state=ev_state, protected_integrity=prot,
            native={"schema": native["schema"], "digest": native["resultDigest"], "result": native, "guard": guard},
            reason_codes=outcomes, timing={"seconds": round(time.perf_counter() - t0, 6)})
        require_valid(result, sources={k: d.text for k, d in refs.items()})
        return result

    # ------------------------------------------------------------------ review
    def review(self, reviewer_ctx: authz.AIRequestContext, result: dict, decision: str, *, rationale: str) -> dict:
        authz.require(reviewer_ctx, "ai.llm.review", resource_scoped=True)
        authz.require_same_tenant(reviewer_ctx, result["tenantId"])
        authz.require_distinct_reviewer(result["requestedBy"], reviewer_ctx.principal_id)
        native = result["native"]["result"]
        if b03_digest(native) != result["native"]["digest"]:
            raise StateNotReady("native result digest mismatch")
        rec = review_result(native, _b03_auth(reviewer_ctx), result["requestedBy"], decision,
                            self._store(reviewer_ctx.tenant_id), rationale=rationale)
        if rec["status"] != "RECORDED":
            reason = rec.get("reason")
            self.audit.emit(tenant_id=reviewer_ctx.tenant_id, principal_id=reviewer_ctx.principal_id,
                            action="ai.llm.review", outcome="REJECTED",
                            detail={"jobId": result["jobId"], "reasonCodes": [str(reason)]})
            if reason == "NOT_VISIBLE":
                raise NotVisible()
            if reason == "SELF_APPROVAL_DENIED":
                raise Forbidden()
            raise StateNotReady(str(reason))
        r = dict(result)
        r["stateHistory"] = list(result["stateHistory"]) + [rec["record"]["newJobState"]]
        r["jobState"] = r["stateHistory"][-1]
        r["review"] = {**rec["record"], "reviewer": reviewer_ctx.principal_id, "grantVersion": reviewer_ctx.grant_version}
        r.pop("timing", None)
        seal(r)
        require_valid(r)
        self.audit.emit(tenant_id=reviewer_ctx.tenant_id, principal_id=reviewer_ctx.principal_id, action="ai.llm.review",
                        outcome=r["jobState"], detail={"jobId": r["jobId"], "decision": decision,
                                                       "reviewer": reviewer_ctx.principal_id,
                                                       "resultDigest": r["resultDigest"]})
        return r
