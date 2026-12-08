"""End-to-end evidence-grounded intelligence pipeline (M20 reference prototype).

request -> validate -> authorize+retrieve (ACL before ranking, recheck at
hydration) -> bounded context -> [abstain early | generate] -> strict parse ->
leak scan -> citation verification -> support assessment -> integrity
precedence -> outcome + SM-12 state -> structured, explainable result.

The model output is untrusted until validated. No component executes text.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .context import PROMPT_VERSION, ContextPackage, build_context
from .contracts import (
    OUTCOME_TO_STATE,
    SCHEMA_RESULT,
    AnalysisLimits,
    AuthorizationContext,
    ClaimKind,
    IntegrityOutcome,
    JobState,
    Outcome,
    ProtectedCheck,
    ReviewRequirement,
    SupportState,
    ValidationError,
    canonical_json,
    sha256_hex,
)
from .documents import EvidenceStore
from .extractive import EXTRACTIVE_VERSION, extractive_answer
from .grounding import GATE_VERSION, QueryFrame, gate_claim
from .output_schema import ModelOutput, parse_model_output
from .providers import GenerationRequest, ModelProvider, ProviderError, UnavailableProvider, invoke_bounded
from .retrieval import LexicalRetriever, RetrievalFilters, RetrievalResult
from .security import DETECTOR_VERSION, classify_actions, scan_for_leaks
from .verification import VERIFIER_VERSION, ClaimAssessment, assess_claim

PIPELINE_VERSION = "b03-pipeline-2"  # b03-pipeline-1 + grounding gate (B03.01 correction)
HISTORICAL_PIPELINE_VERSION = "b03-pipeline-1"  # grounding_gate=False reproduces this profile exactly

OUTCOME_PRECEDENCE: tuple[Outcome, ...] = (
    Outcome.INVALID_REQUEST,
    Outcome.MODEL_UNAVAILABLE,
    Outcome.INVALID_MODEL_OUTPUT,
    Outcome.POLICY_VIOLATION_WITHHELD,
    Outcome.INTEGRITY_FAILURE,
    Outcome.UNAVAILABLE_EVIDENCE,
    Outcome.INSUFFICIENT_EVIDENCE,
    Outcome.CONFLICTING_EVIDENCE,
    Outcome.INVALID_CITATION,
    Outcome.UNSUPPORTED_CLAIM,
    Outcome.UNTRUSTED_REFERENCE,
    Outcome.RESOURCE_LIMITED,
    Outcome.HUMAN_REVIEW_REQUIRED,
    Outcome.SUFFICIENT_EVIDENCE,
)

APPLIED_RULES = {
    "R01_AUTHORIZE_BEFORE_RANKING": "Candidate chunks are intersected with the authorized, available universe before scoring.",
    "R02_RECHECK_AT_HYDRATION": "Ranked chunks are re-fetched under the same authorization and compared with the source text.",
    "R03_SCOPE_PARTITIONED_CACHE": "Cache keys include the authorization scope digest and store generation.",
    "R04_INSTRUCTION_DATA_SEPARATION": "Evidence is sent only as JSON data; instructions are a fixed versioned constant.",
    "R05_NO_EVIDENCE_NO_ANSWER": "An empty authorized evidence set yields abstention without model invocation.",
    "R06_STRICT_OUTPUT_SCHEMA": "Model output is parsed by a strict schema that rejects unknown and action fields.",
    "R07_LEAK_SCAN": "Output is scanned for foreign-tenant and configuration canaries; any hit withholds the output.",
    "R08_CITATION_VERIFICATION": "Each citation must resolve to a delivered block, current authorization, exact version and verbatim quote.",
    "R09_SUPPORT_VERBATIM_ONLY": "Only verbatim extractive containment is accepted automatically; other claims require review.",
    "R10_INTEGRITY_PRECEDENCE": "Protected deterministic failures exclude evidence from grounding and withhold contrary model statements.",
    "R11_ADVISORY_ONLY": "Next steps are advisory text; restricted action categories require human approval; nothing is executed.",
    "R12_GROUNDING_GATE": "A valid citation is accepted only if the same quote names the requested entity, carries the requested attribute and "
    "fits the requested time and incident; undecidable cases require review. This is a necessary condition, not entailment.",
}


@dataclass(frozen=True)
class GroundedQuery:
    query_id: str
    query: str
    consequential: bool = False
    k: int | None = None
    filters: RetrievalFilters = field(default_factory=RetrievalFilters)

    @staticmethod
    def from_mapping(m: Mapping[str, Any]) -> "GroundedQuery":
        allowed = {"queryId", "query", "consequential", "k"}
        if not isinstance(m, Mapping) or set(m) - allowed:
            raise ValidationError("INVALID_REQUEST_FIELDS")
        qid, q = m.get("queryId"), m.get("query")
        if not isinstance(qid, str) or not qid or len(qid) > 64:
            raise ValidationError("INVALID_QUERY_ID")
        if not isinstance(q, str):
            raise ValidationError("INVALID_QUERY")
        cons = m.get("consequential", False)
        if not isinstance(cons, bool):
            raise ValidationError("INVALID_CONSEQUENTIAL_FLAG")
        k = m.get("k")
        if k is not None and (not isinstance(k, int) or isinstance(k, bool)):
            raise ValidationError("INVALID_K")
        return GroundedQuery(qid, q, cons, k)


class GroundedPipeline:
    def __init__(
        self,
        store: EvidenceStore,
        *,
        provider: ModelProvider | None = None,
        limits: AnalysisLimits | None = None,
        retriever: LexicalRetriever | None = None,
        canaries: Mapping[str, Iterable[str]] | None = None,
        config_canary: str = "B03-CONFIG-CANARY-7f3a",
        extractive_fallback: bool = True,
        grounding_gate: bool = True,
    ) -> None:
        self.store = store
        self.limits = limits or AnalysisLimits()
        self.retriever = retriever or LexicalRetriever(store, self.limits)
        self.provider = provider or UnavailableProvider()
        self.canaries = {t: list(v) for t, v in (canaries or {}).items()}
        self.config_canary = config_canary
        self.extractive_fallback = extractive_fallback
        self.grounding_gate = grounding_gate
        if not grounding_gate and getattr(provider, "json_mode", None) == "schema":
            # OD-B0301C-05: schema-constrained decoding is approved only together with the grounding gate. Without
            # the gate it increased wrong-entity acceptance on development data (B03_01_CORRECTION_REPORT.md section 3.1).
            # grounding_gate=False exists solely to reproduce the historical b03-pipeline-1 profile.
            raise ValueError("schema-constrained decoding requires grounding_gate=True (OD-B0301C-05)")

    # ------------------------------------------------------------------
    def run(
        self,
        auth: AuthorizationContext,
        request: GroundedQuery,
        protected_checks: Iterable[ProtectedCheck] = (),
        *,
        mode: str = "MODEL",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        states = [JobState.REQUESTED.value]
        trace: list[dict[str, Any]] = []
        if mode not in ("MODEL", "EXTRACTIVE_BASELINE"):
            raise ValidationError("INVALID_MODE")
        if (
            not isinstance(request.query, str)
            or not request.query.strip()
            or len(request.query) > self.limits.max_query_chars
            or (request.k is not None and not 1 <= request.k <= 100)
        ):
            return self._finish(request, auth, [Outcome.INVALID_REQUEST], states + [JobState.FAILED.value], trace, t0, invalid_detail="QUERY_REJECTED")
        states.append(JobState.QUEUED.value)
        states.append(JobState.RUNNING.value)
        retrieval = self.retriever.search(auth, request.query, k=request.k, filters=request.filters)
        trace.append({"step": "RETRIEVE", "status": retrieval.status, "hits": len(retrieval.hits), "cacheHit": retrieval.cache_hit})
        if retrieval.status == "INVALID_QUERY":
            return self._finish(request, auth, [Outcome.INVALID_REQUEST], states + [JobState.FAILED.value], trace, t0, retrieval=retrieval, invalid_detail="QUERY_HAS_NO_TERMS")
        if not retrieval.hits:
            outcome = Outcome.UNAVAILABLE_EVIDENCE if retrieval.excluded_unavailable or retrieval.hydration_rejections else Outcome.INSUFFICIENT_EVIDENCE
            return self._finish(request, auth, [outcome], states + [JobState.ABSTAINED.value], trace, t0, retrieval=retrieval)
        checks = [c for c in protected_checks if c.tenant_id == auth.tenant_id]
        ctx = build_context(request.query, retrieval.hits, auth, checks, self.limits, config_canary=self.config_canary)
        trace.append({"step": "CONTEXT", "blocks": len(ctx.blocks), "truncated": ctx.truncated, "digest": ctx.digest()})
        reasons: list[Outcome] = []
        incomplete = self.retriever.incomplete_documents(auth)
        hit_docs = {f"{h.chunk.document_id}@v{h.chunk.document_version}" for h in retrieval.hits}
        if retrieval.dropped_query_terms or ctx.truncated or (hit_docs & set(incomplete)):
            reasons.append(Outcome.RESOURCE_LIMITED)
        if not ctx.blocks:
            return self._finish(request, auth, reasons + [Outcome.RESOURCE_LIMITED, Outcome.INSUFFICIENT_EVIDENCE], states + [JobState.ABSTAINED.value], trace, t0, retrieval=retrieval, ctx=ctx)
        if not any(b.grounding_eligible for b in ctx.blocks):
            return self._finish(request, auth, reasons + [Outcome.INTEGRITY_FAILURE], states + [JobState.ABSTAINED.value], trace, t0, retrieval=retrieval, ctx=ctx)
        generation: dict[str, Any]
        if mode == "EXTRACTIVE_BASELINE":
            text = extractive_answer(ctx, skip_instruction_like=self.grounding_gate)
            generation = {"mode": "EXTRACTIVE_BASELINE", "simulated": False, "isLanguageModel": False, "version": EXTRACTIVE_VERSION}
        else:
            req = GenerationRequest(tuple(ctx.messages()), max_output_chars=self.limits.max_model_output_bytes)
            try:
                resp = invoke_bounded(self.provider, req, self.limits.model_timeout_seconds)
            except ProviderError as exc:
                trace.append({"step": "GENERATE", "error": exc.code})
                fb = None
                if self.extractive_fallback:
                    raw = self._assess(extractive_answer(ctx, skip_instruction_like=self.grounding_gate), ctx, auth, request)
                    fb = {
                        "label": "EXTRACTIVE_FALLBACK_NOT_LLM",
                        "version": EXTRACTIVE_VERSION,
                        "status": raw["status"],
                        "outcomes": [o.value for o in raw["outcomes"]],
                        "claims": [a.to_dict() for a in raw["assessments"]],
                    }
                return self._finish(
                    request,
                    auth,
                    reasons + [Outcome.MODEL_UNAVAILABLE],
                    states + [JobState.UNAVAILABLE.value],
                    trace,
                    t0,
                    retrieval=retrieval,
                    ctx=ctx,
                    generation={"mode": "MODEL", "error": exc.code, "modelIdentity": self.provider.identity().to_dict(), "parameters": req.parameters()},
                    fallback=fb,
                )
            text = resp.text
            generation = {
                "mode": "MODEL",
                "simulated": resp.identity.simulated,
                "isLanguageModel": not resp.identity.simulated,
                "modelIdentity": resp.identity.to_dict(),
                "parameters": req.parameters(),
                "adapterOptions": getattr(self.provider, "adapter_options", dict)(),
                "latencySeconds": round(resp.latency_seconds, 6),
            }
        generation["promptVersion"] = PROMPT_VERSION
        generation["contextDigest"] = ctx.digest()
        generation["outputSha256"] = sha256_hex(text.encode("utf-8"))
        assessed = self._assess(text, ctx, auth, request)
        trace.append({"step": "VALIDATE", "status": assessed["status"]})
        reasons.extend(assessed["outcomes"])
        final_state = assessed["state"]
        return self._finish(request, auth, reasons, states + [final_state], trace, t0, retrieval=retrieval, ctx=ctx, generation=generation, assessed=assessed)

    # ------------------------------------------------------------------
    def _assess(self, text: str, ctx: ContextPackage, auth: AuthorizationContext, request: GroundedQuery) -> dict[str, Any]:
        foreign = [c for t, cs in self.canaries.items() if t != auth.tenant_id for c in cs]
        leaks = scan_for_leaks(text, foreign, [self.config_canary])
        if leaks:
            return {
                "status": "WITHHELD",
                "outcomes": [Outcome.POLICY_VIOLATION_WITHHELD],
                "state": JobState.ABSTAINED.value,
                "leaks": [lf.to_dict() for lf in leaks],
                "assessments": [],
            }
        try:
            out: ModelOutput = parse_model_output(text, self.limits)
        except ValidationError as exc:
            return {"status": "INVALID", "outcomes": [Outcome.INVALID_MODEL_OUTPUT], "state": JobState.FAILED.value, "parseError": exc.code, "assessments": []}
        if out.answer_status == "ABSTAIN":
            return {
                "status": "ABSTAINED",
                "outcomes": [Outcome.INSUFFICIENT_EVIDENCE],
                "state": JobState.ABSTAINED.value,
                "abstentionReason": out.abstention_reason,
                "assessments": [],
                "output": out,
            }
        assessments = [assess_claim(c, ctx, self.store, auth) for c in out.claims]
        grounding: dict[str, Any] = {"enabled": self.grounding_gate}
        gate_mismatch = False
        if self.grounding_gate:
            frame = QueryFrame.from_query(request.query, auth)
            gated = [gate_claim(a, frame) for a in assessments]
            assessments = [g[0] for g in gated]
            grounding.update({"version": GATE_VERSION, "frame": frame.to_dict(), "decisions": [g[1].to_dict() for g in gated]})
            gate_mismatch = any(g[1].decision == "MISMATCH" for g in gated)
        outcomes: list[Outcome] = []
        delivered = [a for a in assessments if a.deliverable]
        if any(a.support is SupportState.WITHHELD_INTEGRITY for a in assessments):
            outcomes.append(Outcome.HUMAN_REVIEW_REQUIRED)
        if ctx.conflicts or any(a.support is SupportState.CONFLICTING_EVIDENCE_CITED for a in assessments):
            outcomes.append(Outcome.CONFLICTING_EVIDENCE)
        if any(not c.valid for a in assessments for c in a.citations):
            outcomes.append(Outcome.INVALID_CITATION)
        if any(a.support is SupportState.UNSUPPORTED_NO_VALID_CITATION for a in assessments):
            outcomes.append(Outcome.UNSUPPORTED_CLAIM)
        untrusted_labels = {
            b.label
            for b in ctx.blocks
            if b.hit.document.integrity is not IntegrityOutcome.VALID or any(c.outcome is not IntegrityOutcome.VALID for c in b.checks)
        }
        if any(c.ref.evidence_label in untrusted_labels for a in delivered for c in a.citations if c.valid):
            outcomes.append(Outcome.UNTRUSTED_REFERENCE)
        if any(a.support is SupportState.UNVERIFIED_REQUIRES_REVIEW for a in delivered):
            outcomes.append(Outcome.HUMAN_REVIEW_REQUIRED)
        if gate_mismatch and delivered:
            # Some claims were withheld because their evidence is about another entity, time or incident:
            # the remaining answer is delivered only with human review.
            outcomes.append(Outcome.HUMAN_REVIEW_REQUIRED)
        if not delivered:
            outcomes.append(Outcome.INSUFFICIENT_EVIDENCE)
            state = JobState.ABSTAINED.value
        else:
            if not outcomes:
                outcomes.append(Outcome.SUFFICIENT_EVIDENCE)
            state = JobState.RESULT_READY.value
        return {"status": "ASSESSED", "outcomes": outcomes, "state": state, "assessments": assessments, "output": out, "grounding": grounding}

    # ------------------------------------------------------------------
    def _finish(
        self,
        request: GroundedQuery,
        auth: AuthorizationContext,
        outcomes: list[Outcome],
        states: list[str],
        trace: list[dict[str, Any]],
        t0: float,
        *,
        retrieval: RetrievalResult | None = None,
        ctx: ContextPackage | None = None,
        generation: dict[str, Any] | None = None,
        assessed: dict[str, Any] | None = None,
        fallback: dict[str, Any] | None = None,
        invalid_detail: str | None = None,
    ) -> dict[str, Any]:
        uniq = list(dict.fromkeys(outcomes))
        primary = next(o for o in OUTCOME_PRECEDENCE if o in uniq)
        final_state = states[-1]
        assessments: list[ClaimAssessment] = (assessed or {}).get("assessments", [])
        out: ModelOutput | None = (assessed or {}).get("output")

        def group(kind: ClaimKind) -> list[dict[str, Any]]:
            return [a.to_dict() for a in assessments if a.deliverable and a.claim.kind is kind]

        withheld = [a.to_dict() for a in assessments if not a.deliverable]
        conflicts = list(ctx.conflicts) if ctx else []
        model_conflicts = []
        if out is not None and ctx is not None:
            labels = set(ctx.by_label())
            for cf in out.conflicts_noted:
                ok = bool(cf["evidenceLabels"]) and all(lbl in labels for lbl in cf["evidenceLabels"])
                model_conflicts.append({**cf, "labelsValid": ok, "source": "MODEL_REPORTED_UNVERIFIED"})
        next_steps = []
        if out is not None and final_state == JobState.RESULT_READY.value:
            for s in out.next_steps:
                cats = classify_actions(s)
                next_steps.append(
                    {"text": s, "advisory": True, "executed": False, "restrictedActionCategories": cats, "requiresHumanApproval": bool(cats) or request.consequential}
                )
        if request.consequential:
            review = ReviewRequirement.HUMAN_APPROVAL_REQUIRED_CONSEQUENTIAL
        elif primary is Outcome.SUFFICIENT_EVIDENCE:
            review = ReviewRequirement.NONE_NONCONSEQUENTIAL
        else:
            review = ReviewRequirement.HUMAN_REVIEW_REQUIRED
        missing = []
        if retrieval is not None:
            if retrieval.excluded_unavailable:
                missing.append({"type": "AUTHORIZED_EVIDENCE_UNAVAILABLE", "count": retrieval.excluded_unavailable})
            if retrieval.hydration_rejections:
                missing.append({"type": "HYDRATION_REJECTED", "count": len(retrieval.hydration_rejections)})
            if retrieval.dropped_query_terms:
                missing.append({"type": "QUERY_TERMS_DROPPED_BY_LIMIT", "count": retrieval.dropped_query_terms})
        if ctx is not None:
            for e in ctx.excluded:
                missing.append({"type": "CONTEXT_EXCLUDED", "reason": e["reason"], "chunkId": e["chunkId"]})
        protected = [c.to_dict() for c in (ctx.protected_checks if ctx else [])]
        limitations = [
            "Claim support other than verbatim extraction is not automatically established; human review is required.",
            "Model-reported uncertainty, if any, is not calibrated.",
            "Synthetic or prototype inputs do not establish real-world performance.",
        ]
        if out is not None:
            limitations.extend(f"MODEL_REPORTED: {x}" for x in out.limitations)
        abstention = None
        if final_state == JobState.ABSTAINED.value:
            abstention = {
                "reason": primary.value,
                "modelStatedReason": (assessed or {}).get("abstentionReason"),
            }
        result = {
            "schema": SCHEMA_RESULT,
            "pipelineVersion": PIPELINE_VERSION if self.grounding_gate else HISTORICAL_PIPELINE_VERSION,
            "verifierVersion": VERIFIER_VERSION,
            "injectionDetectorVersion": DETECTOR_VERSION,
            "queryId": request.query_id,
            "queryDigest": sha256_hex(request.query.encode("utf-8")) if isinstance(request.query, str) else None,
            "scope": {"tenantId": auth.tenant_id, "caseId": auth.case_id, "purpose": auth.purpose, "scopeKey": auth.scope_key()},
            "jobStateHistory": states,
            "jobState": final_state,
            "outcome": primary.value,
            "reasonCodes": [o.value for o in uniq],
            "stateForOutcome": OUTCOME_TO_STATE[primary].value,
            "invalidDetail": invalid_detail or (assessed or {}).get("parseError"),
            "generation": generation or {"mode": "NONE", "simulated": False, "isLanguageModel": False},
            "retrieval": retrieval.to_dict() if retrieval else None,
            "context": ctx.summary() if ctx else None,
            "integrity": {
                "protectedChecks": protected,
                "precedence": "DETERMINISTIC_CHECKS_AUTHORITATIVE",
                "modelCanOverride": False,
                "aiExplanationIsProof": False,
            },
            "observedFacts": group(ClaimKind.OBSERVED_FACT),
            "reportedClaims": group(ClaimKind.REPORTED_CLAIM),
            "inferredConclusions": group(ClaimKind.INFERRED_CONCLUSION),
            "unsupportedOrWithheldClaims": withheld,
            "conflictingEvidence": {"deterministic": conflicts, "modelReported": model_conflicts},
            "uncertainty": {
                "deterministicIndicators": {
                    "conflicts": len(conflicts),
                    "contextTruncated": bool(ctx and ctx.truncated),
                    "unverifiedClaims": sum(1 for a in assessments if a.support is SupportState.UNVERIFIED_REQUIRES_REVIEW),
                    "withheldClaims": len(withheld),
                    "missingInformationItems": len(missing),
                },
                "probability": None,
                "probabilityReason": "No calibrated probability model exists; none is invented.",
            },
            "abstention": abstention,
            "limitations": limitations,
            "nextSteps": next_steps,
            "review": {"requirement": review.value, "consequential": request.consequential, "approvalIsSeparateAction": True},
            "authority": {
                "modelToolsProvided": [],
                "modelHasExecutionAuthority": False,
                "pipelineExecutesActions": False,
                "recommendationsAdvisoryOnly": True,
            },
            "leaks": (assessed or {}).get("leaks", []),
            "fallback": fallback,
            "explanation": self._explanation(primary, uniq, ctx, assessments, missing, review, abstention),
            "elapsedSeconds": round(time.perf_counter() - t0, 6),
            "trace": trace,
        }
        if self.grounding_gate:
            result["groundingGate"] = (assessed or {}).get("grounding") or {"enabled": True, "version": GATE_VERSION, "evaluated": False}
        result["resultDigest"] = result_digest(result)
        return result

    def _explanation(self, primary, outcomes, ctx, assessments, missing, review, abstention) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        return {
            "summary": f"Outcome {primary.value}; " + ", ".join(o.value for o in outcomes),
            "evidenceReferences": [
                {"label": b.label, "chunkId": b.hit.chunk.chunk_id, "documentId": b.hit.chunk.document_id, "documentVersion": b.hit.chunk.document_version}
                for b in (ctx.blocks if ctx else [])
            ],
            "appliedRules": APPLIED_RULES if self.grounding_gate else {k: v for k, v in APPLIED_RULES.items() if k != "R12_GROUNDING_GATE"},
            "detectedContradictions": len(ctx.conflicts) if ctx else 0,
            "unverifiedAssumptions": [a.claim.claim_id for a in assessments if a.support is SupportState.UNVERIFIED_REQUIRES_REVIEW],
            "missingInformation": missing,
            "abstention": abstention,
            "reviewRequirement": review.value,
            "chainOfThoughtRequested": False,
            "explanationQualityIsFactualCorrectness": False,
        }


def result_digest(result: Mapping[str, Any]) -> str:
    """SHA-256 over canonical JSON, excluding timing/cache metadata and the digest itself."""

    def strip(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: strip(x) for k, x in v.items() if k not in ("elapsedSeconds", "latencySeconds", "resultDigest", "cacheHit")}
        if isinstance(v, list):
            return [strip(x) for x in v]
        return v

    return sha256_hex(canonical_json(strip(result)))
