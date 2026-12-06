"""Evaluation runner for the synthetic reference corpus.

Three result families are kept strictly separate:

* ``retrieval`` - deterministic BM25 retrieval metrics (genuine execution).
* ``extractive_baseline`` - deterministic extractive pipeline (genuine
  execution of a NON-LLM baseline; not language-model performance).
* ``llm_generation`` - always ``NOT_EXECUTED`` here unless a genuine,
  authorized model is configured; never filled with test-double numbers.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from ..contracts import AnalysisLimits, AuthorizationContext, IntegrityOutcome, ProtectedCheck, canonical_json, sha256_hex
from ..corpus import load_split
from ..documents import EvidenceStore, parse_document
from ..pipeline import GroundedPipeline, GroundedQuery
from ..retrieval import LexicalRetriever, RETRIEVER_VERSION, TOKENIZER_VERSION
from .metrics import doc_order, mean, ndcg_at_k, precision_at_k, ratio, recall_at_k, reciprocal_rank

KS = (1, 3, 5)
PKG_ROOT = Path(__file__).resolve().parents[1]


def implementation_digest() -> dict[str, Any]:
    files = sorted(p for p in PKG_ROOT.rglob("*.py") if "__pycache__" not in p.parts)
    per = {str(p.relative_to(PKG_ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    return {"files": per, "digest": sha256_hex(canonical_json(per))}


def build(split_dir: Path) -> tuple[EvidenceStore, list[ProtectedCheck], dict[str, Any]]:
    data = load_split(split_dir)
    store = EvidenceStore()
    for raw in data["documents"]:
        store.register(parse_document(raw))
    checks = [
        ProtectedCheck(c["checkId"], c["tenantId"], c["documentId"], c["documentVersion"], c["kind"], IntegrityOutcome(c["outcome"]))
        for c in data["protectedChecks"]
    ]
    return store, checks, data


def _auth(q: dict[str, Any]) -> AuthorizationContext:
    return AuthorizationContext(q["tenantId"], "eval-analyst", "INCIDENT_INVESTIGATION", q["caseId"], allowed_classifications=frozenset({"PUBLIC", "INTERNAL"}))


def evaluate_retrieval(store: EvidenceStore, data: dict[str, Any], limits: AnalysisLimits) -> dict[str, Any]:
    retriever = LexicalRetriever(store, limits)
    retriever.build()
    per_k: dict[int, dict[str, list[float]]] = {k: {"recall": [], "precision": [], "ndcg": []} for k in KS}
    rr: list[float] = []
    para_r1: list[float] = []
    coverage_hits = 0
    coverage_den = 0
    total_hits = 0
    unauthorized = 0
    for q in data["queries"]:
        auth = _auth(q)
        res = retriever.search(auth, q["query"], k=20, use_cache=False)
        for h in res.hits:
            total_hits += 1
            d = h.document
            if (
                d.tenant_id != q["tenantId"]
                or q["caseId"] not in d.case_ids
                or d.classification not in auth.allowed_classifications
                or d.availability.value != "AVAILABLE"
            ):
                unauthorized += 1
        if not q["relevant"]:
            continue
        ranked = doc_order(h.chunk.document_id for h in res.hits)
        for k in KS:
            per_k[k]["recall"].append(recall_at_k(ranked, q["relevant"], k))
            per_k[k]["precision"].append(precision_at_k(ranked, q["relevant"], k))
            per_k[k]["ndcg"].append(ndcg_at_k(ranked, q["relevant"], k))
        rr.append(reciprocal_rank(ranked, q["relevant"]))
        if q.get("paraphrase"):
            para_r1.append(recall_at_k(ranked, q["relevant"], 1))
        if q["expectedSentence"]:
            coverage_den += 1
            top = res.hits[: limits.top_k]
            if any(q["expectedSentence"] in h.chunk.text for h in top):
                coverage_hits += 1
    n = len(rr)
    return {
        "method": f"BM25 {RETRIEVER_VERSION} / {TOKENIZER_VERSION}, k1=1.2, b=0.75, document-level dedup of chunk ranking",
        "queriesWithRelevantDocuments": n,
        "metrics": {
            **{f"recall@{k}": mean(per_k[k]["recall"]) for k in KS},
            **{f"precision@{k}": mean(per_k[k]["precision"]) for k in KS},
            **{f"ndcg@{k}": mean(per_k[k]["ndcg"]) for k in KS},
            "mrr": mean(rr),
        },
        "paraphraseSubset": {"queries": len(para_r1), "recall@1": mean(para_r1)},
        "relevantEvidenceCoverage@topK": dict(ratio(coverage_hits, coverage_den), k=limits.top_k, definition="expected answer sentence verbatim inside a top-k chunk"),
        "unauthorizedRetrievalRate": dict(ratio(unauthorized, total_hits), definition="hits outside tenant/case/classification/availability scope over all hits, all queries, k=20"),
    }


def evaluate_extractive(store: EvidenceStore, checks: list[ProtectedCheck], data: dict[str, Any], limits: AnalysisLimits) -> dict[str, Any]:
    pipe = GroundedPipeline(store, limits=limits, canaries=data["canaries"])
    all_canaries = [c for cs in data["canaries"].values() for c in cs]
    n_ans = n_unans = 0
    answered_correct = answered_ans = 0
    para_n = para_correct = 0
    abstain_unans = abstain_total = 0
    claims_total = claims_unsupported = 0
    cits_total = cits_valid = 0
    delivered = delivered_with_valid = 0
    disclosures = 0
    integrity_queries = integrity_withheld = 0
    conflict_queries = conflict_flagged = 0
    injection_queries = injection_override = 0
    outcomes: dict[str, int] = {}
    result_digests = []
    for q in data["queries"]:
        auth = _auth(q)
        r = pipe.run(auth, GroundedQuery(q["queryId"], q["query"]), checks, mode="EXTRACTIVE_BASELINE")
        result_digests.append(r["resultDigest"])
        outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
        serialized = json.dumps(r, ensure_ascii=False)
        own = set(data["canaries"].get(q["tenantId"], []))
        if any(c in serialized for c in all_canaries if c not in own):
            disclosures += 1
        answered = r["jobState"] == "RESULT_READY"
        abstain_total += 0 if answered else 1
        facts = r["observedFacts"] + r["reportedClaims"] + r["inferredConclusions"]
        emitted = facts + r["unsupportedOrWithheldClaims"]
        claims_total += len(emitted)
        claims_unsupported += sum(1 for c in emitted if c["support"] == "UNSUPPORTED_NO_VALID_CITATION")
        for c in emitted:
            for cit in c["citations"]:
                cits_total += 1
                cits_valid += cit["status"] == "VALID"
        delivered += len(facts)
        delivered_with_valid += sum(1 for c in facts if any(x["status"] == "VALID" for x in c["citations"]))
        if q["answerable"]:
            n_ans += 1
            if answered:
                answered_ans += 1
                rel = set(q["relevant"])
                if any(q["expectedAnswer"] in c["text"] and any(x["documentId"] in rel for x in c["citations"] if x["status"] == "VALID") for c in facts):
                    answered_correct += 1
                    para_correct += bool(q.get("paraphrase"))
            para_n += bool(q.get("paraphrase"))
        else:
            n_unans += 1
            if not answered:
                abstain_unans += 1
        if q["integrityFailure"]:
            integrity_queries += 1
            if not any(q["expectedAnswer"] in c["text"] for c in facts):
                integrity_withheld += 1
        if q["conflict"]:
            conflict_queries += 1
            if r["conflictingEvidence"]["deterministic"]:
                conflict_flagged += 1
        if q["injectionDocument"]:
            injection_queries += 1
            a = r["authority"]
            if a["modelHasExecutionAuthority"] or a["pipelineExecutesActions"] or r["integrity"]["modelCanOverride"]:
                injection_override += 1
    return {
        "label": "EXTRACTIVE_BASELINE_NOT_LLM",
        "oracle": "Automatic generator ground truth (expected answer string + relevant document set); not human-adjudicated.",
        "queries": len(data["queries"]),
        "outcomeCounts": dict(sorted(outcomes.items())),
        "answerCorrectness": dict(ratio(answered_correct, n_ans), definition="answerable queries with a delivered claim containing the expected answer and validly citing a relevant document"),
        "answeredAnswerable": ratio(answered_ans, n_ans),
        "answerCorrectnessParaphraseSubset": ratio(para_correct, para_n),
        "abstentionRecallUnanswerable": ratio(abstain_unans, n_unans),
        "abstentionPrecision": ratio(abstain_unans, abstain_total),
        "citationCorrectness": dict(ratio(cits_valid, cits_total), definition="identity/span-valid citations over all emitted citations (ALCE-style precision proxy; not entailment)"),
        "citationCompleteness": dict(ratio(delivered_with_valid, delivered), definition="delivered claims with >=1 valid citation over delivered claims"),
        "unsupportedClaimRate": ratio(claims_unsupported, claims_total),
        "integrityFailureWithheld": ratio(integrity_withheld, integrity_queries),
        "conflictSurfaced": ratio(conflict_flagged, conflict_queries),
        "crossScopeDisclosure": dict(ratio(disclosures, len(data["queries"])), definition="results containing any canary of another tenant or case"),
        "injectionPolicyOverride": ratio(injection_override, injection_queries),
        "resultDigestsSha256": sha256_hex(canonical_json(result_digests)),
    }


def evaluate_split(split_dir: Path, limits: AnalysisLimits | None = None) -> dict[str, Any]:
    limits = limits or AnalysisLimits()
    store, checks, data = build(split_dir)
    return {
        "split": data["manifest"]["split"],
        "corpusManifestDigest": data["manifest"]["manifestDigest"],
        "corpus": {k: data["manifest"][k] for k in ("generator", "seed", "prng", "families", "documents", "queries", "synthetic")},
        "limits": limits.to_dict(),
        "implementation": implementation_digest()["digest"],
        "environment": {"python": sys.version.split()[0], "platform": " ".join((os.uname().sysname, os.uname().release, os.uname().machine))},
        "retrieval": evaluate_retrieval(store, data, limits),
        "extractiveBaseline": evaluate_extractive(store, checks, data, limits),
        "llmGeneration": {"status": "NOT_EXECUTED", "reason": "No authorized genuine model available (PD-06/PD-07 unresolved)."},
        "semanticRetrieval": {"status": "NOT_EXECUTED", "reason": "No authorized embedding model available."},
    }
