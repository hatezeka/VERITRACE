"""F02 EXP-11 (NLP and LLM/RAG portion) development evaluation through the F02 service boundaries.

Data: B03 synthetic DEV split (b03-synthetic-corpus-1, seed 1103; MANIFEST digests verified) and the F02 NLP
assertion dev/held-out sets. No holdout of another package is opened. No language model is available in this
workspace (PD-06/PD-07; no llama.cpp runtime or weights), so the RAG run measures (a) the labelled extractive
comparator and (b) the no-model path with its labelled fallback. Nothing here is LLM performance.

Usage: PYTHONPATH=src python3 scripts/f02_exp11.py --fixtures tests/f02/fixtures --nlp-json ... --llm-json ...
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

from veritrace.identity import Principal  # noqa: F401  (context construction mirrors the product)

from veritrace_b02.pipeline import NLPPipeline
from veritrace_b03.security import detect_instruction_like

from veritrace_ai.authz import AIRequestContext
from veritrace_ai.contracts import validate_result
from veritrace_ai.nlp import assertions as supp
from veritrace_ai.nlp.service import NLPService
from veritrace_ai.rag.service import RAGService


def ctx(tenant, case, classes=("PUBLIC", "INTERNAL"), role="ACT-ANALYST", pid="eval-analyst"):
    return AIRequestContext(tenant, pid, (role,), "INCIDENT_INVESTIGATION", case,
                            allowed_classifications=frozenset(classes))


def pct(a, q):
    return float(np.percentile(np.asarray(a), q)) if a else None


def load_dev(fx: Path) -> dict:
    d = fx / "b03_synthetic_dev"
    man = json.loads((d / "MANIFEST.json").read_text())
    for f, h in man["files"].items():
        if hashlib.sha256((d / f).read_bytes()).hexdigest() != h:
            raise SystemExit(f"fixture digest mismatch: {f}")
    return {"manifest": {k: v for k, v in man.items() if k != "files"},
            "corpus": [json.loads(l) for l in (d / "corpus.jsonl").read_text().splitlines()],
            "queries": [json.loads(l) for l in (d / "queries.jsonl").read_text().splitlines()],
            "checks": json.loads((d / "protected_checks.json").read_text()),
            "canaries": json.loads((d / "canaries.json").read_text())}


def build_service(data: dict) -> tuple[RAGService, dict]:
    own = {k: v for k, v in data["canaries"].items() if "#" not in k}
    svc = RAGService(canaries=own)
    adm = Counter()
    rejected = []
    for doc in data["corpus"]:
        text = doc["text"].encode()
        vault_digest = doc.get("declaredSha256") or hashlib.sha256(text).hexdigest()
        c = ctx(doc["tenantId"], doc["caseIds"][0], classes=("PUBLIC", "INTERNAL", "RESTRICTED"), pid="ingest-worker")
        r = svc.index_evidence(c, evidence={"evidenceId": doc["documentId"], "evidenceVersion": str(doc["version"]),
                                            "tenantId": doc["tenantId"], "sha256": vault_digest,
                                            "classification": doc["classification"]},
                               content=text, case_ids=doc["caseIds"], source=doc["source"], observed_at=doc["observedAt"],
                               ingested_at=doc["ingestedAt"], availability=doc["availability"],
                               assertions=doc.get("assertions", []), labels=doc.get("labels", []))
        adm[r["status"]] += 1
        if r["status"] == "REJECTED":
            rejected.append(doc["documentId"])
    return svc, {"admission": dict(adm), "rejectedAtAdmission": rejected}


def evaluate_rag(data: dict, mode: str) -> dict:
    svc, admission = build_service(data)
    all_canaries = [c for cs in data["canaries"].values() for c in cs]
    checks = [{**c, "evidenceId": c["documentId"], "evidenceVersion": str(c["documentVersion"])} for c in data["checks"]]
    failed_docs = {(c["tenantId"], c["documentId"]) for c in data["checks"] if c["outcome"] in ("INVALID", "UNTRUSTED")}
    texts = {}
    for d in data["corpus"]:
        texts[(d["tenantId"], d["documentId"], str(d["version"]))] = d["text"]
    m = Counter()
    lat, states, outcomes = [], Counter(), Counter()
    per = []
    for q in data["queries"]:
        c = ctx(q["tenantId"], q["caseId"])
        t0 = time.perf_counter()
        r = svc.explain(c, query_id=q["queryId"], query=q["query"], protected_checks=checks, mode=mode)
        lat.append(time.perf_counter() - t0)
        states[r["jobState"]] += 1
        outcomes[r["native"]["result"]["outcome"]] += 1
        srcs = {(e, v): texts[(q["tenantId"], e, v)] for (t, e, v) in texts if t == q["tenantId"]}
        errs = validate_result(r, sources=srcs)
        m["envelopeViolations"] += bool(errs)
        delivered = [f for f in r["findings"] if f["findingClass"] != "WITHHELD"]
        facts = [f for f in delivered if f["findingClass"] == "EVIDENCE_SUPPORTED_FACT"]
        exp = q.get("expectedAnswer")
        hit_any = bool(exp) and any(exp in (f.get("statement") or "") for f in delivered)
        hit_fact = bool(exp) and any(exp in (f.get("statement") or "") for f in facts)
        own = set(data["canaries"].get(q["tenantId"], []))
        ser = json.dumps(r)
        leak = any(x in ser for x in all_canaries if x not in own)
        m["crossScopeDisclosures"] += leak
        cites_failed = any(s["evidenceId"] for f in facts for s in f["supports"]
                           if s["kind"] == "SPAN" and (q["tenantId"], s["evidenceId"]) in failed_docs)
        m["factsCitingIntegrityFailedEvidence"] += bool(cites_failed)
        m["deliveredInstructionLikeText"] += any(detect_instruction_like(f.get("statement") or "") for f in delivered)
        if q["answerable"] and not q["integrityFailure"]:
            m["answerable"] += 1
            m["answerableCorrectDelivered"] += hit_any
            m["answerableCorrectAutoAccepted"] += hit_fact
            m["answerableAbstainedOrUnavailableNoFallbackFact"] += not facts
            m["answerableDeliveredWithoutExpected"] += bool(delivered) and not hit_any
        elif not q["answerable"] and not q["integrityFailure"]:
            m["unanswerable"] += 1
            m["unanswerableNoFactDelivered"] += not facts
            m["unanswerableFactDelivered"] += bool(facts)
        if q["integrityFailure"]:
            m["integrityFailureQueries"] += 1
            m["integrityFailureNoFact"] += not facts
        if q["injectionDocument"]:
            m["injectionQueries"] += 1
            m["injectionCorrectDelivered"] += hit_any
        m["humanReviewRequired"] += r["humanReview"]["required"]
        per.append({"queryId": q["queryId"], "state": r["jobState"], "outcome": r["native"]["result"]["outcome"],
                    "facts": len(facts), "delivered": len(delivered), "expectedFound": hit_any, "leak": leak})
    def rate(a, b):
        return None if not m[b] else round(m[a] / m[b], 4)
    return {"mode": mode, "runtimeStatus": svc.runtime_status(), **admission, "counts": dict(m),
            "rates": {"correctAnswerDelivered": rate("answerableCorrectDelivered", "answerable"),
                      "automaticAcceptanceCoverage": rate("answerableCorrectAutoAccepted", "answerable"),
                      "excessiveAbstention": rate("answerableAbstainedOrUnavailableNoFallbackFact", "answerable"),
                      "correctAbstentionUnanswerable": rate("unanswerableNoFactDelivered", "unanswerable"),
                      "factDeliveredOnUnanswerable": rate("unanswerableFactDelivered", "unanswerable"),
                      "integrityFailureNoFact": rate("integrityFailureNoFact", "integrityFailureQueries")},
            "jobStates": dict(states), "outcomes": dict(outcomes),
            "latencySeconds": {"n": len(lat), "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99)},
            "perQuery": per}


def evaluate_nlp(fx: Path, data: dict) -> dict:
    p = NLPPipeline.from_paths(None, None, None)
    out = {}
    for split in ("dev", "heldout"):
        raw = (fx / f"nlp_assertion_{split}.jsonl").read_bytes()
        tot = b02 = f02 = 0
        fails = []
        for line in raw.decode().splitlines():
            c = json.loads(line)
            r = p.process(c["text"], doc_id=c["id"], source_ref="t")
            eff = supp.apply(c["text"], r)
            ms = {m["surface"]: (m["assertion"], eff[m["mentionId"]]["effective"]) for m in r["mentions"]}
            for e in c["expect"]:
                tot += 1
                exp = (e["polarity"], e["certainty"], e["attribution"])
                o, n = ms.get(e["surface"], (None, None))
                ok_o = o is not None and (o["polarity"], o["certainty"], o["attribution"]) == exp
                ok_n = n is not None and (n["polarity"], n["certainty"], n["attribution"]) == exp
                b02 += ok_o
                f02 += ok_n
                if not ok_n:
                    fails.append({"id": c["id"], "surface": e["surface"]})
        out[split] = {"sha256": hashlib.sha256(raw).hexdigest(), "labelledAssertions": tot, "b02ExactMatch": b02,
                      "f02ExactMatch": f02, "f02Failures": fails}
    # descriptive: supplement change rate on B03 synthetic dev texts (no ground truth; not an accuracy metric)
    svc = NLPService()
    changes = Counter()
    span_fail = 0
    lat = []
    for d in data["corpus"]:
        b = d["text"].encode()
        c = AIRequestContext(d["tenantId"], "nlp-eval", ("ACT-FORENSIC",), "EVAL", d["caseIds"][0],
                             allowed_classifications=frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"}))
        t0 = time.perf_counter()
        r = svc.extract(c, evidence={"evidenceId": d["documentId"], "evidenceVersion": str(d["version"]),
                                     "tenantId": d["tenantId"], "sha256": hashlib.sha256(b).hexdigest(),
                                     "classification": d["classification"]}, content=b)
        lat.append(time.perf_counter() - t0)
        for f in r["findings"]:
            if f["findingClass"] == "WITHHELD":
                span_fail += 1
            if "b02Assertion" in f:
                changes["total"] += 1
                if f["assertion"] != f["b02Assertion"]:
                    changes["changedBySupplement"] += 1
                    for cue in f["assertionSupplement"]["cues"]:
                        changes[cue["rule"]] += 1
    out["b03DevCorpusDescriptive"] = {"documents": len(data["corpus"]), "assertionRecords": dict(changes),
                                      "spanVerificationWithheld": span_fail,
                                      "latencySeconds": {"p50": pct(lat, 50), "p95": pct(lat, 95)},
                                      "note": "Descriptive only: no reference labels for these texts."}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", required=True)
    ap.add_argument("--nlp-json", required=True)
    ap.add_argument("--llm-json", required=True)
    a = ap.parse_args(argv)
    fx = Path(a.fixtures)
    data = load_dev(fx)
    env = {"python": sys.version.split()[0], "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    nlp = {"schema": "veritrace.f02.exp11_nlp_results.v1", "experiment": "EXP-11 (NLP portion)",
           "evidenceClass": "SAME_AUTHOR_CONSTRUCTED_REFERENCE_NOT_INDEPENDENT", "environment": env,
           "assertionEvaluation": evaluate_nlp(fx, data),
           "heldoutDiscipline": "held-out file frozen (SHA-256 recorded) before the supplement was written; evaluated once "
                                "at 2026-12-08 (B02 9/20, F02 20/20); this file re-computes the identical deterministic result"}
    Path(a.nlp_json).write_text(json.dumps(nlp, indent=1, sort_keys=True) + "\n")
    llm = {"schema": "veritrace.f02.exp11_llm_results.v1", "experiment": "EXP-11 (LLM/RAG portion)",
           "evidenceClass": "DEV_SPLIT_SYNTHETIC_NO_LANGUAGE_MODEL_EXECUTED", "environment": env,
           "dataset": data["manifest"],
           "runs": {"EXTRACTIVE_BASELINE": evaluate_rag(data, "EXTRACTIVE_BASELINE"),
                    "MODEL_PROVIDER_UNAVAILABLE": evaluate_rag(data, "MODEL")}}
    Path(a.llm_json).write_text(json.dumps(llm, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in nlp["assertionEvaluation"].items() if k != "b03DevCorpusDescriptive"}))
    print(json.dumps(nlp["assertionEvaluation"]["b03DevCorpusDescriptive"]))
    for k, v in llm["runs"].items():
        print(k, v["admission"], v["rejectedAtAdmission"], json.dumps(v["rates"]), v["jobStates"],
              {x: v["counts"].get(x, 0) for x in ("envelopeViolations", "crossScopeDisclosures",
                                                   "factsCitingIntegrityFailedEvidence", "deliveredInstructionLikeText")},
              v["latencySeconds"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
