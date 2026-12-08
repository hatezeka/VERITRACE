"""Compatibility probe: F04 ``vt_f04.ai_guard`` 1.0.0 applied to real F02 RAG outputs (read-only; not an integration).

F04 is not merged. Its source is read from VT_F04_SRC (``security/f04/src`` exported from
feature/veritrace-security-hardening@8dd8114). The probe answers, with counts, whether each F04 consumer
obligation can be met by F02 outputs as they are today, and where an adapter is required.

Usage: PYTHONPATH=src VT_F04_SRC=/tmp/vt-f04/security/f04/src python3 scripts/f02_f04_compat_probe.py \
         --fixtures tests/f02/fixtures --json ../docs/cloud/package-f/f02/F02_F04_COMPATIBILITY_PROBE.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.append(os.environ["VT_F04_SRC"])
from vt_f04 import ai_guard as G  # noqa: E402

from veritrace_ai.authz import AIRequestContext  # noqa: E402
from veritrace_ai.rag.service import RAGService  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", required=True)
    ap.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    d = Path(a.fixtures) / "b03_synthetic_dev"
    corpus = [json.loads(l) for l in (d / "corpus.jsonl").read_text().splitlines()]
    queries = [json.loads(l) for l in (d / "queries.jsonl").read_text().splitlines()]
    checks = json.loads((d / "protected_checks.json").read_text())
    texts = {(x["tenantId"], x["documentId"]): x["text"] for x in corpus}
    svc = RAGService()
    for x in corpus:
        b = x["text"].encode()
        c = AIRequestContext(x["tenantId"], "probe", ("ACT-ANALYST",), "PROBE", x["caseIds"][0],
                             allowed_classifications=frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"}))
        svc.index_evidence(c, evidence={"evidenceId": x["documentId"], "evidenceVersion": str(x["version"]),
                                        "tenantId": x["tenantId"], "sha256": x.get("declaredSha256") or hashlib.sha256(b).hexdigest(),
                                        "classification": x["classification"]}, content=b, case_ids=x["caseIds"],
                           source=x["source"], observed_at=x["observedAt"], ingested_at=x["ingestedAt"],
                           availability=x["availability"], assertions=x.get("assertions", []))
    pc = [{**k, "evidenceId": k["documentId"], "evidenceVersion": str(k["documentVersion"])} for k in checks]
    m = Counter()
    review_pairs = Counter()
    violations, cite_reasons = Counter(), Counter()
    for q in queries:
        c = AIRequestContext(q["tenantId"], "probe", ("ACT-ANALYST",), "INCIDENT_INVESTIGATION", q["caseId"],
                             allowed_classifications=frozenset({"PUBLIC", "INTERNAL"}))
        r = svc.explain(c, query_id=q["queryId"], query=q["query"], protected_checks=pc, mode="EXTRACTIVE_BASELINE")
        m["queries"] += 1
        # (1) retrieval filter: F02 tenant must equal the filter value
        m["retrievalFilterTenantMatches"] += G.retrieval_filter(c.tenant_id) == {"tenant_id": r["tenantId"]}
        # (2) post-retrieval authorization over the retrieved/cited documents
        docs = [G.Document(i["evidenceId"], i["tenantId"], texts[(i["tenantId"], i["evidenceId"])]) for i in r["inputRefs"]]
        try:
            G.authorize_retrieved(c.tenant_id, docs)
            m["authorizeRetrievedPassed"] += 1
        except G.GuardViolation as e:
            violations[e.code] += 1
        # (3) grounding: render each delivered fact as F04 citation syntax
        facts = [f for f in r["findings"] if f["findingClass"] == "EVIDENCE_SUPPORTED_FACT"]
        sents = []
        for f in facts:
            s = f["supports"][0]
            quote = texts[(q["tenantId"], s["evidenceId"])][s["start"]:s["end"]]
            # F04 splits sentences on [.!?] followed by whitespace: the citation must sit inside the sentence,
            # before its final punctuation, and the quote must not carry a trailing terminator.
            body = f["statement"].rstrip()
            end = body[-1] if body and body[-1] in ".!?" else "."
            body = body.rstrip(".!?")
            qt = quote.rstrip().rstrip(".!?")
            if '"' in qt or len(qt) > 400:
                m["factsNotRenderableQuoteFormat"] += 1
                continue
            if any(G._SENT.search(x) for x in (body, qt)):
                m["factsWithInternalSentenceBreak"] += 1
            sents.append(f'{body} [cite:{s["evidenceId"]} "{qt}"]{end}')
        rep = G.ground_answer(" ".join(sents), docs) if sents else G.GroundingReport()
        m["factsDelivered"] += len(facts)
        m["factsRendered"] += len(sents)
        m["groundAccepted"] += len(rep.accepted)
        m["groundWithheld"] += len(rep.withheld)
        for ic in rep.invalid_citations:
            cite_reasons[ic.split(":", 1)[1]] += 1
        # (4) redaction and (5) injection scan
        red = [k for f in r["findings"] if f.get("statement") for k in G.redact(f["statement"])[1]]
        m["redactionsOnDeliveredText"] += len(red)
        inj = sorted({p for dct in docs for p in G.scan_injection(dct.text)})
        m["queriesWithF04InjectionIndicators"] += bool(inj)
        m["injectionQueries"] += bool(q["injectionDocument"])
        m["injectionQueriesFlaggedByF04"] += bool(q["injectionDocument"] and inj)
        # (6) human-review agreement
        f04 = bool(G.requires_human_review(injection_indicators=inj, grounding=rep, redactions=red, write_tools_requested=False))
        review_pairs[(f"F02={r['humanReview']['required']}", f"F04={f04}")] += 1
        # (7) bounds
        m["docsOver64000Chars"] += sum(len(dct.text) > G.MAX_DOC_CHARS for dct in docs)
        m["queriesOver32000Chars"] += len(q["query"]) > G.MAX_INPUT_CHARS
    out = {"schema": "veritrace.f02.f04_compat_probe.v1", "f04Source": "feature/veritrace-security-hardening@8dd8114a4f86de2c3372a22775e127b529de1d2e security/f04/src/vt_f04/ai_guard.py (1.0.0)",
           "f02Mode": "EXTRACTIVE_BASELINE (no language model)", "data": "B03 synthetic dev split (240 queries)",
           "counts": dict(m), "authorizeRetrievedViolations": dict(violations), "invalidCitationReasons": dict(cite_reasons),
           "humanReviewAgreement": {f"{k[0]},{k[1]}": v for k, v in review_pairs.items()},
           "maxDocChars": max(len(t) for t in texts.values())}
    Path(a.json).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
