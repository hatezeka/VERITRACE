"""F02.01 adapter onto F04 ``vt_f04.ai_guard`` 1.0.0 (F02_F04_AI_GUARD_COMPATIBILITY.md section 2, steps 1-7).

The guard is a pinned, byte-identical copy (``veritrace_ai/F04_COMPONENT_PROVENANCE.json``); ``load_guard`` checks
its SHA-256 against the F04 component manifest value before importing it and fails closed on any mismatch. The
guard implementation is used as published and is never re-implemented here.

Adapter steps:
  1. ``bound_input`` on the query before retrieval; ``retrieval_filter`` must equal the request tenant; and
     ``authorize_retrieved`` on every retrieved chunk inside the retriever wrapper, so a violation stops the job
     **before** any context is built or any model is called. A violation is a FAILED job and a security event.
  2. ``wrap_untrusted`` on provider context: NOT ELIGIBLE in this candidate. No provider runs (PD-06/PD-07), B03 is
     frozen and renders the context itself, and a changed prompt is a new runtime identity that must be evaluated
     separately. ``RAGService`` refuses to run a real provider with the guard enabled until this step exists.
  3. Delivered claims are rendered in F04 citation syntax (one sentence per claim, citation inside the sentence,
     before the final terminator, quote = the exact cited span) and ``ground_answer`` decides; a rejected claim is
     withheld, never repaired. In addition, ``claim_support`` checks that the claim's content is actually carried
     by its cited spans: a syntactically valid citation does not make an unsupported claim acceptable.
  4. ``redact`` on every delivered statement.
  5. Human review = F02 OR F04 (``requires_human_review``), with the F04 reasons appended; injection indicators are
     the union of F04 ``scan_injection`` and B03's own detector.
  6. Frozen B01/B02/B03 and private holdouts are never modified or tuned against (constraint; nothing to run).
  7. F04-DEP-05 (diskcache, llama.cpp server cache): no llama.cpp runtime exists in F02; recorded as an open
     precondition for any genuine runtime.

``claim_support`` is lexical and deterministic. It recognises verbatim support and content-anchor support with
consistent negation; it does not understand meaning. Prompt injection is **not** eliminated by any of this.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import re
from pathlib import Path
from typing import Any, Mapping

GUARD_VERSION = "1.0.0"
GUARD_SHA256 = "e4df33a9b47616db69f492ee4acdac3465109b7d3368ec4bd8ddd28fad531bc1"  # security/f04/COMPONENTS.json
GUARD_SOURCE = "feature/veritrace-security-hardening@8dd8114a4f86de2c3372a22775e127b529de1d2e security/f04/src/vt_f04/ai_guard.py"
ADAPTER_VERSION = "f02.01-ai-guard-adapter/1.0.0"
_DOC_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_NEG = re.compile(r"\b(not|no|never|none|without|did\s*n[o']?t|does\s*n[o']?t|is\s*n[o']?t|was\s*n[o']?t|cannot|"
                  r"denied|denies|absent|false)\b", re.I)
_ANCHOR = re.compile(r"CVE-\d{4}-\d{4,}|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{8,64}\b|\b[A-Za-z]*\d[A-Za-z0-9_.:/-]*\b|"
                     r"\b[A-Z][A-Za-z0-9_-]{1,}\b")
_TOKEN = re.compile(r"[A-Za-z0-9_.:/-]+")
# Capitalised function words are not content anchors (sentence-initial "The" says nothing about the evidence).
_STOP = frozenset("a an and as at but by for from he her his how i if in into is it its no not of on or our she so "
                  "that the their them then there these they this those to was we were what when where which while "
                  "who why will with you".split())


class GuardUnavailable(RuntimeError):
    pass


def load_guard():
    """Import the pinned guard after verifying its bytes; any deviation is a hard failure (fail closed)."""
    spec = importlib.util.find_spec("vt_f04.ai_guard")
    if spec is None or not spec.origin:
        raise GuardUnavailable("vt_f04.ai_guard not installed")
    digest = hashlib.sha256(Path(spec.origin).read_bytes()).hexdigest()
    if digest != GUARD_SHA256:
        raise GuardUnavailable(f"vt_f04.ai_guard digest {digest[:16]} does not match the pinned {GUARD_SHA256[:16]}")
    mod = importlib.import_module("vt_f04.ai_guard")
    from vt_f04 import COMPONENT_VERSIONS
    if COMPONENT_VERSIONS.get("ai_guard") != GUARD_VERSION:
        raise GuardUnavailable("vt_f04 component version mismatch")
    return mod


def identity() -> dict:
    return {"component": "vt_f04.ai_guard", "version": GUARD_VERSION, "sha256": GUARD_SHA256, "source": GUARD_SOURCE,
            "adapter": ADAPTER_VERSION}


class GuardedRetriever:
    """Wraps the B03 retriever instance (composition; B03 code unchanged). Step 1: tenant filter and post-retrieval
    authorization of every hit before the pipeline builds context or calls a provider."""

    def __init__(self, inner, tenant_id: str, G):
        self._inner, self._tenant, self._G = inner, tenant_id, G
        self.last_checked = 0

    def search(self, auth, query, **kw):
        if self._G.retrieval_filter(auth.tenant_id) != {"tenant_id": self._tenant}:
            raise self._G.GuardViolation("RETRIEVAL_FILTER_MISMATCH")
        result = self._inner.search(auth, query, **kw)
        docs = [self._G.Document(h.chunk.chunk_id, h.chunk.tenant_id, h.chunk.text) for h in result.hits]
        self._G.authorize_retrieved(auth.tenant_id, docs)
        self.last_checked = len(docs)
        return result

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _norm(s: str) -> str:
    return " ".join(s.split()).casefold()


def claim_support(statement: str, quotes: list[str]) -> tuple[str, list[str]]:
    """Deterministic support relation between a claim and its cited spans.

    VERBATIM          the claim (whitespace- and case-normalised, terminators ignored) occurs inside one cited span
    ANCHORED          every content anchor of the claim (identifiers, numbers, addresses, CVE ids, hashes,
                      capitalised names) occurs in the cited spans and negation agrees (present in both or neither)
    UNSUPPORTED       otherwise; ``detail`` lists the missing anchors or the polarity conflict
    """
    st = _norm(statement).rstrip(".!? ")
    qs = [_norm(q) for q in quotes]
    # Polarity first: "traffic went to X" is a substring of "no traffic went to X" but is not supported by it.
    polarity_conflict = bool(_NEG.search(statement)) != bool(_NEG.search(" ".join(quotes)))
    if st and not polarity_conflict and any(st in q for q in qs):
        return "VERBATIM", []
    joined = " ".join(qs)
    tokens = {t.strip(".:/-") for t in _TOKEN.findall(joined)}  # whole tokens: "APT2" is not carried by "APT28"
    anchors = {a.casefold().strip(".:/-") for a in _ANCHOR.findall(statement)} - _STOP
    missing = sorted(a for a in anchors if a not in tokens)
    if not anchors:
        missing = ["NO_CONTENT_ANCHORS"]
    if polarity_conflict:
        missing.append("NEGATION_MISMATCH")
    return ("ANCHORED", []) if not missing else ("UNSUPPORTED", missing)


def render_claim(statement: str, cites: list[tuple[str, str]]) -> str | None:
    """F04 citation syntax: the citation sits inside the sentence, before its final terminator. Returns None when a
    citation cannot be expressed in F04 syntax (document id pattern, quote with a double quote or over 400
    characters): such a claim is withheld, not reformatted to pass."""
    body = statement.rstrip()
    end = body[-1] if body and body[-1] in ".!?" else "."
    body = body.rstrip(".!?")
    parts = []
    for doc_id, quote in cites:
        q = quote.strip().rstrip(".!?").strip()
        if not _DOC_ID.match(doc_id) or not q or '"' in q or len(q) > 400:
            return None
        parts.append(f'[cite:{doc_id} "{q}"]')
    return f"{body} {' '.join(parts)}{end}"


def apply_to_findings(G, findings: list[dict], texts: Mapping[tuple[str, str], str], tenant_id: str) -> dict:
    """Steps 3 and 4 over already-built F02 findings (mutated in place). Returns the guard report."""
    docs: dict[str, Any] = {}
    for (eid, _ver), text in texts.items():
        docs[eid] = G.Document(eid, tenant_id, text)
    report = {"checked": 0, "accepted": 0, "withheld": 0, "notRenderable": 0, "unsupported": 0,
              "groundingRejected": 0, "redactions": [], "supportRelations": {}}
    agg = G.GroundingReport()
    for f in findings:
        if f["findingClass"] == "WITHHELD" or not f.get("statement"):
            continue
        report["checked"] += 1
        spans = [s for s in f.get("supports", []) if s.get("kind") == "SPAN" and s.get("verified")]
        cites = [(s["evidenceId"], texts[(s["evidenceId"], str(s["evidenceVersion"]))][s["start"]:s["end"]])
                 for s in spans if (s["evidenceId"], str(s["evidenceVersion"])) in texts]
        reason = None
        sentence = render_claim(f["statement"], cites) if cites else None
        if not cites:
            reason = "F04_UNCITED_STATEMENT"
        elif sentence is None:
            reason = "F04_CITATION_NOT_RENDERABLE"
            report["notRenderable"] += 1
        else:
            rep = G.ground_answer(sentence, [docs[e] for e, _ in cites if e in docs])
            agg.accepted += rep.accepted
            agg.withheld += rep.withheld
            agg.invalid_citations += rep.invalid_citations
            if rep.withheld or rep.invalid_citations or not rep.accepted:
                reason = "F04_GROUNDING_REJECTED"
                report["groundingRejected"] += 1
            else:
                relation, missing = claim_support(f["statement"], [q for _, q in cites])
                report["supportRelations"][relation] = report["supportRelations"].get(relation, 0) + 1
                if relation == "UNSUPPORTED" or (f["findingClass"] == "EVIDENCE_SUPPORTED_FACT" and relation != "VERBATIM"):
                    reason = "CLAIM_NOT_SUPPORTED_BY_CITED_SPAN"
                    report["unsupported"] += 1
                f["guardSupport"] = {"relation": relation, "missing": missing[:20]}
        if reason:
            f.update(findingClass="WITHHELD", statement=None, withheldReason=reason,
                     supports=[s for s in f.get("supports", []) if s.get("verified")])
            report["withheld"] += 1
            continue
        red, kinds = G.redact(f["statement"])
        if kinds:
            f["statement"], f["redactions"] = red, kinds
            report["redactions"] += kinds
        report["accepted"] += 1
    report["grounding"] = agg
    return report


def review_reasons(G, report: dict, texts: Mapping[tuple[str, str], str], b03_indicators: list[str]) -> list[str]:
    """Step 5: F04 review reasons; injection indicators are the union of F04 and B03 detections."""
    inj = sorted({p for t in texts.values() for p in G.scan_injection(t)} | set(b03_indicators))
    return G.requires_human_review(injection_indicators=inj, grounding=report["grounding"],
                                   redactions=report["redactions"], write_tools_requested=False)
