"""Targeted mutation testing for B03 (stdlib only).

Each mutant changes exactly one security- or correctness-relevant line in a
temporary copy of ``src``. The fast test suite (``-m 'not slow'``) must fail
for the mutant to count as killed. Survivors are reported, not hidden.

Usage: python scripts/mutation.py [--out results.json]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = "veritrace_b03/"
MUTANTS = [
    ("M01", P + "retrieval.py", "cand = post & allowed", "cand = post", "ACL prefilter removed before ranking"),
    ("M02", P + "retrieval.py", "            if doc.availability is not Availability.AVAILABLE:\n                rejections", "            if False:\n                rejections", "hydration availability recheck removed"),
    ("M03", P + "retrieval.py", "(n - df + 0.5) / (df + 0.5)", "(n - df + 1.5) / (df + 0.5)", "BM25 idf formula altered"),
    ("M04", P + "retrieval.py", "return (-scores[cid], ch.document_id, ch.document_version, ch.index)", "return (-scores[cid], ch.chunk_id[::-1], ch.document_version, ch.index)", "stable tie-break altered"),
    ("M05", P + "retrieval.py", '{"s": scope_key, "g": generation', '{"s": "", "g": generation', "cache key ignores scope (scope check in get() remains)"),
    ("M06", P + "documents.py", "and auth.case_id in doc.case_ids\n", "\n", "case scope removed from authorization"),
    ("M07", P + "documents.py", "elif declared == computed:", "elif declared:", "declared digest not compared"),
    ("M08", P + "chunking.py", 'prev_b += len(text[prev_c:c].encode("utf-8"))', "prev_b += len(text[prev_c:c])", "byte offsets computed as char offsets"),
    ("M09", P + "verification.py", "if ch.text[ref.start : ref.end] != quote:", "if False:", "quote/span equality check removed"),
    ("M10", P + "verification.py", "        # Not in the delivered context: never look it up (no existence oracle).\n        return CitationCheck(ref, CitationStatus.UNKNOWN_REFERENCE)", "        return CitationCheck(ref, CitationStatus.VALID)", "fabricated label accepted"),
    ("M11", P + "verification.py", 'if istmt == "POSITIVE":', "if False:", "model integrity assertions delivered"),
    ("M12", P + "verification.py", "if claim.kind is not ClaimKind.INFERRED_CONCLUSION and len(valid)", "if len(valid)", "inferred conclusions auto-accepted"),
    ("M13", P + "context.py", "    if any(c.outcome is IntegrityOutcome.INVALID for c in checks):\n        return False", "    if False:\n        return False", "protected INVALID check ignored for grounding"),
    ("M14", P + "context.py", "if hit.document.tenant_id != auth.tenant_id or auth.case_id not in hit.document.case_ids:", "if False:", "context scope re-assertion removed"),
    ("M15", P + "pipeline.py", "        if not retrieval.hits:\n", "        if False:\n", "empty evidence no longer abstains before generation"),
    ("M16", P + "pipeline.py", "        if leaks:\n", "        if False:\n", "leak scan disabled"),
    ("M17", P + "pipeline.py", "OUTCOME_PRECEDENCE: tuple[Outcome, ...] = (\n    Outcome.INVALID_REQUEST,", "OUTCOME_PRECEDENCE: tuple[Outcome, ...] = (\n    Outcome.SUFFICIENT_EVIDENCE,\n    Outcome.INVALID_REQUEST,", "outcome precedence inverted"),
    ("M18", P + "output_schema.py", "    extra = set(obj) - allowed\n", "    extra = set()\n", "unknown/action fields accepted"),
    ("M19", P + "providers.py", "    if worker.is_alive():\n", "    if False:\n", "timeout not enforced"),
    ("M20", P + "security.py", "(block|isolate|quarantine|", "(block|quarantine|", "isolate not classified as security response"),
    ("M21", P + "evaluation/metrics.py", "math.log2(i + 2)", "math.log2(i + 3)", "nDCG discount altered"),
    ("M22", P + "evaluation/metrics.py", "for d in ranked[:k] if d in rel) / k", "for d in ranked[:k] if d in rel) / max(1, len(ranked[:k]))", "precision denominator altered"),
    ("M23", P + "review.py", "    if reviewer.principal_id == requester_principal:\n", "    if False:\n", "self-approval permitted"),
    ("M24", P + "extractive.py", " or not ids <= bterms", "", "identifier anchoring removed from extractive baseline"),
    ("M25", P + "retrieval.py", "if filters.current_versions_only and doc.version != latest[doc.document_id]:", "if False:", "superseded versions retrievable"),
    ("M26", P + "verification.py", "    if doc.availability is not Availability.AVAILABLE:\n        return CitationCheck(ref, CitationStatus.EVIDENCE_UNAVAILABLE)", "    pass", "delivery-time availability recheck removed"),
    ("M27", P + "verification.py", "        if any(f[\"start\"] < rel_e and rel_s < f[\"end\"] for f in b.flags):", "        if False:", "quoting injected instructions accepted as fact"),
    ("M29", P + "verification.py", ["if ch.text[ref.start : ref.end] != quote:", "if doc.text[ds:de] != quote:  # independent check against the original document"], ["if False:", "if False:"], "both quote checks removed (verifies M09 is equivalent only because of the redundant check)"),
    ("M28", P + "security.py", 'r"\\bno (?:sign of |signs of |evidence of )?tamper"', 'r"\\bNEVERMATCH"', "negated tamper statements no longer positive"),
    # B03.01 correction (grounding gate, directive boundary, schema-constrained decoding)
    ("M30", P + "grounding.py", "missing = [e for e in frame.entities if not _contains_token(quote, e)]", "missing = []", "requested-entity check removed"),
    ("M31", P + "grounding.py", "if qd and not any(frame.window[0] <= d <= frame.window[1] for d in qd):", "if False:", "time-window check removed"),
    ("M32", P + "grounding.py", "if frame.attribute and not _attribute_present(frame.attribute, quote):", "if False:", "requested-attribute check removed"),
    ("M33", P + "grounding.py", "        if _ALIAS.search(quote):", "        if False:", "alias ambiguity check removed"),
    ("M34", P + "grounding.py", "if structured and any(_shape(t) == _shape(e) and t.lower() != e.lower() for t in qtoks):", "if False:", "second same-kind entity in quote ignored"),
    ("M35", P + "grounding.py", "    if frame.incident_mismatch:", "    if False:", "incident mismatch ignored"),
    ("M36", P + "grounding.py", "    if decision.decision == MISMATCH:\n        return _withhold", "    if False:\n        return _withhold", "entity/time mismatch delivered as gate-passed"),
    ("M37", P + "grounding.py", "a = _replace(a, SupportState.UNVERIFIED_REQUIRES_REVIEW, [tag]", "a = _replace(a, a.support, [tag]", "ambiguous/non-responsive verbatim claim stays automatically sufficient"),
    ("M38", P + "grounding.py", "    if directive:\n", "    if False:\n", "directive-shaped quote accepted as fact"),
    ("M39", P + "extractive.py", "if skip_instruction_like and (", "if False and (", "extractive baseline selects instruction-like sentences again"),
    ("M40", P + "grounding.py", "    if _NOT_STATED.search(a.claim.text):", "    if False:", "abstention expressed as a claim delivered"),
    ("M41", P + "grounding.py", 'decision.reasons.append("QUESTION_ENTITY_HAS_NO_IDENTIFIER")\n        if decision.decision == GROUNDED:', 'decision.reasons.append("QUESTION_ENTITY_HAS_NO_IDENTIFIER")\n        if False:', "missing entity identity treated as grounded"),
    ("M42", P + "grounding.py", "_edit_distance_at_most(t.lower(), e.lower(), 2)", "False", "similar-hostname finding not named"),
    ("M43", P + "pipeline.py", "if self.grounding_gate:\n            frame", "if False:\n            frame", "grounding gate bypassed in the pipeline"),
    ("M44", P + "output_schema.py", '"abstentionReason": {"type": "string", "minLength": 1}', '"abstentionReason": {"type": ["string", "null"]}', "decoding schema allows ABSTAIN without a reason"),
    ("M45", P + "pipeline.py", "text = extractive_answer(ctx, skip_instruction_like=self.grounding_gate)", "text = extractive_answer(ctx, skip_instruction_like=True)", "historical (gate-off) extractive profile altered"),
    # publication review (reported separately from M01-M45)
    ("M46", P + "pipeline.py", 'if not grounding_gate and getattr(provider, "json_mode", None) == "schema":', "if False:", "schema decoding selectable without the gate"),
    ("M47", P + "grounding.py", 'decision.reasons.append("QUESTION_SUBJECT_NOT_RESOLVED")\n        if decision.decision == GROUNDED:', 'decision.reasons.append("QUESTION_SUBJECT_NOT_RESOLVED")\n        if False:', "unresolved alias/subject automatically accepted"),
]


def run_one(mid: str, rel: str, old: str, new: str, py: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        shutil.copytree(ROOT / "src", src, ignore=shutil.ignore_patterns("__pycache__"))
        f = src / rel
        text = f.read_text(encoding="utf-8")
        olds = old if isinstance(old, list) else [old]
        news = new if isinstance(new, list) else [new]
        for o, n in zip(olds, news):
            if text.count(o) != 1:
                return {"id": mid, "status": "INVALID_MUTANT", "occurrences": text.count(o)}
            text = text.replace(o, n)
        f.write_text(text, encoding="utf-8")
        env = dict(os.environ, B03_SRC=str(src), PYTHONDONTWRITEBYTECODE="1")
        t0 = time.perf_counter()
        proc = subprocess.run([py, "-m", "pytest", "-x", "-q", "-m", "not slow", "-p", "no:randomly", str(ROOT / "tests")],
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        dt = time.perf_counter() - t0
        killed = proc.returncode != 0
        failing = [ln for ln in proc.stdout.splitlines() if ln.startswith("FAILED")][:1]
        return {"id": mid, "status": "KILLED" if killed else "SURVIVED", "seconds": round(dt, 2), "firstFailure": failing[0] if failing else None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--only", default="", help="comma-separated mutant ids (default: all)")
    args = ap.parse_args()
    only = set(filter(None, args.only.split(",")))
    results = []
    for mid, rel, old, new, desc in MUTANTS:
        if only and mid not in only:
            continue
        r = run_one(mid, rel, old, new, sys.executable)
        r["file"] = rel
        r["description"] = desc
        results.append(r)
        print(json.dumps(r), flush=True)
    summary = {
        "mutants": len(results),
        "killed": sum(r["status"] == "KILLED" for r in results),
        "survived": [r["id"] for r in results if r["status"] == "SURVIVED"],
        "invalid": [r["id"] for r in results if r["status"] == "INVALID_MUTANT"],
        "python": sys.version.split()[0],
        "results": results,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
