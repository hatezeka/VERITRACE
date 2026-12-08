"""F02 assertion supplement for B02 context analysis (candidate ``f02-nlp-assertion-supplement/0.1.0``).

Defect addressed (DEF-F02-NLP-01, observed 2026-12-08 on B02 @0326e45 in deterministic-fallback mode):
B02's lexicon recognises participles ("suspected", "believed") and "we assess", but not finite reporting
verbs with a third-party subject. "Researchers suspect APT29 exploited CVE-2021-44228." is returned as
AFFIRMED / STATED / SOURCE_AUTHOR, i.e. an unattributed, certain statement. That overstates certainty and
hides the source of the claim.

Correction rules (monotone; they can only weaken a claim, never strengthen it):
  S-1  certainty STATED -> UNCERTAIN when a supplementary uncertainty cue occurs in the mention's clause
       before the mention end (HYPOTHETICAL is never changed).
  S-2  attribution SOURCE_AUTHOR -> THIRD_PARTY_REPORTED when a third-party reporting frame
       (<third-party noun> [<=2 words] <reporting verb>) occurs in the clause before the mention end
       (QUOTED is never changed).
  S-3  polarity is never changed.
  S-4  status is recomputed with B02's own precedence; the original B02 assertion is preserved verbatim
       next to the effective one (``b02Assertion``), with the supplement cues recorded.
The rule set was developed against ``tests/f02/fixtures/nlp_assertion_dev.jsonl``; the held-out file was
frozen (SHA-256 recorded in F02_NLP_EVALUATION_RESULTS.json) before this module was written.
"""

from __future__ import annotations

import re

SUPPLEMENT_ID = "f02-nlp-assertion-supplement"
SUPPLEMENT_VERSION = "0.1.0"

_UNCERTAIN = [re.compile(p, re.I) for p in (
    r"\bsuspects?\b", r"\bsuspecting\b", r"\bbelieves?\b", r"\bassess(?:es|ed)?\b", r"\bpurported(?:ly)?\b",
    r"\b(?:low|moderate)[- ]confidence\b", r"\btentative(?:ly)?\b", r"\bpossibly\b",
)]
_THIRD_PARTY = (r"(?:researchers?|analysts?|investigators?|responders?|vendors?|officials?|experts?|auditors?|"
                r"authorities|agencies|agency|firms?|companies|company|sources?|reports?|advisor(?:y|ies)|"
                r"journalists?|media)")
_REPORTING = (r"(?:suspects?|suspected|believes?|believed|assess(?:es|ed)?|says?|said|reports?|reported|"
              r"observed|found|attribut(?:e|es|ed)|notes?|noted|warns?|warned|claims?|claimed|state[sd]?|"
              r"indicated?|allege[sd]?)")
_FRAME = re.compile(rf"\b{_THIRD_PARTY}\b(?:\s+\w+){{0,2}}?\s+(?:have\s+|has\s+)?{_REPORTING}\b", re.I)
_CLAUSE_BREAK = re.compile(r"[;:]|,\s*(?:but|however|although|though|whereas|while|yet)\b|"
                           r"\b(?:but|however|whereas)\b", re.I)


def _clause_start(text: str, sent_start: int, pos: int) -> int:
    last = sent_start
    for m in _CLAUSE_BREAK.finditer(text, sent_start, pos):
        last = m.end()
    return last


def _status(a: dict) -> str:
    return ("NEGATED" if a["polarity"] == "NEGATED" else
            "HYPOTHETICAL" if a["certainty"] == "HYPOTHETICAL" else
            "UNCERTAIN" if a["certainty"] == "UNCERTAIN" else
            "QUOTED" if a["attribution"] == "QUOTED" else
            "REPORTED" if a["attribution"] == "THIRD_PARTY_REPORTED" else
            "HISTORICAL" if a.get("temporality") == "HISTORICAL" else "ASSERTED")


def supplement(text: str, assertion: dict, sent_start: int, end: int) -> tuple[dict, list[dict]]:
    """Return (effective assertion, supplement cues). ``assertion`` is never modified; it is returned as-is
    when no rule fires, and shallow-copied (with new ``reasons``/``cues`` lists) when one does."""
    a = dict(assertion)
    lo = _clause_start(text, sent_start, end)
    cues: list[dict] = []
    if a.get("certainty") == "STATED":
        for rx in _UNCERTAIN:
            m = rx.search(text, lo, end)
            if m:
                a["certainty"] = "UNCERTAIN"
                cues.append({"kind": "UNCERTAINTY", "start": m.start(), "end": m.end(), "text": m.group(0),
                             "reason": "F02_UNCERTAINTY_CUE", "rule": "S-1"})
                break
    if a.get("attribution") == "SOURCE_AUTHOR":
        m = _FRAME.search(text, lo, end)
        if m:
            a["attribution"] = "THIRD_PARTY_REPORTED"
            cues.append({"kind": "ATTRIBUTION", "start": m.start(), "end": m.end(), "text": m.group(0),
                         "reason": "F02_THIRD_PARTY_REPORTING_FRAME", "rule": "S-2"})
    if not cues:
        return assertion, cues
    if cues:
        a["status"] = _status(a)
        a["reasons"] = list(a.get("reasons", [])) + [c["reason"] for c in cues]
        a["cues"] = sorted(list(a.get("cues", [])) + cues, key=lambda c: c["start"])
    return a, cues


def apply(text: str, native: dict) -> dict:
    """Return per-mention and per-relation effective assertions keyed by ID (native result untouched)."""
    sents = {s["index"]: s for s in native.get("sentences", [])}
    out: dict[str, dict] = {}
    for m in native.get("mentions", []):
        s = sents.get(m.get("sentenceIndex"), {"start": 0})
        eff, cues = supplement(text, m["assertion"], s["start"], m["end"])
        out[m["mentionId"]] = {"effective": eff, "supplementCues": cues}
    for r in native.get("relations", []):
        s = sents.get(r.get("sentenceIndex"), {"start": 0})
        eff, cues = supplement(text, r["assertion"], s["start"], r["evidenceSpan"]["charEnd"])
        out[r["relationId"]] = {"effective": eff, "supplementCues": cues}
    return out
