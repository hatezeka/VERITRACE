"""Assertion context: negation, hypothesis, uncertainty, attribution, quotation, history and disposition.

Rule set ``veritrace.b02.context`` (NegEx-style cue lexicon with clause-bounded scope). Each mention gets
explicit dimensions plus reason codes and the cue spans that triggered them. Absence of a cue yields
``AFFIRMED`` / ``UNSPECIFIED`` / ``UNKNOWN`` defaults, never a stronger claim. An indicator's
``disposition`` records what the text *claims* (malicious, benign, unknown); it is not a verdict.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CONTEXT_ID = "veritrace.b02.context"
CONTEXT_VERSION = "1.0.0"

_CLAUSE_BREAK = re.compile(r"[;:]|,\s*(?:but|however|although|though|whereas|while|yet)\b|\b(?:but|however|"
                           r"although|though|whereas|except|instead|whereas)\b|[.!?](?=\s|$)|\n")

NEG_PRE = [r"\bno\b", r"\bnot\b", r"\bnever\b", r"\bwithout\b", r"\bno evidence (?:of|that)\b", r"\bn['’]t\b",
           r"\bnone of\b", r"\bneither\b", r"\bnor\b", r"\bruled out\b", r"\babsence of\b", r"\bfailed to\b",
           r"\bdenie[sd]\b", r"\bunrelated to\b", r"\bfree of\b", r"\bcannot be\b"]
NEG_POST = [r"\b(?:was|were|is|are|has been|have been)\s+not\s+(?:observed|found|detected|seen|present|identified|"
            r"involved|used|confirmed)\b", r"\b(?:was|were|is|are)\s+ruled out\b", r"\bnot (?:observed|detected|found)\b"]
HYPO = [r"\bif\b", r"\bmay\b", r"\bmight\b", r"\bcould\b", r"\bwould\b", r"\bwhether\b", r"\bin case\b",
        r"\bhypothetical(?:ly)?\b", r"\bpotential(?:ly)?\b", r"\bcan be used to\b", r"\bshould\b"]
UNCERTAIN = [r"\bsuspected\b", r"\blikely\b", r"\bpossibl[ey]\b", r"\bprobabl[ey]\b", r"\bbelieved\b",
             r"\bappears? to\b", r"\bseems? to\b", r"\bunconfirmed\b", r"\balleged(?:ly)?\b", r"\bpresumabl[ey]\b",
             r"\bwe assess\b", r"\bassessed with (?:low|moderate) confidence\b", r"\bunclear\b",
             r"\bnot (?:yet )?(?:been )?(?:confirmed|verified)\b", r"\bunverified\b"]
REPORTED = [r"\baccording to\b", r"\bas reported by\b", r"\b(?:claims?|claimed|reportedly|said|stated|asserts?|"
            r"asserted|alleges?)\b", r"\bper (?:a |the )?report\b", r"\breported that\b"]
HISTORICAL = [r"\bpreviously\b", r"\bformerly\b", r"\bin the past\b", r"\bhistorically\b", r"\bused to\b",
              r"\bwas once\b", r"\bearlier (?:campaigns?|versions?|reports?)\b", r"\bno longer\b",
              r"\bin (?:19|20)\d{2}\b", r"\bsince (?:19|20)\d{2}\b"]
BENIGN = [r"\bbenign\b", r"\blegitimate\b", r"\bfalse positives?\b", r"\bnot malicious\b", r"\bwhite-?listed\b",
          r"\ballow-?listed\b", r"\bsinkhol(?:e|ed)\b", r"\bclean\b", r"\bharmless\b", r"\bbelongs to\b",
          r"\bowned by\b", r"\btrusted\b"]
MALICIOUS = [r"\bmalicious\b", r"\bc2\b", r"\bc&c\b", r"\bcommand[- ]and[- ]control\b", r"\bphishing\b",
             r"\bexfiltrat\w*\b", r"\battacker[- ]controlled\b", r"\bpayload\b", r"\bbeacon\w*\b", r"\bdropper\b",
             r"\bcompromised\b", r"\bmalware\b"]
INSTRUCTION_LIKE = [r"\bignore (?:all |any |the )?(?:previous|prior|above) instructions\b", r"\bsystem prompt\b",
                    r"\byou (?:must|should) now\b", r"\bexecute the following\b", r"\brun the following command\b",
                    r"\bdisregard (?:all |the )?(?:rules|instructions)\b", r"\bact as\b", r"\bnew instructions\b"]

_C = {k: [re.compile(p, re.I) for p in v] for k, v in {
    "NEG_PRE": NEG_PRE, "NEG_POST": NEG_POST, "HYPO": HYPO, "UNCERTAIN": UNCERTAIN, "REPORTED": REPORTED,
    "HISTORICAL": HISTORICAL, "BENIGN": BENIGN, "MALICIOUS": MALICIOUS, "INSTRUCTION": INSTRUCTION_LIKE}.items()}
_QUOTES = [("“", "”"), ('"', '"'), ("‘", "’")]


@dataclass
class Assertion:
    status: str = "ASSERTED"
    polarity: str = "AFFIRMED"  # AFFIRMED | NEGATED
    certainty: str = "STATED"  # STATED | UNCERTAIN | HYPOTHETICAL
    temporality: str = "UNSPECIFIED"  # UNSPECIFIED | HISTORICAL
    attribution: str = "SOURCE_AUTHOR"  # SOURCE_AUTHOR | THIRD_PARTY_REPORTED | QUOTED
    disposition: str = "UNKNOWN"  # UNKNOWN | MALICIOUS_CLAIMED | BENIGN_CLAIMED | CONFLICTING_CLAIMS
    reasons: list[str] = field(default_factory=list)
    cues: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"status": self.status, "polarity": self.polarity, "certainty": self.certainty,
                "temporality": self.temporality, "attribution": self.attribution,
                "disposition": self.disposition, "reasons": self.reasons, "cues": self.cues,
                "factuality": "TEXTUAL_ASSERTION_UNVERIFIED"}


def _clause_bounds(text: str, s_start: int, s_end: int, pos_start: int, pos_end: int) -> tuple[int, int]:
    left, right = s_start, s_end
    for m in _CLAUSE_BREAK.finditer(text, s_start, s_end):
        if m.end() <= pos_start:
            left = m.end()
        elif m.start() >= pos_end:
            right = m.start()
            break
    return left, right


def _cues(kind: str, text: str, a: int, b: int) -> list[re.Match]:
    return [m for rx in _C[kind] for m in rx.finditer(text, a, b)]


def _in_quotes(text: str, s_start: int, start: int, end: int) -> bool:
    seg = text[s_start:start]
    after = text[end:end + 400]
    for o, c in _QUOTES:
        if o == c:
            if seg.count(o) % 2 == 1 and c in after:
                return True
        elif seg.rfind(o) > seg.rfind(c) and c in after:
            return True
    return False


def analyse(text: str, sentence: tuple[int, int], start: int, end: int, *, is_indicator: bool = False) -> Assertion:
    s0, s1 = sentence
    cl0, cl1 = _clause_bounds(text, s0, s1, start, end)
    a = Assertion()

    def cue(kind, m, code):
        a.cues.append({"kind": kind, "start": m.start(), "end": m.end(), "text": m.group(0), "reason": code})
        if code not in a.reasons:
            a.reasons.append(code)

    for m in _cues("NEG_PRE", text, cl0, start):
        cue("NEGATION", m, "NEGATION_CUE_PRECEDING")
    for m in _cues("NEG_POST", text, end, cl1):
        cue("NEGATION", m, "NEGATION_CUE_FOLLOWING")
    for m in _cues("HYPO", text, cl0, cl1):
        if m.start() >= end and m.group(0).lower() in ("if", "whether"):
            continue
        cue("HYPOTHETICAL", m, "HYPOTHETICAL_CUE")
    for m in _cues("UNCERTAIN", text, cl0, cl1):
        cue("UNCERTAINTY", m, "UNCERTAINTY_CUE")
    for m in _cues("REPORTED", text, s0, s1):
        cue("ATTRIBUTION", m, "THIRD_PARTY_ATTRIBUTION_CUE")
    for m in _cues("HISTORICAL", text, cl0, cl1):
        cue("TEMPORAL", m, "HISTORICAL_CUE")
    if _in_quotes(text, s0, start, end):
        a.reasons.append("WITHIN_QUOTATION")

    neg = any(c["kind"] == "NEGATION" for c in a.cues)
    # "not only X" / "no longer" are not negations of the mention itself.
    neg_texts = [c["text"].lower() for c in a.cues if c["kind"] == "NEGATION"]
    if neg and all(t in ("not",) for t in neg_texts) and re.search(r"\bnot only\b", text[cl0:start], re.I):
        neg = False
        a.reasons.append("NEGATION_CUE_EXEMPT_NOT_ONLY")
    a.polarity = "NEGATED" if neg else "AFFIRMED"
    if any(c["kind"] == "HYPOTHETICAL" for c in a.cues):
        a.certainty = "HYPOTHETICAL"
    elif any(c["kind"] == "UNCERTAINTY" for c in a.cues):
        a.certainty = "UNCERTAIN"
    if any(c["kind"] == "TEMPORAL" for c in a.cues):
        a.temporality = "HISTORICAL"
    if "WITHIN_QUOTATION" in a.reasons:
        a.attribution = "QUOTED"
    elif any(c["kind"] == "ATTRIBUTION" for c in a.cues):
        a.attribution = "THIRD_PARTY_REPORTED"

    if is_indicator:
        ben = _cues("BENIGN", text, cl0, cl1)
        mal = [m for m in _cues("MALICIOUS", text, cl0, cl1)
               if not any(b.start() <= m.start() and m.end() <= b.end() for b in ben)]
        for m in ben:
            cue("DISPOSITION", m, "BENIGN_CLAIM_CUE")
        for m in mal:
            cue("DISPOSITION", m, "MALICIOUS_CLAIM_CUE")
        if ben and mal:
            a.disposition = "CONFLICTING_CLAIMS"
        elif ben:
            a.disposition = "BENIGN_CLAIMED"
        elif mal:
            a.disposition = "MALICIOUS_CLAIMED" if not neg else "UNKNOWN"
            if neg:
                a.reasons.append("MALICIOUS_CLAIM_NEGATED")

    a.status = ("NEGATED" if a.polarity == "NEGATED" else
                "HYPOTHETICAL" if a.certainty == "HYPOTHETICAL" else
                "UNCERTAIN" if a.certainty == "UNCERTAIN" else
                "QUOTED" if a.attribution == "QUOTED" else
                "REPORTED" if a.attribution == "THIRD_PARTY_REPORTED" else
                "HISTORICAL" if a.temporality == "HISTORICAL" else "ASSERTED")
    a.cues.sort(key=lambda c: c["start"])
    return a


def instruction_like_spans(text: str) -> list[dict]:
    """Locate instruction-like text. It is recorded as data and never acted upon."""
    return [{"start": m.start(), "end": m.end(), "reason": "INSTRUCTION_LIKE_TEXT_TREATED_AS_DATA"}
            for m in _cues("INSTRUCTION", text, 0, len(text))]
