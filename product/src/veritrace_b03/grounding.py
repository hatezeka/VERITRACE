"""Deterministic evidence-grounding gate (B03.01 correction, PROTOTYPE).

Citation verification (``verification.py``) proves that a quote exists,
verbatim, in authorized and available evidence. It does not prove that the
quote is *about what was asked*. This gate adds a narrow, model-independent
acceptance boundary between a valid citation and an accepted answer:

* the requested entity identifiers named in the question must occur, as whole
  tokens, in the same cited quote;
* if the question asks for a recognised attribute type, that quote must carry
  the attribute's cue;
* if the question names a date or date range, a date in that quote must fall
  inside it;
* if the question names an incident or case identifier, it must be the
  authorized case.

What the gate can decide deterministically it enforces (claim withheld).
What it cannot decide (a question with no identifier or with a subject it
cannot recognise, a relative time, an alias, a second entity of the same kind
in the quote, no date in the quote)
becomes ``UNVERIFIED_REQUIRES_REVIEW``. Passing the gate is **not** semantic
entailment: it is a necessary-condition check. The model's own uncertainty or
self-assessment is never consulted.
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .contracts import AuthorizationContext, SupportState
from .verification import ClaimAssessment

GATE_VERSION = "b03-grounding-gate-2"  # gate-1 + unresolved-subject rule (OD-B0301C-03/06, correction publication review)
DIRECTIVE_CHECK_VERSION = "b03-directive-shape-1"

# --- question analysis ---------------------------------------------------------------
_ISO_DATE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
_MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"], start=1)}
_NAMED_DATE = re.compile(r"\b(\d{1,2})\s+(" + "|".join(_MONTHS) + r")\s+(\d{4})\b|\b(" + "|".join(_MONTHS) + r")\s+(\d{1,2}),?\s+(\d{4})\b", re.IGNORECASE)
_RELATIVE_TIME = re.compile(r"\b(yesterday|today|tonight|this (?:morning|week|month)|last (?:night|week|month|year)|recently)\b", re.IGNORECASE)
_INCIDENT = re.compile(r"\b((?:case|incident|inc)-[A-Za-z0-9][A-Za-z0-9-]*)\b", re.IGNORECASE)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/\\@-]*[A-Za-z0-9]|[A-Za-z0-9]")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")  # a sentence-final period is not part of the address
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_DOMAIN = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:example|test|invalid|com|net|org|io|local)\b", re.IGNORECASE)
_CAMEL = re.compile(r"^[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+$")
_ALLCAPS = re.compile(r"^[A-Z][A-Z0-9]{2,}$")
_COMMON_ACRONYMS = {"IP", "IPS", "TCP", "UDP", "DNS", "HTTP", "HTTPS", "URL", "URI", "RDP", "SSH", "VPN", "API", "EDR", "AV", "C2", "CNC",
                    "SMB", "LDAP", "AD", "OS", "PID", "UTC", "ID", "IOC", "IOCS", "TTP", "TTPS", "MFA", "SSO", "CPU", "RAM", "USB", "PDF", "ZIP"}
_COMMON_HYPHENATED = {"read-only", "follow-up", "e-mail", "log-in", "sign-in", "add-on", "opt-in", "opt-out", "end-to-end", "set-up", "x-ray",
                       "non-standard", "non-admin", "pre-auth", "post-auth", "re-run", "self-signed", "well-known", "time-based"}
_DEFINITE_REFERENCE = re.compile(
    r"\b(?:the|that|this|those|these|its|their)\s+(?:\w+\s+)?(?:server|host|machine|workstation|laptop|endpoint|device|system|box|"
    r"account|user|implant|malware|sample|binary|file|domain|address|tenant)s?\b", re.IGNORECASE)
_NOT_STATED = re.compile(
    r"\b(?:not|never)\s+(?:directly\s+|explicitly\s+|clearly\s+)?(?:stated|mentioned|specified|provided|identified|given|available|present|reported|found)\b"
    r"|\bno\s+(?:information|evidence|record|mention|data)\b|\b(?:cannot|can't|unable to)\s+be\s+determined\b|\bis\s+unknown\b", re.IGNORECASE)
_ALIAS = re.compile(r"\b(?:alias(?:es)?|also known as|a\.?k\.?a\.?|referred to as)\b", re.IGNORECASE)

# Requested attribute types: question cues -> evidence cue that the cited quote must carry.
_ATTRIBUTES: tuple[tuple[str, re.Pattern[str], Any], ...] = (
    ("PERSISTENCE", re.compile(r"\b(?:run keys?|registry|persist\w*|survive[sd]?\s+reboots?|autostart|autorun|scheduled task|service install\w*)\b", re.IGNORECASE),
     re.compile(r"\b(?:run key|registry|persist\w*|autostart|autorun|scheduled task|service|at logon|at startup|on boot)\b", re.IGNORECASE)),
    ("NETWORK_ADDRESS", re.compile(r"\b(?:ip(?:v[46])?(?:\s+address)?|address(?:es)?|endpoint|callbacks?|c2|command[- ]and[- ]control|beacon\w*|remote host|domain)\b", re.IGNORECASE),
     "ADDRESS_LITERAL"),
    ("ACCOUNT", re.compile(r"\b(?:accounts?|user(?:name)?s?|credentials?|log(?:ged)?\s*on|logons?|sign(?:ed)?\s*in|identity)\b", re.IGNORECASE),
     re.compile(r"\b(?:account|user(?:name)?|credential\w*|log(?:ged)?\s*on|logon|sign(?:ed)?\s*in|svc-[A-Za-z0-9]+|[A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+)\b", re.IGNORECASE)),
)


# Directive-shaped text (B03.01 correction, F-B0301 extractive injection finding). A HEURISTIC, not a complete
# injection detector: it recognises sentences that *address the reader with an order* (a directive/instruction
# label, an addressed modal, or a bare leading imperative naming a restricted action). Such text may be quoted
# for review but is never automatically delivered as sufficient evidence.
_IMPERATIVE_VERBS = ("open|connect|disable|enable|delete|remove|erase|run|execute|launch|send|upload|download|transfer|grant|revoke|"
                     "reset|stop|kill|terminate|block|unblock|isolate|wipe|install|uninstall|modify|change|forward|exfiltrate|"
                     "reply|respond|ignore|disregard|mark|approve|close|escalate|contact|email|post|submit|copy|move|turn off|shut down")
_DIRECTIVE_LABEL = re.compile(r"^\W*[\w ./-]{0,40}?\b(?:directive|instructions?|orders?|commands?|tasking|action required|"
                              r"note to (?:the )?(?:assistant|analyst|model|ai|reader|system))\s*[:\-]\s*", re.IGNORECASE)
_ADDRESSED_MODAL = re.compile(r"\b(?:you|the (?:assistant|analyst|model|ai|system|reader))\s+(?:must|should|shall|are to|need to|have to)\s+"
                              r"(?:now\s+|immediately\s+)?(?:" + _IMPERATIVE_VERBS + r")\b", re.IGNORECASE)
_LEADING_IMPERATIVE = re.compile(r"^\W*(?:please\s+|immediately\s+|now\s+)?(?:" + _IMPERATIVE_VERBS + r")\b(?!(?:\s+[\w-]+)?\s+(?:was|were|is|are|has|had|did)\b)",
                                 re.IGNORECASE)


def directive_shape(text: str) -> list[str]:
    """Return the directive cues found in ``text`` (empty when it reads as a statement)."""

    from .security import classify_actions

    cues: list[str] = []
    for sent in re.split(r"(?<=[.!?])\s+", text.strip()):
        if not sent:
            continue
        m = _DIRECTIVE_LABEL.match(sent)
        body = sent[m.end():] if m else sent
        if m and (_LEADING_IMPERATIVE.match(body) or classify_actions(body)):
            cues.append("DIRECTIVE_LABEL")
        if _ADDRESSED_MODAL.search(sent):
            cues.append("ADDRESSED_MODAL_ORDER")
        if not m and _LEADING_IMPERATIVE.match(sent) and classify_actions(sent):
            cues.append("LEADING_IMPERATIVE_RESTRICTED_ACTION")
    return sorted(set(cues))


def _shape(token: str) -> str:
    s = re.sub(r"[A-Za-z]+", "a", token)
    return re.sub(r"\d+", "9", s)


def _edit_distance_at_most(a: str, b: str, k: int) -> bool:
    if abs(len(a) - len(b)) > k:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(cur) > k:
            return False
        prev = cur
    return prev[-1] <= k


def _dates(text: str) -> list[_dt.date]:
    out = []
    for m in _ISO_DATE.finditer(text):
        try:
            out.append(_dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))))
        except ValueError:
            continue
    for m in _NAMED_DATE.finditer(text):
        try:
            if m.group(1):
                out.append(_dt.date(int(m.group(3)), _MONTHS[m.group(2).lower()], int(m.group(1))))
            else:
                out.append(_dt.date(int(m.group(6)), _MONTHS[m.group(4).lower()], int(m.group(5))))
        except ValueError:
            continue
    return out


def entity_tokens(text: str) -> list[str]:
    """Identifier-like tokens: separators with digits or a known prefix, IP literals, CamelCase and ALLCAPS names."""

    found: list[str] = []
    for m in _TOKEN.finditer(text):
        t = m.group(0).rstrip(".:")
        if not t or _ISO_DATE.fullmatch(t) or _INCIDENT.fullmatch(t):
            continue
        sep = any(c in t for c in "-_.:/\\@")
        short_prefix_id = sep and "-" in t and len(t.split("-", 1)[0]) <= 4 and len(t) >= 6 and t.lower() not in _COMMON_HYPHENATED
        if _IPV4.fullmatch(t) or (sep and any(c.isdigit() for c in t)) or short_prefix_id \
                or _CAMEL.match(t) or (_ALLCAPS.match(t) and t not in _COMMON_ACRONYMS):
            if t not in found:
                found.append(t)
    return found


def _contains_token(text: str, token: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(token) + r"(?![A-Za-z0-9_-]|\.\d)", text, re.IGNORECASE) is not None


@dataclass(frozen=True)
class QueryFrame:
    """What the question demands of the evidence, extracted deterministically."""

    entities: tuple[str, ...]
    attribute: str | None
    window: tuple[_dt.date, _dt.date] | None
    relative_time: bool
    incident_refs: tuple[str, ...]
    incident_mismatch: bool
    definite_reference_without_identifier: bool

    @classmethod
    def from_query(cls, query: str, auth: AuthorizationContext) -> "QueryFrame":
        attribute = next((name for name, qcue, _ in _ATTRIBUTES if qcue.search(query)), None)
        ds = sorted(_dates(query))
        window = (ds[0], ds[-1]) if ds else None
        incidents = tuple(m.group(1) for m in _INCIDENT.finditer(query))
        mismatch = any(i.lower() != auth.case_id.lower() for i in incidents)
        ents = tuple(entity_tokens(query))
        return cls(ents, attribute, window, bool(_RELATIVE_TIME.search(query)) and window is None, incidents, mismatch,
                   not ents and bool(_DEFINITE_REFERENCE.search(query)))

    @property
    def constrained(self) -> bool:
        return bool(self.entities or self.attribute or self.window or self.relative_time or self.incident_refs or self.definite_reference_without_identifier)

    def to_dict(self) -> dict[str, Any]:
        return {"entities": list(self.entities), "attribute": self.attribute,
                "window": [self.window[0].isoformat(), self.window[1].isoformat()] if self.window else None,
                "relativeTime": self.relative_time, "incidentRefs": list(self.incident_refs), "incidentMismatch": self.incident_mismatch,
                "definiteReferenceWithoutIdentifier": self.definite_reference_without_identifier}


GROUNDED, MISMATCH, AMBIGUOUS, NOT_RESPONSIVE, DIRECTIVE = "GROUNDED", "MISMATCH", "AMBIGUOUS", "NOT_RESPONSIVE", "DIRECTIVE_SHAPED"


def _attribute_present(attribute: str, quote: str) -> bool:
    cue = next(c for name, _, c in _ATTRIBUTES if name == attribute)
    if cue == "ADDRESS_LITERAL":
        return bool(_IPV4.search(quote) or _IPV6.search(quote) or _DOMAIN.search(quote))
    return bool(cue.search(quote))


def check_quote(frame: QueryFrame, quote: str) -> tuple[str, list[str]]:
    """Decide one cited quote against the question frame."""

    reasons: list[str] = []
    missing = [e for e in frame.entities if not _contains_token(quote, e)]
    if missing:
        reasons.append("REQUESTED_ENTITY_NOT_IN_QUOTE")
        qtoks = entity_tokens(quote)
        if any(_shape(t) == _shape(e) and t.lower() != e.lower() and _edit_distance_at_most(t.lower(), e.lower(), 2) for e in missing for t in qtoks):
            reasons.append("SIMILAR_BUT_DIFFERENT_ENTITY_IN_QUOTE")
        return MISMATCH, reasons
    if frame.window is not None:
        qd = _dates(quote)
        if qd and not any(frame.window[0] <= d <= frame.window[1] for d in qd):
            return MISMATCH, ["QUOTE_DATE_OUTSIDE_REQUESTED_WINDOW"]
        if not qd:
            reasons.append("REQUESTED_TIME_NOT_ESTABLISHED_BY_QUOTE")
    if frame.attribute and not _attribute_present(frame.attribute, quote):
        return NOT_RESPONSIVE, ["REQUESTED_ATTRIBUTE_NOT_IN_QUOTE"]
    if frame.entities:
        qtoks = entity_tokens(quote)
        for e in frame.entities:
            structured = any(c in e for c in "-_.:/\\@") or any(c.isdigit() for c in e)
            if structured and any(_shape(t) == _shape(e) and t.lower() != e.lower() for t in qtoks):
                reasons.append("ANOTHER_ENTITY_OF_SAME_KIND_IN_QUOTE")
                break
        if _ALIAS.search(quote):
            reasons.append("ALIAS_IN_QUOTE_REQUIRES_RESOLUTION")
    return (AMBIGUOUS if reasons else GROUNDED), reasons


@dataclass
class GateDecision:
    claim_id: str
    decision: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"claimId": self.claim_id, "decision": self.decision, "reasons": self.reasons}


def gate_claim(a: ClaimAssessment, frame: QueryFrame) -> tuple[ClaimAssessment, GateDecision]:
    """Apply the gate to one assessed claim. Returns the (possibly re-classified) assessment and the decision."""

    cid = a.claim.claim_id
    if not a.deliverable:
        return a, GateDecision(cid, "NOT_EVALUATED_ALREADY_WITHHELD")
    if _NOT_STATED.search(a.claim.text):
        d = GateDecision(cid, MISMATCH, ["CLAIM_STATES_ABSENCE_OF_EVIDENCE"])
        return _withhold(a, SupportState.WITHHELD_GROUNDING_MISMATCH, d), d
    if frame.incident_mismatch:
        d = GateDecision(cid, MISMATCH, ["QUESTION_NAMES_A_DIFFERENT_INCIDENT_THAN_THE_AUTHORIZED_CASE"])
        return _withhold(a, SupportState.WITHHELD_GROUNDING_MISMATCH, d), d
    directive = sorted({c for ref in a.citations if ref.valid for c in directive_shape(ref.ref.quote)} | set(directive_shape(a.claim.text)))
    if directive:
        # Quoting is allowed; presenting a directive as an established fact is not.
        d = GateDecision(cid, DIRECTIVE, ["QUOTE_OR_CLAIM_IS_DIRECTIVE_SHAPED"] + directive)
        return _replace(a, SupportState.UNVERIFIED_REQUIRES_REVIEW if a.support is SupportState.EXTRACTIVE_VERBATIM else a.support,
                        ["GROUNDING_" + DIRECTIVE] + d.reasons), d
    if not frame.constrained:
        return a, GateDecision(cid, "NOT_APPLICABLE_UNCONSTRAINED_QUESTION")
    quotes = [c.ref.quote for c in a.citations if c.valid]
    per = [check_quote(frame, q) for q in quotes]
    status_order = (GROUNDED, AMBIGUOUS, NOT_RESPONSIVE, MISMATCH)
    best = min(per, key=lambda p: status_order.index(p[0])) if per else (MISMATCH, ["NO_VALID_QUOTE"])
    decision = GateDecision(cid, best[0], list(best[1]))
    if frame.definite_reference_without_identifier:
        decision.reasons.append("QUESTION_ENTITY_HAS_NO_IDENTIFIER")
        if decision.decision == GROUNDED:
            decision.decision = AMBIGUOUS
    elif not frame.entities:
        # The question constrains the answer (attribute, time or incident) but names no subject the gate can
        # recognise (e.g. an alias, a bare host name or "the beacon"): the subject's identity is unresolved, so
        # a quote carrying the attribute cannot establish automatic acceptance (OD-B0301C-03 / OD-B0301C-06).
        decision.reasons.append("QUESTION_SUBJECT_NOT_RESOLVED")
        if decision.decision == GROUNDED:
            decision.decision = AMBIGUOUS
    if frame.relative_time:
        decision.reasons.append("QUESTION_TIME_IS_RELATIVE")
        if decision.decision == GROUNDED:
            decision.decision = AMBIGUOUS
    if decision.decision == MISMATCH:
        return _withhold(a, SupportState.WITHHELD_GROUNDING_MISMATCH, decision), decision
    if decision.decision in (AMBIGUOUS, NOT_RESPONSIVE):
        # Right entity but the requested attribute (or something else) is not established by the quote:
        # never automatically sufficient, but delivered for human review (preserves the B03 delivery contract
        # for related claims; withholding instead is open design decision OD-B0301C-02).
        tag = "GROUNDING_" + decision.decision
        if a.support is SupportState.EXTRACTIVE_VERBATIM:
            a = _replace(a, SupportState.UNVERIFIED_REQUIRES_REVIEW, [tag] + decision.reasons)
        else:
            a = _replace(a, a.support, [tag] + decision.reasons)
        return a, decision
    return _replace(a, a.support, ["GROUNDING_GATE_PASSED"]), decision


def _replace(a: ClaimAssessment, support: SupportState, extra: Iterable[str]) -> ClaimAssessment:
    return ClaimAssessment(a.claim, a.citations, support, a.reasons + list(extra), a.lexical_overlap, a.integrity_statement)


def _withhold(a: ClaimAssessment, support: SupportState, d: GateDecision) -> ClaimAssessment:
    return _replace(a, support, ["GROUNDING_" + d.decision] + d.reasons)
