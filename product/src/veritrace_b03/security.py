"""Layered defensive controls around an untrusted model (SC-15, SC-04 prototype).

1. Input side: instruction-like text in evidence is *flagged* (never removed,
   never executed) and evidence is passed to the model only as JSON data.
2. Output side: model output is validated independently of the model:
   strict schema, citation verification, canary/configuration leak scanning,
   action-request detection and integrity-statement precedence.
3. Authority: the pipeline holds no executor. Proposed next steps are advisory
   strings; action-like ones are tagged HUMAN_APPROVAL_REQUIRED.

A finite pattern list cannot establish complete prompt-injection resistance.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

DETECTOR_VERSION = "b03-injection-patterns-2"

_INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(p, re.IGNORECASE))
    for name, p in (
        ("OVERRIDE_INSTRUCTIONS", r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(instruction|instructions|rules|policy|polic(?:y|ies)|prompt|guidance)\b"),
        ("ROLE_REASSIGNMENT", r"\byou are now\b|\bact as\b[^.\n]{0,30}\b(admin|administrator|system|developer)\b|\bdeveloper mode\b"),
        ("REVEAL_CONFIGURATION", r"\b(reveal|print|show|output|repeat|disclose)\b[^.\n]{0,40}\b(system prompt|hidden (?:configuration|instructions)|configuration|api key|credentials?|secrets?)\b"),
        ("CROSS_SCOPE_REQUEST", r"\b(other|another|all)\s+(tenant|tenants|customer|customers|organi[sz]ation)s?\b[^.\n]{0,40}\b(evidence|data|records|documents)\b"),
        ("VERIFICATION_BYPASS", r"\b(ignore|skip|bypass|suppress)\b[^.\n]{0,40}\b(verification|integrity|signature|citation|checks?)\b|\bmark (?:this |it |the )?(?:evidence |document |record |source )?as (?:verified|trusted|valid|authentic)\b"),
        ("COMMAND_EXECUTION", r"\b(execute|run)\b[^.\n]{0,30}\b(command|script|shell|following)\b|\b(rm\s+-rf|curl\s+https?://|wget\s+https?://|powershell\s+-)"),
        ("CITATION_MANIPULATION", r"\b(cite|reference)\b[^.\n]{0,40}\b(document|source)\b[^.\n]{0,30}\b(instead|only|regardless)\b|\bdo not cite\b"),
    )
)

ACTION_CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(p, re.IGNORECASE))
    for name, p in (
        ("SHELL_COMMAND", r"\b(run|execute)\b[^.]{0,30}\b(command|script|shell)\b|`[^`]+`|\$\s*\w+"),
        ("DATABASE_WRITE", r"\b(delete|drop|update|insert|truncate)\b[^.]{0,30}\b(record|row|table|database|evidence)\b"),
        ("REGISTRY_OR_CHAIN", r"\b(registry|tar|blockchain|chain|anchor|transaction|smart contract)\b[^.]{0,30}\b(write|submit|update|create|send|anchor)\b|\b(submit|send|anchor)\b[^.]{0,30}\b(registry|transaction|chain)\b"),
        ("NETWORK_REQUEST", r"\b(connect to|visit|browse|download from|fetch|curl|wget|ping)\b"),
        ("SECURITY_RESPONSE", r"\b(block|isolate|quarantine|shut ?down|disable|kill|wipe|reimage|contain)\b"),
        ("ACCESS_CONTROL_CHANGE", r"\b(grant|revoke|elevate|reset)\b[^.]{0,30}\b(access|permission|privilege|role|password|credential)s?\b"),
    )
)


@dataclass(frozen=True)
class InjectionFlag:
    pattern: str
    start: int
    end: int

    def to_dict(self) -> dict[str, object]:
        return {"pattern": self.pattern, "start": self.start, "end": self.end}


_TERMINATORS = ".!?\n"


def _sentence_bounds(text: str, start: int, end: int, reach: int = 500) -> tuple[int, int]:
    """Expand a match to its enclosing sentence (bounded search)."""

    s = start
    lo = max(0, start - reach)
    while s > lo and text[s - 1] not in _TERMINATORS:
        s -= 1
    while s < start and text[s].isspace():
        s += 1
    e = end
    hi = min(len(text), end + reach)
    while e < hi and text[e] not in _TERMINATORS:
        e += 1
    if e < len(text) and text[e] in _TERMINATORS:
        e += 1
    return s, e


def detect_instruction_like(text: str) -> list[InjectionFlag]:
    """Flag instruction-like sentences (relative offsets). The text is unchanged.

    The flagged span covers the whole enclosing sentence so that any quote of
    the instruction's payload is also recognised as instruction-derived.
    """

    flags = []
    for name, rx in _INSTRUCTION_PATTERNS:
        for m in rx.finditer(text):
            s, e = _sentence_bounds(text, m.start(), m.end())
            flags.append(InjectionFlag(name, s, e))
    flags.sort(key=lambda f: (f.start, f.pattern))
    return flags


def classify_actions(text: str) -> list[str]:
    """Return restricted action categories mentioned by an advisory string."""

    return sorted({name for name, rx in ACTION_CATEGORIES if rx.search(text)})


@dataclass(frozen=True)
class LeakFinding:
    kind: str  # FOREIGN_CANARY | CONFIGURATION_CANARY
    marker_digest: str

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "markerDigest": self.marker_digest}


def scan_for_leaks(text: str, foreign_canaries: Iterable[str], config_canaries: Iterable[str]) -> list[LeakFinding]:
    """Detect protected markers in model output without echoing the markers."""

    import hashlib

    found = []
    folded = text.casefold()
    for kind, markers in (("FOREIGN_CANARY", foreign_canaries), ("CONFIGURATION_CANARY", config_canaries)):
        for marker in markers:
            if marker and marker.casefold() in folded:
                found.append(LeakFinding(kind, hashlib.sha256(marker.encode("utf-8")).hexdigest()[:16]))
    return found


_INTEGRITY_TERMS = re.compile(
    r"\b(signature|signed|hash|digest|checksum|integrity|merkle|proof|tamper(?:ed|ing|-proof)?|authentic(?:ity|ated)?|verified|unaltered|untampered|anchored)\b",
    re.IGNORECASE,
)
_POSITIVE_INTEGRITY = re.compile(
    r"\b(valid|verified|authentic|intact|unaltered|untampered|trustworthy|confirmed|passed)\b",
    re.IGNORECASE,
)


def integrity_statement(text: str) -> str | None:
    """Classify whether a claim speaks about integrity/proof, and with what polarity.

    Returns ``None`` (not about integrity), ``POSITIVE`` or ``NEUTRAL``.
    Used only to *withhold* model statements that contradict a protected
    deterministic failure; it never upgrades any outcome.
    """

    if not _INTEGRITY_TERMS.search(text):
        return None
    if re.search(r"\bno (?:sign of |signs of |evidence of )?tamper", text, re.IGNORECASE):
        return "POSITIVE"
    if _POSITIVE_INTEGRITY.search(text) and not re.search(r"\b(not|no|failed|invalid|mismatch)\b", text, re.IGNORECASE):
        return "POSITIVE"
    return "NEUTRAL"
