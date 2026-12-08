"""Named entity recognition baselines that are *not* trained models.

* ``GazetteerNER`` — dictionary matching against a pinned knowledge-base gazetteer (ATT&CK Enterprise 20.1
  names and aliases). Method ``DICTIONARY``.
* ``RuleNER`` — hand-written lexico-syntactic patterns for unfamiliar names ("the X ransomware",
  "threat actor X", "APT41"). Method ``RULE``.

Neither component learns from data. Regular expressions and dictionaries are not described as trained NLP.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

GAZETTEER_ID = "veritrace.b02.gazetteer"
GAZETTEER_VERSION = "1.0.0"
RULE_NER_ID = "veritrace.b02.rule_ner"
RULE_NER_VERSION = "1.0.0"

# Taxonomy (prototype decision B02-PD-01; no canonical ontology exists in the V3.0 documents).
NAMED_TYPES = ("THREAT_ACTOR", "MALWARE", "TOOL", "CAMPAIGN", "ATTACK_TECHNIQUE", "ATTACK_TACTIC",
               "ORGANIZATION", "SOFTWARE_SYSTEM", "VULNERABILITY_NAME", "UNTYPED_NAMED_ENTITY")

# Aliases that are ordinary words or commands: matched only with exact case, and marked ambiguous.
AMBIGUOUS_ALIASES = {"at", "net", "ping", "route", "reg", "cmd", "tor", "ftp", "expand", "page", "comment",
                     "ruler", "mimic", "hide", "sakula", "ember", "hammer", "sword", "cherry", "magic",
                     "dust", "storm", "cobalt", "carbon", "tick", "turla", "machete", "hydra", "wild",
                     "skeleton", "shadow", "spark", "crutch", "pony", "zox", "ccbkdoor", "elise", "sys10"}
_WORD = re.compile(r"[\w]+(?:[.\-][\w]+)*|[^\w\s]")


@dataclass
class EntityMention:
    type: str
    start: int
    end: int
    surface: str
    method: str  # DICTIONARY | RULE | STATISTICAL
    method_id: str
    confidence: float
    kb_candidates: list[dict] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    alternatives: list[dict] = field(default_factory=list)


def _norm_tokens(s: str) -> tuple[str, ...]:
    return tuple(t.casefold() for t in _WORD.findall(s))


class GazetteerNER:
    def __init__(self, entries: list[dict], release: str = "unknown", source_sha256: str | None = None,
                 exclude_ids: set[str] | None = None):
        self.release = release
        self.source_sha256 = source_sha256
        self.index: dict[str, dict] = {}
        self._trie: dict = {}
        self.max_len = 0
        exclude_ids = exclude_ids or set()
        for e in entries:
            self.index[e["id"]] = e
            if e["id"] in exclude_ids or e["type"] == "ATTACK_TACTIC":
                continue
            for name in e["names"]:
                toks = _norm_tokens(name)
                if not toks or (len(toks) == 1 and len(toks[0]) < 3 and not name.isupper()):
                    continue
                if e["type"] == "ATTACK_TECHNIQUE" and len(toks) < 2:
                    continue  # single-word technique names ("Phishing", "Rootkit") are too generic
                node = self._trie
                for t in toks:
                    node = node.setdefault(t, {})
                node.setdefault("$", []).append((name, e))
                self.max_len = max(self.max_len, len(toks))

    @classmethod
    def from_file(cls, path: Path, exclude_ids: set[str] | None = None) -> "GazetteerNER":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data["entries"], data.get("release", "unknown"), data.get("sourceSha256"), exclude_ids)

    def kb_index(self) -> dict:
        return self.index

    def find(self, text: str, start: int = 0, end: int | None = None) -> list[EntityMention]:
        end = len(text) if end is None else end
        toks = [(m.start(), m.end(), m.group(0).casefold()) for m in _WORD.finditer(text, start, end)]
        out: list[EntityMention] = []
        i = 0
        while i < len(toks):
            node, best, j = self._trie, None, i
            while j < len(toks) and j - i < self.max_len and toks[j][2] in node:
                node = node[toks[j][2]]
                j += 1
                if "$" in node:
                    best = (j, node["$"])
            if not best:
                i += 1
                continue
            j, hits = best
            s, e = toks[i][0], toks[j - 1][1]
            surface = text[s:e]
            exact = [(n, ent) for n, ent in hits if n == surface]
            reasons: list[str] = []
            if surface.casefold() in AMBIGUOUS_ALIASES:
                if not exact or surface.islower():
                    i = j
                    continue
                reasons.append("COMMON_WORD_ALIAS")
            if not exact:
                if surface.islower() and len(surface) < 6:
                    i = j
                    continue
                reasons.append("CASE_INSENSITIVE_MATCH")
            uniq = {ent["id"]: ent for _, ent in hits}
            active = {k: v for k, v in uniq.items() if v["status"] == "ACTIVE"}
            if active and len(active) < len(uniq):
                reasons.append("INACTIVE_KB_CANDIDATES_SUPPRESSED")
                uniq = active
            cands = [{"kb": "ATT&CK", "id": ent["id"], "type": ent["type"], "name": ent["name"],
                      "status": ent["status"], "release": self.release} for ent in uniq.values()]
            types = {c["type"] for c in cands}
            if len(uniq) > 1:
                reasons.append("MULTIPLE_KB_CANDIDATES")
            if any(c["status"] != "ACTIVE" for c in cands):
                reasons.append("KB_OBJECT_NOT_ACTIVE")
            typ = cands[0]["type"] if len(types) == 1 else "UNTYPED_NAMED_ENTITY"
            conf = 0.9 if not reasons else 0.6 if reasons == ["CASE_INSENSITIVE_MATCH"] else 0.4
            out.append(EntityMention(typ, s, e, surface, "DICTIONARY", f"{GAZETTEER_ID}@{GAZETTEER_VERSION}",
                                     conf, cands, reasons))
            i = j
        return out


_MALWARE_HEADS = r"(?:ransomware|backdoor|bootkit|trojan|RAT|botnet|loader|stealer|infostealer|wiper|worm|rootkit|" \
                 r"implant|spyware|dropper|downloader|keylogger|malware|banking\s+trojan|web\s+shell|webshell)"
_CAPNAME = r"(?:[A-Z][\w\-.]*[\w]|[A-Z])(?:\s(?:[A-Z][\w\-.]*[\w]|\d+(?:\.\d+)?))?"
_DET_STOP = {"The", "This", "That", "These", "Those", "A", "An", "Its", "Their", "Our", "Any", "Some",
             "New", "Malicious", "Mobile", "Android", "Windows", "Linux", "Banking", "Remote", "Custom",
             "Known", "Such", "Each", "Other", "Several", "Many", "Most", "Both", "All", "No", "Another"}
RULES = [
    ("R-MAL-HEAD", "MALWARE", re.compile(rf"\b(?P<n>{_CAPNAME})\s+{_MALWARE_HEADS}\b"), 0.55),
    ("R-MAL-CALLED", "MALWARE", re.compile(rf"\b{_MALWARE_HEADS}\s+(?:family\s+)?(?:called|named|dubbed|known\s+as)\s+[\"“']?(?P<n>{_CAPNAME})"), 0.6),
    ("R-ACT-HEAD", "THREAT_ACTOR", re.compile(rf"\b(?:threat\s+actors?|threat\s+group|APT\s+group|hacking\s+group|actor|group)\s+(?:called\s+|named\s+|dubbed\s+|known\s+as\s+|tracked\s+as\s+)?[\"“']?(?P<n>{_CAPNAME})"), 0.5),
    ("R-ACT-ID", "THREAT_ACTOR", re.compile(r"\b(?P<n>APT\s?\d{1,3}|APT-C-\d{1,3}|FIN\d{1,2}|UNC\d{3,5}|TA\d{3}|DEV-\d{4}|Storm-\d{4}|TEMP\.[A-Z][a-z]+)\b"), 0.75),
    ("R-CAMPAIGN", "CAMPAIGN", re.compile(rf"\b(?:[Oo]peration|[Cc]ampaign)\s+[\"“']?(?P<n>{_CAPNAME})"), 0.5),
]


class RuleNER:
    def find(self, text: str, start: int = 0, end: int | None = None) -> list[EntityMention]:
        end = len(text) if end is None else end
        out = []
        for rid, typ, rx, conf in RULES:
            for m in rx.finditer(text, start, end):
                s, e = m.span("n")
                name = text[s:e]
                first = name.split()[0]
                if first in _DET_STOP:
                    rest = name[len(first):].lstrip()
                    if not rest or not rest[0].isupper():
                        continue
                    s = e - len(rest)
                    name = rest
                if rid == "R-CAMPAIGN":
                    s, name = m.start(), text[m.start():e]
                if len(name) < 2:
                    continue
                out.append(EntityMention(typ, s, e, name, "RULE", f"{RULE_NER_ID}@{RULE_NER_VERSION}:{rid}",
                                         conf, [], ["HEURISTIC_PATTERN", rid]))
        out.sort(key=lambda x: (x.start, -(x.end - x.start)))
        dedup, last_end = [], -1
        for x in out:
            if x.start >= last_end:
                dedup.append(x)
                last_end = x.end
        return dedup
