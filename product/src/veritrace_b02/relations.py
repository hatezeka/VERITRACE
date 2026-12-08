"""Explicit, evidence-backed relation extraction.

Rule set ``veritrace.b02.relations``. A relation is proposed only when an explicit predicate cue links two
typed mentions inside one sentence clause, with type signatures restricted to the STIX 2.1-style
vocabulary below. Co-occurrence alone never yields a relation. Association phrases ("linked to",
"associated with") yield ``related-to`` with ``certainty=UNCERTAIN`` and basis ``ASSOCIATION_PHRASE``.
All relations are *proposed inferences* awaiting adjudication (CAP-19-02), never verified facts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

RELATIONS_ID = "veritrace.b02.relations"
RELATIONS_VERSION = "1.0.0"

ACTORS = {"THREAT_ACTOR", "CAMPAIGN"}
SOFTWARE = {"MALWARE", "TOOL"}
NETWORK = {"IPV4", "IPV6", "DOMAIN", "URL"}
VULN = {"CVE", "VULNERABILITY_NAME"}
TARGETS = {"ORGANIZATION", "SOFTWARE_SYSTEM"}

# (rule id, predicate, cue regex, semantic subject types, semantic object types, voice, basis, prior).
# ACTIVE: subject left of the cue, object right. PASSIVE ("Y was used by X"): object left, subject right.
_R = [
    ("REL-USES", "uses", r"(?:has\s+|have\s+|had\s+)?(?:been\s+)?(?:used|uses|use|using|leverag(?:e|es|ed|ing)|employ(?:s|ed)?|"
     r"deploy(?:s|ed)?|utiliz(?:e|es|ed)|relie[sd]\s+on|rel(?:y|ies)\s+on|wield(?:s|ed)?|delivered|install(?:s|ed)|"
     r"distribut(?:e|es|ed))",
     ACTORS | SOFTWARE, SOFTWARE | {"ATTACK_TECHNIQUE"}, "ACTIVE", "EXPLICIT_PREDICATE", 0.7),
    ("REL-USES-PASSIVE", "uses", r"(?:is|was|were|are|has\s+been|have\s+been)\s+(?:also\s+)?(?:used|deployed|leveraged|"
     r"employed|utilized|delivered|installed)\s+by", ACTORS | SOFTWARE, SOFTWARE | {"ATTACK_TECHNIQUE"}, "PASSIVE",
     "EXPLICIT_PREDICATE", 0.65),
    ("REL-USES-PASSIVE-DURING", "uses", r"(?:is|was|were|are|has\s+been|have\s+been)\s+(?:also\s+)?(?:used|deployed|"
     r"leveraged|employed|utilized|installed|distributed)(?!\s+by)", {"CAMPAIGN"}, SOFTWARE, "PASSIVE_DURING",
     "EXPLICIT_PREDICATE", 0.65),
    ("REL-EXPLOITS", "exploits", r"(?:has\s+|have\s+)?(?:exploit(?:s|ed|ing)?|takes?\s+advantage\s+of|took\s+advantage\s+of|"
     r"weaponi[sz]e[sd]?|abuse[sd]?)", ACTORS | SOFTWARE, VULN, "ACTIVE", "EXPLICIT_PREDICATE", 0.7),
    ("REL-EXPLOITS-PASSIVE", "exploits", r"(?:is|was|were|are|has\s+been)\s+(?:actively\s+)?exploited\s+by", ACTORS | SOFTWARE,
     VULN, "PASSIVE", "EXPLICIT_PREDICATE", 0.65),
    ("REL-COMMS", "communicates-with", r"(?:communicat(?:e|es|ed|ing)\s+with|connect(?:s|ed)?\s+(?:back\s+)?to|"
     r"beacon(?:s|ed)?\s+(?:out\s+)?to|contact(?:s|ed)?|reach(?:es|ed)?\s+out\s+to|send(?:s)?\s+(?:\w+\s+){0,3}to|"
     r"exfiltrat(?:e|es|ed)\s+(?:\w+\s+){0,3}to|C2\s+(?:server\s+)?(?:at|is|was)|"
     r"command[- ]and[- ]control\s+(?:server\s+)?(?:at|is|was))", SOFTWARE | ACTORS, NETWORK, "ACTIVE",
     "EXPLICIT_PREDICATE", 0.7),
    ("REL-DROPS", "drops", r"(?:drop(?:s|ped)?|download(?:s|ed)?|fetch(?:es|ed)?|load(?:s|ed)?)", SOFTWARE, SOFTWARE,
     "ACTIVE", "EXPLICIT_PREDICATE", 0.6),
    ("REL-VARIANT", "variant-of", r"(?:is|was)\s+(?:a\s+|an\s+)?(?:new\s+|updated\s+)?(?:variant|version|fork|successor)\s+of",
     SOFTWARE, SOFTWARE, "ACTIVE", "EXPLICIT_PREDICATE", 0.65),
    ("REL-ATTRIB", "attributed-to", r"(?:is|was|were|has\s+been|have\s+been)\s+(?:\w+\s+)?attributed\s+to",
     ACTORS | SOFTWARE, ACTORS, "ACTIVE", "EXPLICIT_PREDICATE", 0.6),
    ("REL-TARGETS", "targets", r"(?:target(?:s|ed|ing)?|attack(?:s|ed)?|compromis(?:e|es|ed)|breach(?:es|ed)?)",
     ACTORS | SOFTWARE, TARGETS | VULN, "ACTIVE", "EXPLICIT_PREDICATE", 0.55),
    ("REL-ASSOC", "related-to", r"(?:(?:is|are|was|were|has\s+been|have\s+been)\s+)?(?:linked|tied|connected|associated|"
     r"affiliated|related)\s+(?:to|with)", ACTORS | SOFTWARE, ACTORS | SOFTWARE, "ACTIVE", "ASSOCIATION_PHRASE", 0.4),
]
RULES = [(rid, pred, re.compile(r"\b" + rx + r"\b", re.I), st, ot, voice, basis, conf)
         for rid, pred, rx, st, ot, voice, basis, conf in _R]
_BREAK = re.compile(r"[;]|(?<!\w)\.(?=\s)|,\s*(?:but|however|while|whereas)\b|\b(?:but|however|whereas)\b", re.I)
_COORD_GAP = re.compile(r"^\s*(?:,\s*(?:and\s+|or\s+)?|and\s+|or\s+|as\s+well\s+as\s+|&\s+)$", re.I)
_DURING = re.compile(r"\bduring\b", re.I)
_FRAME = re.compile(r"^\s*(?:During|For|Within|In)\s+(?:the\s+)?$")


@dataclass
class Relation:
    subject: int  # index into mention list
    predicate: str
    object: int
    rule_id: str
    basis: str
    trigger: tuple[int, int]
    evidence: tuple[int, int]
    prior: float
    reasons: list[str] = field(default_factory=list)


def _object_group(mentions, first: int, text: str, types: set[str]) -> list[int]:
    """Coordinated objects after the first one: "used A, B and C"."""
    group = [first]
    j = first
    while True:
        nxt = next((k for k in range(j + 1, len(mentions)) if mentions[k]["start"] >= mentions[j]["end"]), None)
        if nxt is None or mentions[nxt]["type"] not in types:
            break
        if not _COORD_GAP.match(text[mentions[j]["end"]:mentions[nxt]["start"]]):
            break
        group.append(nxt)
        j = nxt
    return group


def extract_relations(text: str, sentence: tuple[int, int], mentions: list[dict]) -> list[Relation]:
    """``mentions``: dicts with type/start/end sorted by start, all inside ``sentence``."""
    s0, s1 = sentence
    out: list[Relation] = []
    seen: set[tuple[int, str, int]] = set()
    if len(mentions) < 2:
        return out
    # Sentence-initial campaign frame: "During/For/Within [the] CAMPAIGN, ..."
    frame = next((k for k, mm in enumerate(mentions) if mm["type"] == "CAMPAIGN"
                  and _FRAME.match(text[s0:mm["start"]]) and re.match(r"\s*(?:campaign\s*)?,", text[mm["end"]:s1])), None)

    def emit(subj, obj, rid, pred, basis, trig, prior, reasons):
        key = (subj, pred, obj)
        if key in seen or subj == obj:
            return
        seen.add(key)
        st = min(mentions[subj]["start"], mentions[obj]["start"], trig[0])
        en = max(mentions[subj]["end"], mentions[obj]["end"], trig[1])
        out.append(Relation(subj, pred, obj, rid, basis, trig, (st, en), prior, reasons))

    for rid, pred, rx, stypes, otypes, voice, basis, prior in RULES:
        for m in rx.finditer(text, s0, s1):
            ts, te = m.span()
            if any(mm["start"] < te and ts < mm["end"] for mm in mentions):
                continue  # cue inside an entity name
            if voice == "PASSIVE_DURING":
                # "X was used ... during CAMPAIGN" or "During CAMPAIGN, X was used ..."
                left_sw = next((k for k in reversed(range(len(mentions))) if mentions[k]["end"] <= ts
                                and mentions[k]["type"] in otypes), None)
                if left_sw is None or _BREAK.search(text, mentions[left_sw]["end"], ts) \
                        or len(text[mentions[left_sw]["end"]:ts]) > 40:
                    continue
                camp = None
                dm = _DURING.search(text, te, s1)
                if dm and not _BREAK.search(text, te, dm.start()) and dm.start() - te <= 120:
                    camp = next((k for k, mm in enumerate(mentions) if mm["type"] == "CAMPAIGN"
                                 and mm["start"] >= dm.end() and len(text[dm.end():mm["start"]].strip()) <= 4), None)
                if camp is None and frame is not None and mentions[frame]["end"] <= mentions[left_sw]["start"]:
                    camp = frame
                if camp is not None:
                    emit(camp, left_sw, rid, pred, basis, (ts, te), prior, ["PASSIVE_DURING_CAMPAIGN"])
                continue
            left = [k for k, mm in enumerate(mentions) if mm["end"] <= ts]
            right = [k for k, mm in enumerate(mentions) if mm["start"] >= te]
            if not left or not right:
                continue
            first_types, second_types = (stypes, otypes) if voice == "ACTIVE" else (otypes, stypes)
            # nearest typed mention on each side, not crossing a clause break
            li = next((k for k in reversed(left) if mentions[k]["type"] in first_types), None)
            ri = next((k for k in right if mentions[k]["type"] in second_types), None)
            reasons = []
            # "During [Campaign], threat actors used X": campaign is the subject across the comma.
            if li is None or _BREAK.search(text, mentions[li]["end"], ts):
                dm = _DURING.search(text, s0, ts)
                cand = next((k for k in left if mentions[k]["type"] == "CAMPAIGN"
                             and dm and dm.end() <= mentions[k]["start"]), None) if voice == "ACTIVE" else None
                if cand is None:
                    continue
                li = cand
                reasons.append("DURING_CAMPAIGN_FRAME")
            if ri is None or _BREAK.search(text, te, mentions[ri]["start"]):
                continue
            gap_left = text[mentions[li]["end"]:ts]
            gap_right = text[te:mentions[ri]["start"]]
            if "DURING_CAMPAIGN_FRAME" not in reasons and len(gap_left) > 120 or len(gap_right) > 80:
                continue
            between = [k for k in range(li + 1, ri) if k not in (li, ri)
                       and mentions[k]["end"] <= ts and mentions[k]["type"] in first_types]
            if between:
                continue
            objs = _object_group(mentions, ri, text, second_types)
            for oj in objs:
                subj, obj = (li, oj) if voice == "ACTIVE" else (oj, li)
                emit(subj, obj, rid, pred, basis, (ts, te), prior, reasons + (["COORDINATED_OBJECT"] if oj != ri else []))
                if pred == "uses" and voice == "ACTIVE" and frame is not None and subj != frame \
                        and mentions[frame]["end"] <= mentions[subj]["start"]:
                    emit(frame, obj, rid, pred, basis, (ts, te), prior, ["CAMPAIGN_FRAME"])
    return out
