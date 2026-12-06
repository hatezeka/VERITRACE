"""Corpus adapters for the qualified real datasets.

* CyNER ``dataset/mitre`` (pinned commit): CoNLL token/BIO files. Sentences are reconstructed by joining
  tokens with single spaces; this is a *reconstruction*, not the original report text, so offsets refer to
  the reconstructed sentence. Orphan ``I-X`` tags are repaired to ``B-X`` (span-preserving under the
  conlleval convention) and counted.
* ATT&CK Enterprise 20.1 procedure text: ``uses`` relationships from an intrusion set or campaign to
  malware/tool whose description links both endpoints. Markdown links become plain names with gold spans;
  citation markers are removed. Gold relations come from MITRE curation, not from VERITRACE annotators.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .acquire import sha256_file
from .perceptron import bio_to_spans
from .sources import ARTIFACTS


@dataclass
class Sentence:
    sid: str
    tokens: list[str]
    tags: list[str]
    text: str = ""
    offsets: list[tuple[int, int]] = field(default_factory=list)

    def gold_spans(self) -> list[tuple[int, int, str]]:
        return [(self.offsets[a][0], self.offsets[b - 1][1], t) for a, b, t in bio_to_spans(self.tags)]


def _verified(data_dir: Path, name: str) -> Path:
    p = Path(data_dir) / "raw" / name
    d = sha256_file(p)
    if d != ARTIFACTS[name].sha256:
        raise RuntimeError(f"{name}: digest mismatch {d}")
    return p


def load_cyner(data_dir: Path, split: str) -> tuple[list[Sentence], dict]:
    p = _verified(data_dir, f"cyner/{split}.txt")
    sents: list[Sentence] = []
    toks, tags = [], []
    repaired = 0
    for line in p.read_text(encoding="utf-8").split("\n") + [""]:
        if not line.strip():
            if toks:
                sents.append(Sentence(f"{split}-{len(sents):05d}", toks, tags))
                toks, tags = [], []
            continue
        tok, tag = line.rsplit("\t", 1)
        tag = tag.strip()
        if tag.startswith("I-") and (not tags or tags[-1][2:] != tag[2:]):
            tag = "B-" + tag[2:]
            repaired += 1
        toks.append(tok)
        tags.append(tag)
    for s in sents:
        pos, parts = 0, []
        for t in s.tokens:
            s.offsets.append((pos, pos + len(t)))
            parts.append(t)
            pos += len(t) + 1
        s.text = " ".join(parts)
    return sents, {"split": split, "sentences": len(sents), "tokens": sum(len(s.tokens) for s in sents),
                   "orphanInsideTagsRepaired": repaired, "sha256": ARTIFACTS[f"cyner/{split}.txt"].sha256}


_LINK = re.compile(r"\[([^\]]+)\]\(https://attack\.mitre\.org/(groups|software|campaigns|techniques|tactics)/([A-Z0-9/]+)\)")
_CIT = re.compile(r"\(Citation:[^)]*\)")


def _ext(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")


def delink(desc: str, types: dict[str, str]) -> tuple[str, list[dict]]:
    """Replace markdown links by their names; return plain text and gold link spans (offsets in plain text)."""
    desc = _CIT.sub("", desc)
    out, spans, pos = [], [], 0
    cur = 0
    for m in _LINK.finditer(desc):
        out.append(desc[pos:m.start()])
        cur += m.start() - pos
        name = m.group(1)
        ext = m.group(3).replace("/", ".")
        spans.append({"start": cur, "end": cur + len(name), "surface": name, "id": ext,
                      "type": types.get(ext, {"groups": "THREAT_ACTOR", "campaigns": "CAMPAIGN",
                                              "techniques": "ATTACK_TECHNIQUE"}.get(m.group(2), "UNKNOWN"))})
        out.append(name)
        cur += len(name)
        pos = m.end()
    out.append(desc[pos:])
    text = "".join(out)
    stripped = text.rstrip()
    lead = len(stripped) - len(stripped.lstrip())
    text = stripped.lstrip()
    for s in spans:
        s["start"] -= lead
        s["end"] -= lead
    return text, spans


def split_of(source_id: str) -> str:
    """Group-level partition by the relation's source entity (intrusion set / campaign)."""
    return "DEV" if int(hashlib.sha256(source_id.encode()).hexdigest(), 16) % 2 == 0 else "TEST"


def build_attack_relation_corpus(data_dir: Path) -> tuple[list[dict], dict]:
    p = _verified(data_dir, "attack/enterprise-attack-20.1.json")
    objs = json.loads(p.read_text(encoding="utf-8"))["objects"]
    by = {o["id"]: o for o in objs}
    tmap = {"intrusion-set": "THREAT_ACTOR", "campaign": "CAMPAIGN", "malware": "MALWARE", "tool": "TOOL"}
    types = {_ext(o): tmap[o["type"]] for o in objs if o.get("type") in tmap and _ext(o)}
    items = []
    for r in objs:
        if r.get("type") != "relationship" or r.get("revoked") or r.get("x_mitre_deprecated"):
            continue
        if r["relationship_type"] != "uses":
            continue
        s, t = by.get(r["source_ref"]), by.get(r["target_ref"])
        if not s or not t or s["type"] not in ("intrusion-set", "campaign") or t["type"] not in ("malware", "tool"):
            continue
        sid, tid = _ext(s), _ext(t)
        text, spans = delink(r.get("description", ""), types)
        ids = {x["id"] for x in spans}
        if sid not in ids or tid not in ids:
            continue
        items.append({"itemId": r["id"], "split": split_of(sid), "text": text, "goldSpans": spans,
                      "goldRelation": [sid, "uses", tid], "sourceType": tmap[s["type"]],
                      "targetType": tmap[t["type"]]})
    items.sort(key=lambda x: x["itemId"])
    meta = {"items": len(items), "dev": sum(x["split"] == "DEV" for x in items),
            "test": sum(x["split"] == "TEST" for x in items),
            "devSources": len({x["goldRelation"][0] for x in items if x["split"] == "DEV"}),
            "testSources": len({x["goldRelation"][0] for x in items if x["split"] == "TEST"}),
            "sourceOverlap": len({x["goldRelation"][0] for x in items if x["split"] == "DEV"} &
                                 {x["goldRelation"][0] for x in items if x["split"] == "TEST"}),
            "sha256": ARTIFACTS["attack/enterprise-attack-20.1.json"].sha256}
    return items, meta
