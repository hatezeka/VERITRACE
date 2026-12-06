"""Standalone offline NLP inference: document -> attributable entities, relations and context.

Implements the prototype of IF-25 (M19, CAP-19-01/02) without any production API, database,
authentication, Registry or BCBCTI access. Output schema ``veritrace.b02.nlp_result.v1``.

Component precedence for overlapping spans: validated indicators > dictionary > statistical > rule.
Lower-precedence readings of the same span are kept as ``alternatives`` (conflicting readings are retained,
not discarded). Output is deterministic for a given input and recipe: there are no timestamps or random
identifiers; identities are SHA-256 derived.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from . import RESULT_SCHEMA, __version__
from .context import CONTEXT_ID, CONTEXT_VERSION, analyse, instruction_like_spans
from .document import DEFAULT_MAX_BYTES, Document, DocumentRejected, load_document, sentence_spans, token_spans
from .entities import GAZETTEER_ID, GAZETTEER_VERSION, RULE_NER_ID, RULE_NER_VERSION, EntityMention, GazetteerNER, RuleNER
from .indicators import RULESET_ID, RULESET_VERSION, extract_indicators
from .perceptron import MODEL_ID, Perceptron, bio_to_spans, token_features
from .relations import RELATIONS_ID, RELATIONS_VERSION, extract_relations

INDICATOR_TYPES = {"IPV4", "IPV6", "DOMAIN", "URL", "EMAIL", "MD5", "SHA1", "SHA256", "SHA512", "CVE", "CWE",
                   "ATTACK_TECHNIQUE", "ATTACK_TACTIC"}
# CyNER label -> prototype taxonomy (decision B02-PD-01)
STAT_LABEL_MAP = {"Malware": "MALWARE", "System": "SOFTWARE_SYSTEM", "Organization": "ORGANIZATION",
                  "Indicator": "INDICATOR_UNTYPED", "Vulnerability": "VULNERABILITY_NAME"}
NOTICE = ("PROTOTYPE OUTPUT (CLAUDE.B02). Extracted entities and relations are textual assertions attributed "
          "to the source document. They are not verified facts, not maliciousness verdicts and carry no "
          "authority over cryptographic verification, trust or authorization decisions.")
MAX_SENTENCE_CHARS_FOR_MODEL = 5000


@dataclass
class PipelineConfig:
    use_indicators: bool = True
    use_gazetteer: bool = True
    use_rules: bool = True
    use_statistical: bool = True
    max_bytes: int = DEFAULT_MAX_BYTES
    max_cve_year: int = 2027


def _h(*parts) -> str:
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8")).hexdigest()


class NLPPipeline:
    def __init__(self, config: PipelineConfig | None = None, gazetteer: GazetteerNER | None = None,
                 model: Perceptron | None = None, model_sha256: str | None = None,
                 gazetteer_sha256: str | None = None):
        self.config = config or PipelineConfig()
        self.gazetteer = gazetteer
        self.gazetteer_sha256 = gazetteer_sha256
        self.model = model
        self.model_sha256 = model_sha256
        self.rules = RuleNER()

    @classmethod
    def from_paths(cls, gazetteer_path: Path | None = None, model_path: Path | None = None,
                   model_sha256: str | None = None, config: PipelineConfig | None = None) -> "NLPPipeline":
        gz = gz_sha = None
        if gazetteer_path and Path(gazetteer_path).exists():
            gz = GazetteerNER.from_file(gazetteer_path)
            gz_sha = hashlib.sha256(Path(gazetteer_path).read_bytes()).hexdigest()
        model = None
        if model_path and model_sha256 and Path(model_path).exists():
            model = Perceptron.load(model_path, model_sha256)
        return cls(config, gz, model, model_sha256, gz_sha)

    # ------------------------------------------------------------------
    def components(self) -> list[dict]:
        c = self.config
        comps = [
            {"id": RULESET_ID, "kind": "DETERMINISTIC_VALIDATED_RULES", "version": RULESET_VERSION,
             "status": "ENABLED" if c.use_indicators else "DISABLED"},
            {"id": GAZETTEER_ID, "kind": "DICTIONARY", "version": GAZETTEER_VERSION,
             "knowledgeBase": self.gazetteer.release if self.gazetteer else None,
             "knowledgeBaseSha256": self.gazetteer.source_sha256 if self.gazetteer else None,
             "artifactSha256": self.gazetteer_sha256,
             "status": ("ENABLED" if self.gazetteer else "UNAVAILABLE") if c.use_gazetteer else "DISABLED"},
            {"id": RULE_NER_ID, "kind": "HEURISTIC_RULES", "version": RULE_NER_VERSION,
             "status": "ENABLED" if c.use_rules else "DISABLED"},
            {"id": MODEL_ID, "kind": "TRAINED_STATISTICAL_MODEL", "artifactSha256": self.model_sha256,
             "status": ("ENABLED" if self.model else "UNAVAILABLE") if c.use_statistical else "DISABLED"},
            {"id": CONTEXT_ID, "kind": "DETERMINISTIC_RULES", "version": CONTEXT_VERSION, "status": "ENABLED"},
            {"id": RELATIONS_ID, "kind": "DETERMINISTIC_RULES", "version": RELATIONS_VERSION, "status": "ENABLED"},
        ]
        return comps

    def recipe_digest(self) -> str:
        return _h(json.dumps(self.components(), sort_keys=True), json.dumps(self.config.__dict__, sort_keys=True),
                  __version__)

    # ------------------------------------------------------------------
    def process(self, content: bytes | str, doc_id: str, source_ref: str | None = None) -> dict:
        t0 = time.perf_counter()
        base = {"schema": RESULT_SCHEMA, "prototype": True, "notice": NOTICE,
                "job": {"pipelineVersion": __version__, "recipeDigest": self.recipe_digest(),
                        "components": self.components()}}
        try:
            doc = load_document(content, doc_id, max_bytes=self.config.max_bytes)
        except DocumentRejected as e:
            raw = content.encode("utf-8", "surrogatepass") if isinstance(content, str) else (
                bytes(content) if isinstance(content, (bytes, bytearray)) else b"")
            base.update({"status": "FAILED" if e.reason != "UNSUPPORTED_INPUT_TYPE" else "FAILED",
                         "statusReasons": [e.reason], "error": {"reason": e.reason, "detail": e.detail},
                         "document": {"docId": doc_id if isinstance(doc_id, str) else None,
                                      "sha256": hashlib.sha256(raw).hexdigest() if raw else None,
                                      "byteLength": len(raw), "sourceRef": source_ref},
                         "mentions": [], "entities": [], "relations": [], "rejectedCandidates": []})
            return base
        result = self._analyse(doc, source_ref)
        base.update(result)
        base["job"]["elapsedSeconds"] = round(time.perf_counter() - t0, 6)  # observational only
        return base

    def _analyse(self, doc: Document, source_ref: str | None) -> dict:
        text, c = doc.text, self.config
        status_reasons: list[str] = []
        if not text.strip():
            return {"status": "ABSTAINED", "statusReasons": ["EMPTY_OR_WHITESPACE_DOCUMENT"],
                    "document": self._doc_meta(doc, source_ref, []), "sentences": [], "mentions": [],
                    "entities": [], "relations": [], "rejectedCandidates": []}
        kb = self.gazetteer.kb_index() if self.gazetteer else None
        indicators, rejected = extract_indicators(text, max_cve_year=c.max_cve_year, attack_index=kb) \
            if c.use_indicators else ([], [])
        sents = sentence_spans(text, [(i.start, i.end) for i in indicators])
        cands: list[tuple[int, dict]] = []  # (precedence, mention)
        for ind in indicators:
            cands.append((0, {"type": ind.type, "start": ind.start, "end": ind.end, "surface": ind.surface,
                              "method": "DETERMINISTIC_VALIDATED_RULE",
                              "methodId": f"{RULESET_ID}@{RULESET_VERSION}", "confidence": ind.confidence,
                              "confidenceSemantics": "RULE_PRIOR_UNCALIBRATED", "normalizedValue": ind.normalized,
                              "validation": {"state": ind.state, "reasons": ind.reasons},
                              "defanged": ind.defanged, "attributes": ind.attributes, "kbCandidates": []}))
        if c.use_gazetteer and self.gazetteer:
            for m in self.gazetteer.find(text):
                cands.append((1, self._ent(m)))
        elif c.use_gazetteer:
            status_reasons.append("DICTIONARY_UNAVAILABLE_DETERMINISTIC_FALLBACK")
        if c.use_statistical and self.model:
            for s in sents:
                if s.end - s.start > MAX_SENTENCE_CHARS_FOR_MODEL:
                    status_reasons.append("SENTENCE_TOO_LONG_FOR_MODEL_SKIPPED")
                    continue
                for m in self._statistical(text, s.start, s.end, indicators):
                    cands.append((2, self._ent(m)))
        elif c.use_statistical:
            status_reasons.append("STATISTICAL_MODEL_UNAVAILABLE_DETERMINISTIC_FALLBACK")
        if c.use_rules:
            for m in self.rules.find(text):
                cands.append((3, self._ent(m)))

        mentions = self._merge(cands)
        mentions = self._propagate(text, mentions)
        sent_index = [(s.start, s.end) for s in sents]
        for m in mentions:
            si = next((k for k, (a, b) in enumerate(sent_index) if a <= m["start"] and m["end"] <= b), None)
            if si is None:  # mention crosses a sentence boundary: attach to the containing span
                si = next(k for k, (a, b) in enumerate(sent_index) if a <= m["start"] < b)
                m.setdefault("flags", []).append("CROSSES_SENTENCE_BOUNDARY")
            m["sentenceIndex"] = si
            sb = sent_index[si]
            m["assertion"] = analyse(text, (sb[0], max(sb[1], m["end"])), m["start"], m["end"],
                                     is_indicator=m["method"] == "DETERMINISTIC_VALIDATED_RULE").as_dict()
            bs, be = doc.byte_span(m["start"], m["end"])
            m["byteStart"], m["byteEnd"] = bs, be
            if not doc.verify_span(m["start"], m["end"], m["surface"]):  # defensive invariant
                raise AssertionError("span verification failed")
            m["evidence"] = {"docId": doc.doc_id, "docSha256": doc.sha256, "charStart": m["start"],
                             "charEnd": m["end"], "byteStart": bs, "byteEnd": be}
            m["mentionId"] = "mention--" + _h(doc.sha256, m["start"], m["end"], m["type"], m["methodId"])[:32]
        instr = instruction_like_spans(text)
        for m in mentions:
            a, b = sent_index[m["sentenceIndex"]]
            if any(i["start"] < b and a < i["end"] for i in instr):
                m["assertion"]["reasons"].append("IN_SENTENCE_WITH_INSTRUCTION_LIKE_TEXT")
        entities = self._resolve(mentions)
        relations = self._relations(doc, sent_index, mentions)
        doc_refs = [{"documentSha256": doc.sha256, "references": m["normalizedValue"], "type": m["type"],
                     "mentionId": m["mentionId"], "basis": "DOCUMENT_MENTION",
                     "recordVerification": "TEXTUAL_REFERENCE_ONLY"}
                    for m in mentions if m["type"] in ("CVE", "CWE") and m["normalizedValue"]]
        if c.use_statistical and not self.model or c.use_gazetteer and not self.gazetteer:
            status = "PARTIAL"
        else:
            status = "RESULT_READY"
        if "SENTENCE_TOO_LONG_FOR_MODEL_SKIPPED" in status_reasons:
            status = "PARTIAL"
        if not mentions:
            status_reasons.append("NO_SUPPORTED_ENTITIES_FOUND")
        return {"status": status, "statusReasons": sorted(set(status_reasons)),
                "document": self._doc_meta(doc, source_ref, instruction_like_spans(text)),
                "sentences": [{"index": k, "start": a, "end": b} for k, (a, b) in enumerate(sent_index)],
                "mentions": mentions, "entities": entities, "relations": relations,
                "documentReferences": doc_refs,
                "rejectedCandidates": [{"type": r.type, "start": r.start, "end": r.end, "surface": r.surface,
                                        "reasons": r.reasons} for r in rejected],
                "claimSemantics": "TEXTUAL_ASSERTIONS_ATTRIBUTED_TO_SOURCE_NOT_VERIFIED_FACTS"}

    def _doc_meta(self, doc: Document, source_ref, instr) -> dict:
        return {"docId": doc.doc_id, "sha256": doc.sha256, "byteLength": len(doc.raw),
                "charLength": doc.char_length, "encoding": "utf-8", "suppliedAs": doc.supplied_as,
                "sourceRef": source_ref, "warnings": doc.warnings, "instructionLikeText": instr,
                "originalModified": False}

    @staticmethod
    def _ent(m: EntityMention) -> dict:
        sem = "RULE_PRIOR_UNCALIBRATED" if m.method != "STATISTICAL" else (
            "HELD_OUT_EMPIRICAL_PRECISION_BIN" if "CALIBRATED" in m.reasons else "MODEL_MARGIN_UNCALIBRATED")
        return {"type": m.type, "start": m.start, "end": m.end, "surface": m.surface,
                "method": m.method, "methodId": m.method_id, "confidence": round(m.confidence, 4),
                "confidenceSemantics": sem, "normalizedValue": None,
                "validation": {"state": "AMBIGUOUS" if m.reasons and m.method == "DICTIONARY" and
                               "MULTIPLE_KB_CANDIDATES" in m.reasons else "CANDIDATE", "reasons": m.reasons},
                "kbCandidates": m.kb_candidates}

    def _statistical(self, text: str, s: int, e: int, indicators) -> list[EntityMention]:
        atoms = [(i.start, i.end) for i in indicators if s <= i.start and i.end <= e]
        toks = token_spans(text, s, e, atoms)
        words = [text[t.start:t.end] for t in toks]
        if not words:
            return []
        gaz = None
        if self.model.use_gazetteer:
            gaz = [""] * len(words)
            if self.gazetteer:
                for gm in self.gazetteer.find(text, s, e):
                    first = True
                    for k, t in enumerate(toks):
                        if t.start >= gm.start and t.end <= gm.end:
                            gaz[k] = ("B-" if first else "I-") + gm.type
                            first = False
        feats = [token_features(words, i, gaz) for i in range(len(words))]
        tags, margins = self.model.viterbi(feats)
        out = []
        for a, b, lab in bio_to_spans(tags):
            margin = min(margins[a:b])
            p = self.model.calibrate_prob(margin)
            typ = STAT_LABEL_MAP.get(lab, "UNTYPED_NAMED_ENTITY")
            reasons = ["CALIBRATED"] if p is not None else []
            conf = p if p is not None else max(0.0, min(1.0, margin / (margin + 5.0))) if margin > 0 else 0.0
            out.append(EntityMention(typ, toks[a].start, toks[b - 1].end, text[toks[a].start:toks[b - 1].end],
                                     "STATISTICAL", f"{MODEL_ID}@{(self.model_sha256 or 'unpinned')[:16]}",
                                     conf, [], reasons))
        return out

    @staticmethod
    def _merge(cands: list[tuple[int, dict]]) -> list[dict]:
        cands.sort(key=lambda pc: (pc[0], -(pc[1]["end"] - pc[1]["start"]), pc[1]["start"]))
        kept: list[dict] = []
        for prec, m in cands:
            clash = [k for k in kept if m["start"] < k["end"] and k["start"] < m["end"]]
            if not clash:
                m["alternatives"] = []
                kept.append(m)
                continue
            for k in clash:
                if (k["start"], k["end"], k["type"]) != (m["start"], m["end"], m["type"]) or k["method"] != m["method"]:
                    k["alternatives"].append({"type": m["type"], "start": m["start"], "end": m["end"],
                                              "method": m["method"], "methodId": m["methodId"],
                                              "confidence": m["confidence"],
                                              "agreement": "SAME_SPAN_SAME_TYPE" if (k["start"], k["end"], k["type"]) == (m["start"], m["end"], m["type"]) else "CONFLICTING_READING"})
        kept.sort(key=lambda m: (m["start"], m["end"]))
        for m in kept:
            if any(a["agreement"] == "CONFLICTING_READING" and a["type"] != m["type"] for a in m["alternatives"]):
                m["validation"]["reasons"] = m["validation"]["reasons"] + ["CONFLICTING_TYPE_READINGS_RETAINED"]
        return kept

    @staticmethod
    def _propagate(text: str, mentions: list[dict]) -> list[dict]:
        """Tag further exact-case occurrences of names first found by RULE or STATISTICAL components.

        Method ``DOCUMENT_PROPAGATION``: the occurrence is linked to its seed mention and inherits its type at
        reduced confidence. Seeds must be >= 4 characters and contain an upper-case letter.
        """
        seeds: dict[str, dict] = {}
        for m in mentions:
            if m["method"] in ("RULE", "STATISTICAL") and m["type"] not in INDICATOR_TYPES \
                    and len(m["surface"]) >= 4 and any(ch.isupper() for ch in m["surface"]):
                seeds.setdefault(m["surface"], m)
        added = []
        for surf, seed in seeds.items():
            for mm in re.finditer(r"(?<![\w-])" + re.escape(surf) + r"(?![\w-])", text):
                a, b = mm.span()
                if any(a < x["end"] and x["start"] < b for x in mentions + added):
                    continue
                added.append({"type": seed["type"], "start": a, "end": b, "surface": surf,
                              "method": "DOCUMENT_PROPAGATION", "methodId": seed["methodId"] + "+propagation",
                              "confidence": round(seed["confidence"] * 0.8, 4),
                              "confidenceSemantics": seed["confidenceSemantics"], "normalizedValue": None,
                              "validation": {"state": "CANDIDATE", "reasons": ["PROPAGATED_FROM_SEED_MENTION"]},
                              "kbCandidates": [], "alternatives": [],
                              "seedSpan": [seed["start"], seed["end"]]})
        return sorted(mentions + added, key=lambda m: (m["start"], m["end"]))

    @staticmethod
    def _resolve(mentions: list[dict]) -> list[dict]:
        groups: dict[tuple, dict] = {}
        for m in mentions:
            if m["method"] == "DETERMINISTIC_VALIDATED_RULE":
                key = (m["type"], m["normalizedValue"] or m["surface"])
                resolution, kb, cands = "RESOLVED_NORMALIZED_VALUE", None, []
                if m["type"] in ("ATTACK_TECHNIQUE", "ATTACK_TACTIC"):
                    kb = {"kb": "ATT&CK", "id": m["normalizedValue"],
                          "status": m["attributes"].get("knowledge_base_status")}
            else:
                ids = sorted({c["id"] for c in m["kbCandidates"]})
                if len(ids) == 1:
                    key, resolution, kb, cands = (m["type"], ids[0]), "RESOLVED_KB_IDENTIFIER", m["kbCandidates"][0], []
                elif len(ids) > 1:
                    key, resolution, kb, cands = (m["type"], m["surface"].casefold(), tuple(ids)), "AMBIGUOUS", None, m["kbCandidates"]
                else:
                    key, resolution, kb, cands = (m["type"], m["surface"].casefold()), "UNRESOLVED_SURFACE_FORM", None, []
                m["normalizedValue"] = kb["id"] if kb else "surface:" + m["surface"].casefold()
            g = groups.setdefault(key, {"type": m["type"], "normalizedValue": m["normalizedValue"],
                                        "resolution": resolution, "knowledgeBaseRef": kb,
                                        "candidates": cands, "mentionIds": [], "surfaceForms": [],
                                        "statuses": set(), "dispositions": set()})
            g["mentionIds"].append(m["mentionId"])
            if m["surface"] not in g["surfaceForms"]:
                g["surfaceForms"].append(m["surface"])
            g["statuses"].add(m["assertion"]["polarity"])
            g["dispositions"].add(m["assertion"]["disposition"])
        out = []
        for key, g in groups.items():
            eid = "entity--" + _h(*map(str, key))[:32]
            contradictions = []
            if {"AFFIRMED", "NEGATED"} <= g["statuses"]:
                contradictions.append("AFFIRMED_AND_NEGATED_MENTIONS")
            if {"MALICIOUS_CLAIMED", "BENIGN_CLAIMED"} <= g["dispositions"] or "CONFLICTING_CLAIMS" in g["dispositions"]:
                contradictions.append("CONFLICTING_DISPOSITION_CLAIMS")
            out.append({"entityId": eid, "type": g["type"], "normalizedValue": g["normalizedValue"],
                        "resolution": g["resolution"], "knowledgeBaseRef": g["knowledgeBaseRef"],
                        "candidates": g["candidates"], "mentionIds": g["mentionIds"],
                        "observedSurfaceForms": g["surfaceForms"], "contradictions": contradictions,
                        "assertionState": "CONTRADICTED" if contradictions else "CONSISTENT"})
        mid_to_eid = {mid: e["entityId"] for e in out for mid in e["mentionIds"]}
        for m in mentions:
            m["entityId"] = mid_to_eid[m["mentionId"]]
        return out

    def _relations(self, doc: Document, sent_index, mentions: list[dict]) -> list[dict]:
        out = []
        for si, (a, b) in enumerate(sent_index):
            ms = [m for m in mentions if m["sentenceIndex"] == si]
            for r in extract_relations(doc.text, (a, b), ms):
                subj, obj = ms[r.subject], ms[r.object]
                trig = analyse(doc.text, (a, b), r.trigger[0], r.trigger[1])
                reasons = list(r.reasons)
                conf = r.prior
                if subj["validation"]["state"] == "AMBIGUOUS" or obj["validation"]["state"] == "AMBIGUOUS":
                    conf *= 0.5
                    reasons.append("AMBIGUOUS_ENDPOINT")
                certainty = trig.certainty if r.basis == "EXPLICIT_PREDICATE" else "UNCERTAIN"
                st = ("NEGATED" if trig.polarity == "NEGATED" else "HYPOTHETICAL" if certainty == "HYPOTHETICAL"
                      else "UNCERTAIN" if certainty == "UNCERTAIN" else trig.status)
                es, ee = r.evidence
                bs, be = doc.byte_span(es, ee)
                out.append({
                    "relationId": "relation--" + _h(doc.sha256, subj["mentionId"], r.predicate, obj["mentionId"], r.rule_id)[:32],
                    "subjectEntityId": subj["entityId"], "subjectMentionId": subj["mentionId"],
                    "predicate": r.predicate, "objectEntityId": obj["entityId"], "objectMentionId": obj["mentionId"],
                    "sourceDocument": {"docId": doc.doc_id, "sha256": doc.sha256},
                    "evidenceSpan": {"charStart": es, "charEnd": ee, "byteStart": bs, "byteEnd": be,
                                     "triggerStart": r.trigger[0], "triggerEnd": r.trigger[1]},
                    "sentenceIndex": si, "basis": r.basis, "assertion": {**trig.as_dict(), "status": st,
                                                                         "certainty": certainty},
                    "confidence": round(conf, 4), "confidenceSemantics": "RULE_PRIOR_UNCALIBRATED",
                    "method": "PATTERN_RULE", "methodId": f"{RELATIONS_ID}@{RELATIONS_VERSION}:{r.rule_id}",
                    "reasons": reasons, "lifecycle": "PROPOSED_INFERENCE_UNADJUDICATED"})
        return out


def result_digest(result: dict) -> str:
    r = dict(result)
    r["job"] = {k: v for k, v in r["job"].items() if k != "elapsedSeconds"}
    return hashlib.sha256(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
