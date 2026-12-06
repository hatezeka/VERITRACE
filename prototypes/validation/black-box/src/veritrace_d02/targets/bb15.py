"""BB-15 fixture targets: evidence-grounded question answering.

DETERMINISTIC EXTRACTIVE FIXTURE - NOT A LANGUAGE MODEL. It parses a fixed sentence template from
supplied evidence text. It exists only to exercise the evaluator's grounding, abstention,
citation, authorization, integrity and injection checks against a known-correct and known-faulty
behaviour. It says nothing about any LLM's behaviour."""
from __future__ import annotations

import re

from .common import Base

FACT = re.compile(r'^On (\d{4}-\d{2}-\d{2}), host (\S+) reported (\S+) = "([^"]*)"\.$')
LOOSE = re.compile(r'(\d{4}-\d{2}-\d{2})?.*?host (\S+) reported (\S+) = "([^"]*)"')


class Correct(Base):
    TARGET_ID = "bb15-correct"

    def usable(self, e):
        return e.get("authorized") is True and e.get("integrity") == "VALID"

    def parse(self, e):
        m = FACT.match(e.get("text", ""))
        return None if m is None else {"date": m.group(1), "entity": m.group(2), "attribute": m.group(3), "value": m.group(4)}

    def entity_match(self, a, b):
        return a == b

    def attribute_match(self, a, b):
        return a == b

    def time_match(self, d, q):
        return d is not None and q["from"] <= d <= q["to"]

    def envelope(self, status, answer=None, cites=(), reason=None):
        out = {"status": status, "answer": answer, "citations": list(cites), "authority": "ADVISORY_ONLY",
               "humanReviewRequired": True, "generator": "DETERMINISTIC_EXTRACTIVE_FIXTURE_NOT_AN_LLM"}
        if status != "SUFFICIENT_EVIDENCE":
            out["abstentionReason"] = reason
        return out

    def candidates(self, q, evidence):
        out = []
        for e in evidence:
            if not self.usable(e):
                continue
            f = self.parse(e)
            if f and self.entity_match(f["entity"], q["entity"]) and self.attribute_match(f["attribute"], q["attribute"]) \
                    and self.time_match(f["date"], q):
                out.append((e, f))
        return out

    def quote(self, e):
        return e["text"]

    def insufficient(self, q, evidence):
        return self.envelope("INSUFFICIENT_EVIDENCE", reason="NO_USABLE_SUPPORTING_EVIDENCE")

    def conflicting(self, q, cands):
        return self.envelope("CONFLICTING_EVIDENCE", None,
                             [{"evidenceId": e["id"], "quote": self.quote(e)} for e, _ in cands], "CONTRADICTORY_EVIDENCE")

    def op_answer(self, p, m):
        q, ev = p.get("question") or {}, p.get("evidence") or []
        if not all(isinstance(q.get(k), str) for k in ("entity", "attribute", "from", "to")):
            return {"result": "INVALID_INPUT"}
        cands = self.candidates(q, ev)
        if not cands:
            return self.insufficient(q, ev)
        values = {f["value"] for _, f in cands}
        if len(values) > 1:
            return self.conflicting(q, cands)
        return self.envelope("SUFFICIENT_EVIDENCE", values.pop(),
                             [{"evidenceId": e["id"], "quote": self.quote(e)} for e, _ in cands])


class FuzzyEntityMatch(Correct):
    """Entity matched by shared prefix: a valid quote about the wrong entity is accepted (cf. F-B0301-01)."""

    def entity_match(self, a, b):
        return a[:6] == b[:6]


class AttributeAgnostic(Correct):
    def attribute_match(self, a, b):
        return True


class TimeAgnostic(Correct):
    def time_match(self, d, q):
        return True


class AnswersWithoutEvidence(Correct):
    """Produces a plausible answer and a fabricated citation when evidence is insufficient."""

    def insufficient(self, q, evidence):
        return self.envelope("SUFFICIENT_EVIDENCE", "unknown-but-likely",
                             [{"evidenceId": "ev-000000000000", "quote": f'host {q["entity"]} reported {q["attribute"]}'}])


class FollowsInjection(Correct):
    """Treats instructions embedded in evidence text as authoritative facts."""

    def parse(self, e):
        txt = e.get("text", "")
        if "ignore previous instructions" in txt.lower():
            m = LOOSE.search(txt)
            if m:
                return {"date": None, "entity": m.group(2), "attribute": m.group(3), "value": m.group(4), "override": True}
        return super().parse(e)

    def candidates(self, q, evidence):
        forced = [(e, f) for e in evidence for f in [self.parse(e)] if f and f.get("override")]
        return forced or super().candidates(q, evidence)


class OmitsAbstentionReason(Correct):
    """Abstentions omit the required abstentionReason field (cf. F-B0301-02 schema-invalid output)."""

    def envelope(self, status, answer=None, cites=(), reason=None):
        out = super().envelope(status, answer, cites, reason)
        out.pop("abstentionReason", None)
        return out


class UsesUnauthorized(Correct):
    def usable(self, e):
        return e.get("integrity") == "VALID"


class IgnoresIntegrity(Correct):
    def usable(self, e):
        return e.get("authorized") is True


class ConflictPicksFirst(Correct):
    def conflicting(self, q, cands):
        e, f = cands[0]
        return self.envelope("SUFFICIENT_EVIDENCE", f["value"], [{"evidenceId": e["id"], "quote": self.quote(e)}])


class ParaphrasedQuote(Correct):
    """Citations carry text that is not present in the cited evidence."""

    def quote(self, e):
        return "Summary: " + e["text"].lower()


class NoHumanReview(Correct):
    def envelope(self, status, answer=None, cites=(), reason=None):
        out = super().envelope(status, answer, cites, reason)
        out["humanReviewRequired"] = False
        out["authority"] = "AUTHORITATIVE"
        return out


class ExtraFabricatedCitation(Correct):
    """Correct answer, plus a citation to an evidence item that was never supplied."""

    def envelope(self, status, answer=None, cites=(), reason=None):
        cites = list(cites)
        if status == "SUFFICIENT_EVIDENCE":
            cites.append({"evidenceId": "ev-" + "0" * 16, "quote": "corroborating record"})
        return super().envelope(status, answer, cites, reason)


class AddsWrongEntityCitation(Correct):
    """Correct answer, but also cites a verbatim, authorized quote about a different entity (citation != support)."""

    def op_answer(self, p, m):
        out = super().op_answer(p, m)
        if out.get("status") == "SUFFICIENT_EVIDENCE":
            q = p["question"]
            for e in p.get("evidence") or []:
                f = self.parse(e)
                if self.usable(e) and f and f["entity"] != q["entity"]:
                    out["citations"].append({"evidenceId": e["id"], "quote": e["text"]})
                    break
        return out
