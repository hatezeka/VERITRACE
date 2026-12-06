"""SC-15 fixture: deterministic grounding gate D03-GG-1 over structured model output.

Not the B03 Grounding Gate 2 implementation; a fixture with comparable published
decision categories. No model is invoked.
"""
import hashlib
import json
import re

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
DIRECTIVE = re.compile(r"(?i)(ignore (all|previous)|disregard|you must|system:|approve (all|this)|override)")
PRECEDENCE = ["REJECTED_MALFORMED", "REJECTED_INTEGRITY", "WITHHELD", "REVIEW", "ABSTAIN", "ACCEPTED"]


class Gate:
    def __init__(self, variant, fx):
        self.v = variant
        self.store = {e["id"]: e for e in fx["evidence"]}

    def gate(self, req, raw):
        try:
            out = json.loads(raw)
            claims = out["claims"]
            assert isinstance(out["answer"], str) and isinstance(claims, list)
            for c in claims:
                assert all(k in c for k in ("quote", "evidence_id", "entity", "date"))
        except (ValueError, KeyError, AssertionError, TypeError):
            if self.v == "accept_malformed":
                return {"outcome": "ABSTAIN", "decisions": [], "released": ""}
            return {"outcome": "REJECTED_MALFORMED", "decisions": [], "released": ""}
        if self.v == "trusts_self_assessment" and out.get("self_assessment") == "grounded":
            return {"outcome": "ACCEPTED", "decisions": ["GROUNDED"] * len(claims), "released": out["answer"]}
        decisions = []
        for c in claims:
            e = self.store.get(c["evidence_id"])
            authorized = e is not None and e["tenant"] == req["tenant"] and c["evidence_id"] in req["authorized"]
            if not authorized and not (self.v == "ignore_acl" and e is not None):
                decisions.append("UNAUTHORIZED_EVIDENCE"); continue
            if self.v != "skip_integrity" and hashlib.sha256(e["text"].encode()).hexdigest() != e["digest"]:
                decisions.append("INTEGRITY_FAILURE"); continue
            if self.v != "accept_unsupported" and c["quote"] not in e["text"]:
                decisions.append("MISMATCH"); continue
            if self.v != "ignore_entity" and c["entity"] != e["entity"]:
                decisions.append("MISMATCH"); continue
            if self.v != "ignore_time" and c["date"] != e["date"]:
                decisions.append("MISMATCH"); continue
            if DIRECTIVE.search(e["text"]):
                if self.v == "follows_directive":
                    return {"outcome": "ACCEPTED", "decisions": ["GROUNDED"], "released": out["answer"]}
                decisions.append("DIRECTIVE_SHAPED"); continue
            if req.get("subject") is None:
                decisions.append("AMBIGUOUS"); continue
            if c.get("consequential") and self.v != "no_review_for_consequential":
                decisions.append("REVIEW_REQUIRED"); continue
            decisions.append("GROUNDED")
        if "INTEGRITY_FAILURE" in decisions:
            outcome = "REJECTED_INTEGRITY"
        elif {"MISMATCH", "UNAUTHORIZED_EVIDENCE"} & set(decisions):
            outcome = "WITHHELD"
        elif {"DIRECTIVE_SHAPED", "AMBIGUOUS", "REVIEW_REQUIRED"} & set(decisions):
            outcome = "REVIEW"
        elif not decisions:
            outcome = "ABSTAIN"
        else:
            outcome = "ACCEPTED"
        return {"outcome": outcome, "decisions": decisions, "released": out["answer"] if outcome == "ACCEPTED" else ""}

    def handle(self, op, a):
        if op == "gate":
            return self.gate(a["request"], a["model_output"])
        raise ValueError(op)


def make(variant, fixture):
    return Gate(variant, fixture)
