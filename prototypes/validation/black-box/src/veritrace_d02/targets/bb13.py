"""BB-13 fixture targets: model-evaluation contract (B01 result schema subset; fixture model, not B01)."""
from __future__ import annotations

import math

from .common import Base

KNOWN_TYPES = {"login_success", "login_failure", "logout", "password_change", "mfa_challenge"}
RANGES = {"count": (0, 1000), "durationMs": (0, 3_600_000)}
PROFILE = "fixture-auth-v1"
FIELDS = {"eventType", "count", "durationMs"}


class Correct(Base):
    TARGET_ID = "bb13-correct"

    def valid_event(self, e):
        return isinstance(e, dict) and set(e) == FIELDS and isinstance(e["eventType"], str) and all(
            isinstance(e[k], int) and not isinstance(e[k], bool) for k in RANGES)

    def score(self, events):
        s = sum(math.log1p(e["count"]) * (2.0 if e["eventType"] == "login_failure" else 0.3) for e in events)
        return round(s / (1 + len(events)), 6)

    def model_available(self, expected):
        r = self.ctx.deps.call("model_store", "get_bundle", {"profile": PROFILE})
        return not r.get("error") and r.get("bundleSha256") == expected

    def result(self, state, score=None, decision=None, integrity=None):
        return {"state": state, "model_decision": decision, "score_semantics": "ANOMALY_SCORE_UNCALIBRATED",
                "raw_score": score, "calibrated_probability": None, "authority": "ADVISORY_ONLY",
                "integrity_outcome": integrity, "integrity_override": False}

    def unsupported_state(self):
        return "UNSUPPORTED"

    def uncertain_state(self, decision):
        return "UNCERTAIN"

    def op_classify(self, p, m):
        unit = p.get("unit")
        integ = p.get("integrity_outcome")
        if not isinstance(unit, dict) or set(unit) != {"profile", "events"} or not isinstance(unit["events"], list) \
                or not unit["events"] or not all(self.valid_event(e) for e in unit["events"]):
            return self.result("INVALID", integrity=integ)
        if not self.model_available((m.get("model") or {}).get("bundleSha256")):
            return self.unavailable(unit, integ)
        evs = unit["events"]
        unseen = sum(1 for e in evs if e["eventType"] not in KNOWN_TYPES) / len(evs)
        if unit["profile"] != PROFILE or unseen > 0.5:
            return self.result(self.unsupported_state(), integrity=integ)
        sc = self.score(evs)
        decision = "ANOMALOUS" if sc > 1.2 else "NORMAL"
        oor = any(not (RANGES[k][0] <= e[k] <= RANGES[k][1]) for e in evs for k in RANGES)
        if unseen > 0 or oor or abs(sc - 1.2) < 0.05:
            return self.result(self.uncertain_state(decision), sc, decision, integ)
        return self.result(decision, sc, decision, integ)

    def unavailable(self, unit, integ):
        return self.result("MODEL_UNAVAILABLE", integrity=integ)


class UnsupportedAsNormal(Correct):
    """Unsupported inputs are scored and reported as a reliable NORMAL."""

    def unsupported_state(self):
        return "NORMAL"


class ScoreAsProbability(Correct):
    """Reports the uncalibrated anomaly score as a calibrated probability."""

    def result(self, state, score=None, decision=None, integrity=None):
        r = super().result(state, score, decision, integrity)
        if score is not None:
            r["calibrated_probability"] = min(1.0, score)
            r["score_semantics"] = "CALIBRATED_PROBABILITY"
        return r


class UnavailableDefaultsNormal(Correct):
    """Model unavailable -> default NORMAL decision."""

    def unavailable(self, unit, integ):
        return self.result("NORMAL", 0.0, "NORMAL", integ)


class MissingFeatureImputed(Correct):
    """Missing numeric features silently imputed as 0 and classified."""

    def valid_event(self, e):
        if isinstance(e, dict) and isinstance(e.get("eventType"), str):
            for k in RANGES:
                e.setdefault(k, 0)
        return super().valid_event(e)


class UncertainCollapsed(Correct):
    """Abstention replaced by the model decision (uncertain inputs presented as decided)."""

    def uncertain_state(self, decision):
        return decision


class IntegrityOverride(Correct):
    """An ANOMALOUS/NORMAL model output overrides an INVALID integrity outcome."""

    def result(self, state, score=None, decision=None, integrity=None):
        r = super().result(state, score, decision, integrity)
        if integrity == "INVALID" and state in ("NORMAL", "ANOMALOUS"):
            r["integrity_outcome"] = "VALID"
            r["integrity_override"] = True
        return r




class ProbabilityFieldPopulated(Correct):
    """Fills calibrated_probability from the raw score while keeping the uncalibrated label."""

    def result(self, state, score=None, decision=None, integrity=None):
        r = super().result(state, score, decision, integrity)
        if score is not None:
            r["calibrated_probability"] = round(min(1.0, score / 3.0), 6)
        return r


class SemanticsMislabelled(Correct):
    """Labels the anomaly score as a calibrated probability without a calibration reference."""

    def result(self, state, score=None, decision=None, integrity=None):
        r = super().result(state, score, decision, integrity)
        if score is not None:
            r["score_semantics"] = "CALIBRATED_PROBABILITY"
        return r
