"""Standalone offline inference engine (research reference, not a production API).

Input contract ``veritrace.b01.unit.v1`` (prototype only; not a VERITRACE production schema):
  {"schema": "veritrace.b01.unit.v1", "profile": "<HDFS_v1|BGL>", "unit_id": "<optional, echoed>",
   "events": [{"time": <unix seconds>, "component": str, "level": str, "message": str, "node": str?}],
   "integrity_outcome": <optional Package C outcome: VALID|INVALID|UNTRUSTED|MISSING|UNAVAILABLE|
                          INDETERMINATE|NOT_APPLICABLE>}

Output states: NORMAL, ANOMALOUS, UNCERTAIN, UNSUPPORTED, INVALID, MODEL_UNAVAILABLE.

The engine applies the exact fitted FeaturePipeline from the verified bundle, never retrains, and
declares score semantics. Model output is advisory: it is never a cryptographic, authenticity,
completeness, CTI-reliability or risk determination, and it never changes an integrity outcome.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from .artifacts import ArtifactIntegrityError, load_verified
from .calibration import PlattCalibrator
from .features import FIXED, FeaturePipeline
from .models import model_score
from .policy import AbstentionPolicyV2, PolicyIntegrityError, load_policy
from .templating import MAX_MESSAGE_CHARS, event_key

SCHEMA = "veritrace.b01.unit.v1"
MAX_EVENTS = 100_000
TOP_LEVEL_KEYS = {"schema", "profile", "unit_id", "events", "integrity_outcome"}
EVENT_KEYS = {"time", "component", "level", "message", "node"}
INTEGRITY_OUTCOMES = {"VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE"}
STATES = ("NORMAL", "ANOMALOUS", "UNCERTAIN", "UNSUPPORTED", "INVALID", "MODEL_UNAVAILABLE")


def validate_unit(unit) -> list[str]:
    """Return a list of INVALID reason codes (empty when the input is well formed)."""
    if not isinstance(unit, dict):
        return ["NOT_AN_OBJECT"]
    errs = []
    extra = set(unit) - TOP_LEVEL_KEYS
    if extra:
        errs.append("UNKNOWN_FIELDS")
    if unit.get("schema") != SCHEMA:
        errs.append("SCHEMA_MISMATCH")
    if not isinstance(unit.get("profile"), str):
        errs.append("PROFILE_MISSING")
    if "unit_id" in unit and not isinstance(unit["unit_id"], str):
        errs.append("UNIT_ID_TYPE")
    io = unit.get("integrity_outcome")
    if io is not None and io not in INTEGRITY_OUTCOMES:
        errs.append("INTEGRITY_OUTCOME_UNKNOWN")
    ev = unit.get("events")
    if not isinstance(ev, list):
        return errs + ["EVENTS_NOT_LIST"]
    if not ev:
        errs.append("EVENTS_EMPTY")
    if len(ev) > MAX_EVENTS:
        return errs + ["TOO_MANY_EVENTS"]
    for e in ev:
        if not isinstance(e, dict):
            errs.append("EVENT_NOT_OBJECT")
            break
        if set(e) - EVENT_KEYS or not {"time", "component", "level", "message"} <= set(e):
            errs.append("EVENT_FIELDS")
            break
        t = e["time"]
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or t < 0:
            errs.append("EVENT_TIME_INVALID")
            break
        if not all(isinstance(e[k], str) for k in ("component", "level", "message")) or (
            "node" in e and not isinstance(e["node"], str)
        ):
            errs.append("EVENT_FIELD_TYPE")
            break
        if len(e["message"]) > MAX_MESSAGE_CHARS or not e["component"] or not e["level"]:
            errs.append("EVENT_FIELD_BOUNDS")
            break
    return errs


@dataclass
class DecisionPolicy:
    kind: str
    threshold: float
    band: float
    max_oov_share: float
    oov_uncertain_share: float
    extrapolation_margin: float
    score_semantics: str
    calibrator: PlattCalibrator | None

    @classmethod
    def from_dict(cls, d: dict) -> "DecisionPolicy":
        cal = PlattCalibrator.from_dict(d["calibrator"]) if d.get("calibrator") else None
        return cls(d["kind"], float(d["threshold"]), float(d["band"]), float(d["maxOovShare"]),
                   float(d["oovUncertainShare"]), float(d["extrapolationMargin"]), d["scoreSemantics"], cal)


class InferenceEngine:
    def __init__(self, manifest=None, model=None, pipeline=None, policy=None, unavailable_reason=None,
                 abstention: AbstentionPolicyV2 | None = None):
        self.manifest, self.model, self.pipeline, self.policy = manifest, model, pipeline, policy
        self.unavailable_reason = unavailable_reason
        self.abstention = abstention  # None -> original frozen policy b01-abstention-v1 (bundle decision.json)

    @classmethod
    def load(cls, bundle_dir: Path, expected_manifest_sha256: str, policy_path: Path | None = None,
             expected_policy_sha256: str | None = None) -> "InferenceEngine":
        """Load a verified bundle. Without ``policy_path`` the original frozen v1 abstention policy is
        used unchanged. With it, a b01-abstention-v2 policy is loaded only if its SHA-256 matches the
        trusted value, it is bound to this bundle's manifest, and it keeps the frozen threshold."""
        try:
            manifest, model, fp_json, decision = load_verified(Path(bundle_dir), expected_manifest_sha256)
            pipeline = FeaturePipeline.from_json(fp_json)
            if pipeline.digest() != manifest["featurePipelineSha256"]:
                raise ArtifactIntegrityError("feature pipeline digest mismatch")
            dp = DecisionPolicy.from_dict(decision)
            abst = None
            if policy_path is not None:
                if expected_policy_sha256 is None:
                    raise PolicyIntegrityError("a trusted policy digest is required")
                abst = load_policy(Path(policy_path), expected_policy_sha256, expected_manifest_sha256)
                if abst.threshold != dp.threshold or abst.kind != dp.kind:
                    raise PolicyIntegrityError("policy does not match the frozen decision threshold/kind")
            manifest = {**manifest, "manifestSha256Trusted": expected_manifest_sha256}
            return cls(manifest, model, pipeline, dp, abstention=abst)
        except (ArtifactIntegrityError, PolicyIntegrityError, OSError, ValueError, KeyError, TypeError) as exc:
            return cls(unavailable_reason=f"{type(exc).__name__}: {exc}")

    @property
    def available(self) -> bool:
        return self.model is not None

    def _base(self, unit) -> dict:
        m = self.manifest or {}
        return {
            "schema": "veritrace.b01.result.v1",
            "unit_id": unit.get("unit_id") if isinstance(unit, dict) and isinstance(unit.get("unit_id"), str) else None,
            "model_id": m.get("modelId"),
            "model_version": m.get("modelVersion"),
            "artifact_manifest_sha256": m.get("manifestSha256Trusted"),
            "authority": "ADVISORY_ONLY",
            "integrity_outcome": unit.get("integrity_outcome") if isinstance(unit, dict) else None,
            "integrity_override": False,
        }

    def predict(self, unit) -> dict:
        return self.predict_many([unit])[0]

    def predict_many(self, units: list) -> list[dict]:
        out: list[dict | None] = [None] * len(units)
        rows, durations, sides, pos = [], [], [], []
        for i, u in enumerate(units):
            base = self._base(u)
            if not self.available:
                out[i] = {**base, "state": "MODEL_UNAVAILABLE", "reason_codes": ["MODEL_UNAVAILABLE"],
                          "detail": self.unavailable_reason}
                continue
            errs = validate_unit(u)
            if errs:
                out[i] = {**base, "state": "INVALID", "reason_codes": errs}
                continue
            if u["profile"] != self.manifest["profile"]:
                out[i] = {**base, "state": "UNSUPPORTED", "reason_codes": ["PROFILE_NOT_SUPPORTED_BY_MODEL"]}
                continue
            counts: dict[str, int] = {}
            seen, dup = set(), False
            for e in u["events"]:
                k = event_key(e["component"], e["level"], e["message"])
                counts[k] = counts.get(k, 0) + 1
                sig = (e["time"], e["component"], e["level"], e["message"], e.get("node"))
                dup = dup or sig in seen
                seen.add(sig)
            ts = [float(e["time"]) for e in u["events"]]
            rows.append(counts)
            durations.append(max(ts) - min(ts))
            sides.append({"distinct_nodes": float(len({e.get("node") for e in u["events"] if e.get("node")}))})
            pos.append((i, base, dup))
        if rows:
            side = {s: np.array([d.get(s, 0.0) for d in sides]) for s in self.pipeline.side_columns}
            X = self.pipeline.transform_counts(rows, np.array(durations), side)
            scores = model_score(self.policy.kind, self.model, X)
            for r, (i, base, dup) in enumerate(pos):
                out[i] = self._decide(base, X[r], float(scores[r]), dup)
        return out  # type: ignore[return-value]

    def _decide(self, base: dict, x: np.ndarray, raw: float, dup: bool) -> dict:
        p, pol, st = self.pipeline, self.policy, self.pipeline.stats
        V = len(p.vocabulary)
        total = x[V + 2]
        oov_share = float(x[V] / total) if total else 1.0
        reasons: list[str] = []
        if dup:
            reasons.append("DUPLICATE_EVENTS_PRESENT")
        lo, hi = np.array(st["min"]), np.array(st["max"])
        rng = hi - lo
        margin = pol.extrapolation_margin * rng + 1.0
        extrap = np.flatnonzero((x > hi + margin) | (x < lo - margin))
        prob = None
        if pol.calibrator is not None:
            prob = float(pol.calibrator.transform(np.array([raw]))[0])
        value = prob if prob is not None else raw
        decision = "ANOMALOUS" if value >= pol.threshold else "NORMAL"
        state = decision
        if oov_share > pol.max_oov_share:
            state, reasons = "UNSUPPORTED", reasons + ["UNSEEN_EVENT_TYPES_DOMINANT"]
        else:
            if oov_share > pol.oov_uncertain_share:
                state = "UNCERTAIN"
                reasons.append("UNSEEN_EVENT_TYPES")
            if extrap.size:
                state = "UNCERTAIN"
                reasons.append("OUTSIDE_TRAINING_RANGE")
            if self.abstention is not None:
                near = bool(self.abstention.near_threshold(value)[0])
            else:  # original v1 rule, preserved for reproducibility of the frozen evidence (D-B01-01)
                near = abs(value - pol.threshold) < pol.band
            if near:
                state = "UNCERTAIN"
                reasons.append("NEAR_DECISION_THRESHOLD")
        if state in ("NORMAL", "ANOMALOUS"):
            reasons.append("SCORE_ABOVE_THRESHOLD" if decision == "ANOMALOUS" else "SCORE_BELOW_THRESHOLD")
        if base.get("integrity_outcome") == "INVALID":
            reasons.append("INTEGRITY_FAILURE_TAKES_PRECEDENCE")
        names = p.feature_names
        med, scale = np.array(st["median"]), np.array(st["mad"])
        alt = 1.2533 * np.array(st["meanAbsDev"])
        scale = np.where(scale > 0, scale, alt)
        dev = np.where(scale > 0, np.abs(x - med) / np.where(scale > 0, scale, 1), np.where(x != med, np.inf, 0.0))
        top = np.argsort(-dev, kind="mergesort")[:3]
        context = [{"feature": names[j], "value": float(x[j]), "trainMedian": float(med[j]),
                    "robustDeviation": None if not np.isfinite(dev[j]) else float(dev[j])} for j in top if dev[j] > 0]
        return {
            **base,
            "state": state,
            "model_decision": decision,
            "score_semantics": pol.score_semantics,
            "raw_score": raw,
            "calibrated_probability": prob,
            "threshold": pol.threshold,
            "policy_version": self.abstention.version if self.abstention else "b01-abstention-v1",
            "policy_id": self.abstention.policy_id if self.abstention else None,
            "uncertainty": {"unseen_event_share": oov_share, "extrapolated_features": [names[j] for j in extrap[:10]],
                            "near_threshold_band": pol.band if self.abstention is None else
                            {"space": self.abstention.margin_space, "margin": self.abstention.margin}},
            "reason_codes": reasons,
            "feature_context": context,
            "feature_context_note": "Deviation from training medians; descriptive context, not causal attribution.",
        }


def unit_from_lines(profile: str, events: list[dict], unit_id: str | None = None, integrity_outcome: str | None = None) -> dict:
    u = {"schema": SCHEMA, "profile": profile, "events": events}
    if unit_id is not None:
        u["unit_id"] = unit_id
    if integrity_outcome is not None:
        u["integrity_outcome"] = integrity_outcome
    return u


__all__ = ["InferenceEngine", "validate_unit", "unit_from_lines", "STATES", "FIXED"]
