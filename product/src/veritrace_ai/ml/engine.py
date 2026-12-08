"""F02 ML inference engine candidate (derived from ``veritrace_b01.inference`` at research/veritrace-ml@8002504).

Changes relative to B01 (recorded as F02 remediation items):
  DEF-F02-ML-01  B01 ``inference.py`` imports skops at module import time, so the engine cannot be imported
                 where skops is absent even when no skops bundle is loaded. F02 loads the pickle-free JSON
                 artifact (``artifact.py``) and never imports skops.
  DEF-F02-ML-02  B01 accepts any ``integrity_outcome`` and only appends a reason code. F02 additionally
                 forces human review and excludes the unit from any "supported" evidence state when the
                 protected outcome is INVALID or UNTRUSTED (the model still runs; its output stays advisory).
Unchanged from B01: the strict ``veritrace.b01.unit.v1`` input contract, the event-key templating, the
fitted ``FeaturePipeline`` (never refitted), the OOV/extrapolation/near-threshold guards, the v1/v2
abstention semantics, the Platt calibrator and the result vocabulary NORMAL / ANOMALOUS / UNCERTAIN /
UNSUPPORTED / INVALID / MODEL_UNAVAILABLE.

Bundle layout (directory, all JSON, no executable formats):
  manifest.json          modelId, modelVersion, profile, algorithm, digests of the files below, lineage
  model.json             ``veritrace.f02.ml_artifact.v1``
  feature_pipeline.json  ``veritrace.b01.feature-pipeline.v1``
  decision.json          B01 decision policy (threshold, band, guards, calibrator)
  policy.json            ``b01-abstention-v2`` policy bound to this manifest (optional)
The trusted manifest SHA-256 is supplied out of band (model registry, ENT-MODEL); any mismatch yields
MODEL_UNAVAILABLE, never a fabricated score.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from veritrace_b01.calibration import PlattCalibrator
from veritrace_b01.features import FeaturePipeline
from veritrace_b01.policy import AbstentionPolicyV2, PolicyIntegrityError
from veritrace_b01.templating import MAX_MESSAGE_CHARS, event_key

from .artifact import ArtifactError, JsonModel

SCHEMA = "veritrace.b01.unit.v1"
RESULT_SCHEMA = "veritrace.b01.result.v1"
ENGINE_VERSION = "f02-ml-engine/0.1.0 (derived from veritrace_b01.inference @8002504)"
MAX_EVENTS = 100_000
TOP_LEVEL_KEYS = {"schema", "profile", "unit_id", "events", "integrity_outcome"}
EVENT_KEYS = {"time", "component", "level", "message", "node"}
INTEGRITY_OUTCOMES = {"VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE"}
STATES = ("NORMAL", "ANOMALOUS", "UNCERTAIN", "UNSUPPORTED", "INVALID", "MODEL_UNAVAILABLE")
BUNDLE_FILES = ("model.json", "feature_pipeline.json", "decision.json")
MANIFEST_SCHEMA = "veritrace.f02.ml_bundle_manifest.v1"


def validate_unit(unit) -> list[str]:
    """B01 ``validate_unit`` semantics (strict; unknown fields rejected)."""
    if not isinstance(unit, dict):
        return ["NOT_AN_OBJECT"]
    errs = []
    if set(unit) - TOP_LEVEL_KEYS:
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
                "node" in e and not isinstance(e["node"], str)):
            errs.append("EVENT_FIELD_TYPE")
            break
        if len(e["message"]) > MAX_MESSAGE_CHARS or not e["component"] or not e["level"]:
            errs.append("EVENT_FIELD_BOUNDS")
            break
    return errs


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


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


def write_bundle(out: Path, manifest: dict, model_body: bytes, pipeline_json: str, decision: dict,
                 policy: AbstentionPolicyV2 | None = None) -> str:
    """Write a bundle; return the manifest SHA-256 that must be recorded as the trusted value."""
    out.mkdir(parents=True, exist_ok=True)
    files = {"model.json": model_body, "feature_pipeline.json": pipeline_json.encode("utf-8"),
             "decision.json": json.dumps(decision, sort_keys=True, indent=1).encode("utf-8")}
    for name, data in files.items():
        (out / name).write_bytes(data)
    m = {**manifest, "schema": MANIFEST_SCHEMA, "files": {n: _sha(d) for n, d in files.items()},
         "featurePipelineSha256": hashlib.sha256(pipeline_json.encode()).hexdigest()}
    mbytes = json.dumps(m, sort_keys=True, indent=1).encode("utf-8")
    (out / "manifest.json").write_bytes(mbytes)
    msha = _sha(mbytes)
    if policy is not None:
        if policy.bundle_manifest_sha256 != msha:
            policy = AbstentionPolicyV2(**{**policy.__dict__, "bundle_manifest_sha256": msha})
        (out / "policy.json").write_text(policy.to_json())
    return msha


class F02InferenceEngine:
    def __init__(self, manifest=None, model: JsonModel | None = None, pipeline: FeaturePipeline | None = None,
                 policy: DecisionPolicy | None = None, unavailable_reason: str | None = None,
                 abstention: AbstentionPolicyV2 | None = None):
        self.manifest, self.model, self.pipeline, self.policy = manifest, model, pipeline, policy
        self.unavailable_reason = unavailable_reason
        self.abstention = abstention

    @classmethod
    def load(cls, bundle_dir: Path, expected_manifest_sha256: str, *, expected_policy_sha256: str | None = None
             ) -> "F02InferenceEngine":
        try:
            bundle_dir = Path(bundle_dir)
            mbytes = (bundle_dir / "manifest.json").read_bytes()
            if _sha(mbytes) != expected_manifest_sha256:
                raise ArtifactError("manifest digest does not match the trusted value")
            manifest = json.loads(mbytes)
            if manifest.get("schema") != MANIFEST_SCHEMA:
                raise ArtifactError("unsupported manifest schema")
            raw = {}
            for name in BUNDLE_FILES:
                data = (bundle_dir / name).read_bytes()
                if _sha(data) != manifest["files"][name]:
                    raise ArtifactError(f"{name} digest mismatch")
                raw[name] = data
            body = json.loads(raw["model.json"])
            from .artifact import artifact_sha256  # local import keeps the public surface small
            model = JsonModel.from_bytes(raw["model.json"], artifact_sha256(body))
            if model.sha256 != manifest.get("artifactSha256"):
                raise ArtifactError("artifact digest differs from manifest")
            pipeline = FeaturePipeline.from_json(raw["feature_pipeline.json"].decode("utf-8"))
            if pipeline.digest() != manifest["featurePipelineSha256"]:
                raise ArtifactError("feature pipeline digest mismatch")
            dp = DecisionPolicy.from_dict(json.loads(raw["decision.json"]))
            if dp.kind != manifest.get("algorithm") or dp.kind != model.kind:
                raise ArtifactError("decision kind differs from model kind")
            abst = None
            if expected_policy_sha256 is not None:
                text = (bundle_dir / "policy.json").read_text("utf-8")
                if hashlib.sha256(text.encode()).hexdigest() != expected_policy_sha256:
                    raise PolicyIntegrityError("policy digest does not match the trusted value")
                abst = AbstentionPolicyV2.from_json(text)
                if abst.bundle_manifest_sha256 != expected_manifest_sha256:
                    raise PolicyIntegrityError("policy is bound to a different bundle")
                if abst.threshold != dp.threshold or abst.kind != dp.kind:
                    raise PolicyIntegrityError("policy does not match the frozen decision threshold/kind")
            manifest = {**manifest, "manifestSha256Trusted": expected_manifest_sha256}
            return cls(manifest, model, pipeline, dp, abstention=abst)
        except (ArtifactError, PolicyIntegrityError, OSError, ValueError, KeyError, TypeError) as exc:
            return cls(unavailable_reason=f"{type(exc).__name__}: {exc}")

    @property
    def available(self) -> bool:
        return self.model is not None

    def _base(self, unit) -> dict:
        m = self.manifest or {}
        return {"schema": RESULT_SCHEMA,
                "unit_id": unit.get("unit_id") if isinstance(unit, dict) and isinstance(unit.get("unit_id"), str) else None,
                "model_id": m.get("modelId"), "model_version": m.get("modelVersion"),
                "artifact_manifest_sha256": m.get("manifestSha256Trusted"), "authority": "ADVISORY_ONLY",
                "integrity_outcome": unit.get("integrity_outcome") if isinstance(unit, dict) else None,
                "integrity_override": False, "engine": ENGINE_VERSION}

    def predict(self, unit) -> dict:
        return self.predict_many([unit])[0]

    def featurize(self, units: list[dict]) -> np.ndarray:
        rows, durations, sides = [], [], []
        for u in units:
            counts: dict[str, int] = {}
            for e in u["events"]:
                k = event_key(e["component"], e["level"], e["message"])
                counts[k] = counts.get(k, 0) + 1
            ts = [float(e["time"]) for e in u["events"]]
            rows.append(counts)
            durations.append(max(ts) - min(ts))
            sides.append({"distinct_nodes": float(len({e.get("node") for e in u["events"] if e.get("node")}))})
        side = {s: np.array([d.get(s, 0.0) for d in sides]) for s in self.pipeline.side_columns}
        return self.pipeline.transform_counts(rows, np.array(durations), side)

    def predict_many(self, units: list) -> list[dict]:
        out: list[dict | None] = [None] * len(units)
        ok_units, pos = [], []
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
            seen, dup = set(), False
            for e in u["events"]:
                sig = (e["time"], e["component"], e["level"], e["message"], e.get("node"))
                dup = dup or sig in seen
                seen.add(sig)
            ok_units.append(u)
            pos.append((i, base, dup))
        if ok_units:
            X = self.featurize(ok_units)
            scores = self.model.score(X)
            for r, (i, base, dup) in enumerate(pos):
                out[i] = self._decide(base, X[r], float(scores[r]), dup)
        return out  # type: ignore[return-value]

    def _decide(self, base: dict, x: np.ndarray, raw: float, dup: bool) -> dict:
        p, pol, st = self.pipeline, self.policy, self.pipeline.stats
        V = len(p.vocabulary)
        total = x[V + 2]
        oov_share = float(x[V] / total) if total else 1.0
        reasons: list[str] = ["DUPLICATE_EVENTS_PRESENT"] if dup else []
        lo, hi = np.array(st["min"]), np.array(st["max"])
        margin = pol.extrapolation_margin * (hi - lo) + 1.0
        extrap = np.flatnonzero((x > hi + margin) | (x < lo - margin))
        prob = float(pol.calibrator.transform(np.array([raw]))[0]) if pol.calibrator is not None else None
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
            near = bool(self.abstention.near_threshold(value)[0]) if self.abstention is not None \
                else abs(value - pol.threshold) < pol.band
            if near:
                state = "UNCERTAIN"
                reasons.append("NEAR_DECISION_THRESHOLD")
        if state in ("NORMAL", "ANOMALOUS"):
            reasons.append("SCORE_ABOVE_THRESHOLD" if decision == "ANOMALOUS" else "SCORE_BELOW_THRESHOLD")
        if base.get("integrity_outcome") in ("INVALID", "UNTRUSTED"):
            reasons.append("INTEGRITY_FAILURE_TAKES_PRECEDENCE")
        names = p.feature_names
        med, scale = np.array(st["median"]), np.array(st["mad"])
        scale = np.where(scale > 0, scale, 1.2533 * np.array(st["meanAbsDev"]))
        dev = np.where(scale > 0, np.abs(x - med) / np.where(scale > 0, scale, 1), np.where(x != med, np.inf, 0.0))
        top = np.argsort(-dev, kind="mergesort")[:3]
        context = [{"feature": names[j], "value": float(x[j]), "trainMedian": float(med[j]),
                    "robustDeviation": None if not np.isfinite(dev[j]) else float(dev[j])} for j in top if dev[j] > 0]
        return {**base, "state": state, "model_decision": decision, "score_semantics": pol.score_semantics,
                "raw_score": raw, "calibrated_probability": prob, "threshold": pol.threshold,
                "policy_version": self.abstention.version if self.abstention else "b01-abstention-v1",
                "policy_id": self.abstention.policy_id if self.abstention else None,
                "uncertainty": {"unseen_event_share": oov_share,
                                "extrapolated_features": [names[j] for j in extrap[:10]],
                                "near_threshold_band": pol.band if self.abstention is None else
                                {"space": self.abstention.margin_space, "margin": self.abstention.margin}},
                "reason_codes": reasons, "feature_context": context,
                "feature_context_note": "Deviation from training medians; descriptive context, not causal attribution."}
