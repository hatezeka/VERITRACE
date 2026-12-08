"""Versioned abstention policy b01-abstention-v2 (correction of D-B01-01).

Root cause of D-B01-01 (policy b01-abstention-v1)
-------------------------------------------------
v1 declared a unit UNCERTAIN when |p - t| < b, with p a calibrated probability, t the decision threshold
and a fixed b = 0.10 in probability units. Because p is bounded to [0, 1]:
* ANOMALOUS requires p >= t + b, unreachable whenever t + b > 1 (HDFS LR t=0.966, RF t=0.965);
* NORMAL requires p < t - b, unreachable whenever t - b < 0 (BGL LR t=0.072).
The decision threshold and the uncertainty margin were conflated in a bounded, asymmetric domain.

v2
--
* The decision threshold t is unchanged (the frozen v1 value; the model weights are unchanged too).
* The uncertainty margin is measured in a domain where both decision regions are always non-empty:
  - calibrated classifiers: log-odds, UNCERTAIN iff |logit(p) - logit(t)| < delta (logit clipped at
    1e-6, so |logit| <= 13.8); for every delta < 13.8 - |logit(t)| both regions remain reachable;
  - Isolation Forest (unbounded-by-design anomaly score): raw score units, UNCERTAIN iff |s - t| < delta.
* delta is selected on the VALIDATION split only, by a preregistered rule:
  the largest delta on the grid whose margin-induced abstention is <= ABSTENTION_BUDGET for EACH class
  (so abstention cannot be concentrated on anomalies), and for which both decision regions are
  reachable. Ties never consult held-out data.
* Guards are unchanged: unsupported-profile and >50 % unseen event types -> UNSUPPORTED; any unseen
  event type or out-of-range feature -> UNCERTAIN; invalid input -> INVALID; missing/tampered bundle ->
  MODEL_UNAVAILABLE. An UNCERTAIN unit keeps its model_decision for transparency, but its state is never
  converted to NORMAL or ANOMALOUS. ML output never overrides an integrity outcome.
The policy is a separate JSON document with its own SHA-256 identity, bound to one bundle manifest.
It is a prototype policy, not a production threshold, and does not resolve PD-06.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from .calibration import logit

POLICY_SCHEMA = "veritrace.b01.abstention-policy.v2"
POLICY_VERSION = "b01-abstention-v2"
ABSTENTION_BUDGET = 0.05
LOGIT_GRID = (0.0, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 2.5, 3.0, 4.0)
SCORE_GRID_FRACTIONS = (0.0, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1)
LOGIT_LIMIT = float(logit(np.array([1.0]))[0])  # clip bound, ~13.8155


class PolicyIntegrityError(RuntimeError):
    pass


@dataclass
class AbstentionPolicyV2:
    model_id: str
    bundle_manifest_sha256: str
    kind: str
    threshold: float
    margin_space: str  # "logit" | "score"
    margin: float
    selection: dict = field(default_factory=dict)
    schema: str = POLICY_SCHEMA
    version: str = POLICY_VERSION

    def __post_init__(self):
        if self.margin_space not in ("logit", "score"):
            raise ValueError("margin_space must be 'logit' or 'score'")
        if not np.isfinite(self.margin) or self.margin < 0:
            raise ValueError("margin must be a finite non-negative number")
        if self.margin_space == "logit":
            if not 0.0 < self.threshold < 1.0:
                raise ValueError("a probability threshold must lie strictly inside (0, 1)")
            if self.margin >= LOGIT_LIMIT - abs(float(logit(np.array([self.threshold]))[0])):
                raise ValueError("margin would make a decision region unreachable")

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, indent=1)

    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @property
    def policy_id(self) -> str:
        return f"{self.model_id}:{self.version}:{self.sha256()[:12]}"

    def near_threshold(self, value) -> np.ndarray:
        v = np.atleast_1d(np.asarray(value, float))
        if self.margin_space == "logit":
            return np.abs(logit(v) - float(logit(np.array([self.threshold]))[0])) < self.margin
        return np.abs(v - self.threshold) < self.margin

    @classmethod
    def from_json(cls, text: str) -> "AbstentionPolicyV2":
        d = json.loads(text)
        if d.get("schema") != POLICY_SCHEMA or d.get("version") != POLICY_VERSION:
            raise PolicyIntegrityError("unsupported abstention policy schema/version")
        return cls(**d)


def save_policy(policy: AbstentionPolicyV2, path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(policy.to_json())
    return policy.sha256()


def load_policy(path: Path, expected_sha256: str, bundle_manifest_sha256: str) -> AbstentionPolicyV2:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise PolicyIntegrityError("policy digest does not match the trusted value")
    p = AbstentionPolicyV2.from_json(raw.decode())
    if p.bundle_manifest_sha256 != bundle_manifest_sha256:
        raise PolicyIntegrityError("policy is bound to a different model bundle")
    return p


def v1_regions_reachable(threshold: float, band: float, probability: bool) -> dict:
    """Analytic reachability of the decided states under the v1 absolute band."""
    if not probability:
        return {"ANOMALOUS": True, "NORMAL": True}
    return {"ANOMALOUS": threshold + band <= 1.0, "NORMAL": threshold - band >= 0.0}


def select_margin(values: np.ndarray, y: np.ndarray, guard_decidable: np.ndarray, threshold: float,
                  margin_space: str, grid: tuple[float, ...], budget: float = ABSTENTION_BUDGET) -> tuple[float, list[dict]]:
    """Preregistered validation-only selection: the largest margin whose margin-induced abstention is
    within ``budget`` for each class (computed over all units of that class), with both regions
    reachable. ``guard_decidable`` marks units not already abstained/unsupported by input guards."""
    y = np.asarray(y).astype(int)
    tval = float(logit(np.array([threshold]))[0]) if margin_space == "logit" else threshold
    g = logit(values) if margin_space == "logit" else np.asarray(values, float)
    rows, best = [], 0.0
    for m in grid:
        near = (np.abs(g - tval) < m) & guard_decidable
        ab1 = float(near[y == 1].mean()) if (y == 1).any() else 0.0
        ab0 = float(near[y == 0].mean()) if (y == 0).any() else 0.0
        reachable = (margin_space != "logit") or (m < LOGIT_LIMIT - abs(tval))
        ok = reachable and ab1 <= budget and ab0 <= budget
        rows.append({"margin": m, "marginAbstentionAnomaly": ab1, "marginAbstentionNormal": ab0,
                     "reachable": bool(reachable), "withinBudget": bool(ok)})
        if ok:
            best = max(best, m)
    return best, rows
