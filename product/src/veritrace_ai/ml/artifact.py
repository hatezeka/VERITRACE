"""Pickle-free, hash-verified JSON model artifacts for the B01 model families (F02 remediation).

Why: B01 bundles use skops (``model.skops``). skops is not installed in the product environment
(DEV-F02-01) and the product's dependency policy forbids executable deserialisation (pickle/joblib).
This module exports a *fitted* B01 pipeline (``veritrace_b01.models.build``) into a declarative JSON
artifact that contains only numbers and strings, and evaluates it with NumPy. Loading never executes
code from the artifact.

Supported pipelines (exactly those B01 builds):
  ISOLATION_FOREST     log1p -> IsolationForest              score = -score_samples(X)   (anomaly score)
  LOGISTIC_REGRESSION  log1p -> StandardScaler -> LogReg     score = predict_proba(X)[:,1] (uncalibrated)
  RANDOM_FOREST        log1p -> RandomForestClassifier       score = predict_proba(X)[:,1] (uncalibrated)

Parity with scikit-learn is a qualification obligation, not an assumption: tests/f02 compares this
evaluator with the live scikit-learn estimator on generated inputs (differential test) and records
the maximum absolute difference. Tree inputs are cast to float32 before threshold comparison, as
scikit-learn trees do.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any

import numpy as np

ARTIFACT_SCHEMA = "veritrace.f02.ml_artifact.v1"
KINDS = ("ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST")
_EULER_GAMMA = 0.5772156649015329
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024


class ArtifactError(RuntimeError):
    """Artifact missing, malformed, oversized or failing its trusted digest."""


def _avg_path_length(n: np.ndarray) -> np.ndarray:
    """c(n): average path length of an unsuccessful BST search (Liu et al. 2008), as scikit-learn computes it."""
    n = np.asarray(n, dtype=np.float64)
    out = np.zeros_like(n)
    m1 = n <= 1
    m2 = n == 2
    m = ~(m1 | m2)
    out[m2] = 1.0
    out[m] = 2.0 * (np.log(n[m] - 1.0) + _EULER_GAMMA) - 2.0 * (n[m] - 1.0) / n[m]
    return out


def _tree_to_dict(tree) -> dict:
    t = tree.tree_
    return {"left": t.children_left.tolist(), "right": t.children_right.tolist(), "feature": t.feature.tolist(),
            "threshold": [float(x) for x in t.threshold], "nNodeSamples": t.n_node_samples.tolist()}


def _node_depths(left: np.ndarray, right: np.ndarray) -> np.ndarray:
    """Node depths with the root at depth 1, matching ``sklearn.tree._tree.Tree.compute_node_depths``
    (which IsolationForest uses). F02 differential testing found that a root-at-0 convention gives
    scores off by up to 0.046 on scikit-learn 1.9.1."""
    depth = np.ones(left.shape[0], dtype=np.float64)
    stack = [0]
    while stack:
        n = stack.pop()
        for c in (left[n], right[n]):
            if c != -1:
                depth[c] = depth[n] + 1.0
                stack.append(c)
    return depth


def export_pipeline(kind: str, pipeline) -> dict:
    """Convert a fitted B01 sklearn Pipeline into the declarative artifact body (no digest yet)."""
    if kind not in KINDS:
        raise ArtifactError(f"unsupported kind {kind}")
    steps = dict(pipeline.named_steps)
    if "log" not in steps or "model" not in steps:
        raise ArtifactError("pipeline is not a B01 pipeline")
    est = steps["model"]
    body: dict[str, Any] = {"schema": ARTIFACT_SCHEMA, "kind": kind, "preprocess": ["log1p"],
                            "nFeaturesIn": int(est.n_features_in_)}
    if kind == "LOGISTIC_REGRESSION":
        sc = steps["scale"]
        body["preprocess"].append("standardize")
        body["scaler"] = {"mean": sc.mean_.tolist(), "scale": sc.scale_.tolist()}
        if list(est.classes_) != [0, 1]:
            raise ArtifactError("binary classes [0, 1] expected")
        body["linear"] = {"coef": est.coef_[0].tolist(), "intercept": float(est.intercept_[0])}
    elif kind == "RANDOM_FOREST":
        if list(est.classes_) != [0, 1]:
            raise ArtifactError("binary classes [0, 1] expected")
        trees = []
        for e in est.estimators_:
            d = _tree_to_dict(e)
            val = e.tree_.value[:, 0, :].astype(np.float64)
            tot = val.sum(axis=1, keepdims=True)
            d["proba1"] = (val[:, 1:2] / np.where(tot == 0, 1.0, tot))[:, 0].tolist()
            trees.append(d)
        body["forest"] = {"trees": trees}
    else:  # ISOLATION_FOREST
        trees = []
        for e, feats in zip(est.estimators_, est.estimators_features_):
            d = _tree_to_dict(e)
            d["features"] = [int(f) for f in feats]
            trees.append(d)
        body["iforest"] = {"trees": trees, "maxSamples": int(est.max_samples_)}
    return body


def canonical_bytes(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def artifact_sha256(body: dict) -> str:
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


@dataclass(frozen=True)
class JsonModel:
    kind: str
    body: dict
    sha256: str

    @classmethod
    def from_bytes(cls, data: bytes, expected_sha256: str) -> "JsonModel":
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_ARTIFACT_BYTES:
            raise ArtifactError("artifact missing or too large")
        try:
            body = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ArtifactError(f"artifact is not JSON: {exc}") from None
        if not isinstance(body, dict) or body.get("schema") != ARTIFACT_SCHEMA or body.get("kind") not in KINDS:
            raise ArtifactError("unsupported artifact schema or kind")
        digest = artifact_sha256(body)
        if not isinstance(expected_sha256, str) or digest != expected_sha256:
            raise ArtifactError("artifact digest does not match the trusted value")
        m = cls(body["kind"], body, digest)
        m._check_shapes()
        return m

    def _check_shapes(self) -> None:
        n = self.body.get("nFeaturesIn")
        if not isinstance(n, int) or n <= 0:
            raise ArtifactError("nFeaturesIn invalid")
        try:
            if self.kind == "LOGISTIC_REGRESSION":
                ok = len(self.body["scaler"]["mean"]) == len(self.body["scaler"]["scale"]) == \
                    len(self.body["linear"]["coef"]) == n
            else:
                trees = self.body["forest" if self.kind == "RANDOM_FOREST" else "iforest"]["trees"]
                ok = bool(trees)
                for t in trees:
                    k = len(t["left"])
                    ok = ok and len(t["right"]) == len(t["feature"]) == len(t["threshold"]) == \
                        len(t["nNodeSamples"]) == k > 0
                    feats = t.get("features", list(range(n)))
                    ok = ok and all(f < len(feats) for f in t["feature"] if f >= 0)
                    ok = ok and all(-1 <= c < k for c in t["left"] + t["right"])
        except (KeyError, TypeError):
            ok = False
        if not ok:
            raise ArtifactError("artifact arrays are inconsistent")

    # ------------------------------------------------------------------ scoring
    @staticmethod
    def _apply(tree: dict, X32: np.ndarray) -> np.ndarray:
        left, right = np.asarray(tree["left"]), np.asarray(tree["right"])
        feat, thr = np.asarray(tree["feature"]), np.asarray(tree["threshold"], dtype=np.float64)
        node = np.zeros(X32.shape[0], dtype=np.int64)
        active = left[node] != -1
        rows = np.arange(X32.shape[0])
        while active.any():
            idx = rows[active]
            nd = node[idx]
            go_left = X32[idx, feat[nd]].astype(np.float64) <= thr[nd]
            node[idx] = np.where(go_left, left[nd], right[nd])
            active = left[node] != -1
        return node

    def score(self, X: np.ndarray) -> np.ndarray:
        """B01 ``model_score`` semantics: anomaly score for IF, P(class=1) (uncalibrated) for classifiers."""
        X = np.asarray(X, dtype=np.float64)
        if X.ndim != 2 or X.shape[1] != self.body["nFeaturesIn"]:
            raise ArtifactError("feature dimension mismatch")
        Z = np.log1p(X)
        if self.kind == "LOGISTIC_REGRESSION":
            sc = self.body["scaler"]
            Z = (Z - np.asarray(sc["mean"])) / np.asarray(sc["scale"])
            d = Z @ np.asarray(self.body["linear"]["coef"]) + self.body["linear"]["intercept"]
            return 1.0 / (1.0 + np.exp(-d))
        Z32 = Z.astype(np.float32)
        if self.kind == "RANDOM_FOREST":
            trees = self.body["forest"]["trees"]
            acc = np.zeros(X.shape[0], dtype=np.float64)
            for t in trees:
                acc += np.asarray(t["proba1"])[self._apply(t, Z32)]
            return acc / len(trees)
        trees = self.body["iforest"]["trees"]
        depths = np.zeros(X.shape[0], dtype=np.float64)
        for t in trees:
            leaves = self._apply(t, Z32[:, t["features"]])
            nd = _node_depths(np.asarray(t["left"]), np.asarray(t["right"]))
            depths += nd[leaves] + _avg_path_length(np.asarray(t["nNodeSamples"])[leaves]) - 1.0
        denom = len(trees) * float(_avg_path_length(np.array([self.body["iforest"]["maxSamples"]]))[0])
        scores = 2.0 ** (-(depths / denom)) if denom != 0 else np.ones_like(depths)
        return scores  # == -score_samples(X)


def finite(x: float) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
