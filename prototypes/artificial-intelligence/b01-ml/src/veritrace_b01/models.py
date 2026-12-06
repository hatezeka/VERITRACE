"""Model definitions: two non-learning baselines and three trainable model families.

Task framing (models are NOT forced into one task):
* PRIOR (non-learning, label-free at inference): constant training prevalence. Ranking metrics equal
  chance; it quantifies what any model must beat.
* ROBUST_MAD (non-learning rule): score = max_j |x_j - median_j| / scale_j over training-unlabelled
  medians (MAD*1.4826, zero-MAD policy below). Predeclared decision rule: score >= 3.5. No labels used.
* ISOLATION_FOREST (unsupervised novelty): fitted on unlabelled training units; score = -score_samples.
  The score is an uncalibrated anomaly score, not a probability.
* LOGISTIC_REGRESSION (supervised binary classifier): log1p -> StandardScaler -> L2 logistic regression.
* RANDOM_FOREST (supervised binary classifier): bootstrap randomized trees on log1p features.

Zero-MAD policy: if MAD_j = 0, use 1.2533 * mean absolute deviation; if that is 0 as well, deviations
from the median score ZERO_SCALE_SCORE (a fixed large value) and equality scores 0.
Selections here are experimental and do not resolve PD-06.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from itertools import product

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

SEED = 20261206
MAD_RULE_THRESHOLD = 3.5
ZERO_SCALE_SCORE = 1.0e3
N_JOBS = 3  # conservative: 4 vCPUs available


class PriorBaseline:
    kind = "PRIOR"
    task = "non-learning constant"

    def fit(self, X, y):
        self.prevalence_ = float(np.mean(y))
        return self

    def score(self, X):
        return np.full(X.shape[0], self.prevalence_)


class RobustMadBaseline:
    kind = "ROBUST_MAD"
    task = "non-learning robust deviation rule"

    def fit_from_stats(self, median, mad, mean_abs_dev, columns=None):
        self.median_ = np.asarray(median, float)
        scale = np.asarray(mad, float).copy()
        alt = 1.2533 * np.asarray(mean_abs_dev, float)
        scale[scale == 0] = alt[scale == 0]
        self.scale_ = scale
        self.columns_ = np.arange(self.median_.size) if columns is None else np.asarray(columns)
        return self

    def per_feature(self, X):
        X = np.asarray(X, float)[:, self.columns_]
        med, sc = self.median_[self.columns_], self.scale_[self.columns_]
        dev = np.abs(X - med)
        z = np.where(sc > 0, dev / np.where(sc > 0, sc, 1), np.where(dev > 0, ZERO_SCALE_SCORE, 0.0))
        return z

    def score(self, X):
        return self.per_feature(X).max(axis=1)


def _log1p():
    return FunctionTransformer(np.log1p, validate=False, feature_names_out="one-to-one")


def build(kind: str, params: dict):
    if kind == "ISOLATION_FOREST":
        return Pipeline([("log", _log1p()), ("model", IsolationForest(random_state=SEED, n_jobs=N_JOBS, **params))])
    if kind == "LOGISTIC_REGRESSION":
        return Pipeline([("log", _log1p()), ("scale", StandardScaler()),
                         ("model", LogisticRegression(max_iter=3000, random_state=SEED, **params))])
    if kind == "RANDOM_FOREST":
        return Pipeline([("log", _log1p()), ("model", RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **params))])
    raise ValueError(kind)


def model_score(kind: str, model, X):
    if kind == "ISOLATION_FOREST":
        return -model.score_samples(X)
    return model.predict_proba(X)[:, 1]


SEARCH_SPACE = {
    "ISOLATION_FOREST": {"n_estimators": [100, 300], "max_samples": [256, 2048], "max_features": [1.0, 0.5]},
    "LOGISTIC_REGRESSION": {"C": [0.01, 0.1, 1.0, 10.0], "class_weight": [None, "balanced"]},
    "RANDOM_FOREST": {"n_estimators": [200], "max_depth": [None, 12], "min_samples_leaf": [1, 5],
                      "class_weight": [None, "balanced_subsample"]},
}


def grid(kind: str) -> list[dict]:
    sp = SEARCH_SPACE[kind]
    return [dict(zip(sp, v)) for v in product(*sp.values())]


@dataclass
class ResourceSample:
    wall_s: float = 0.0
    cpu_s: float = 0.0
    peak_rss_mib: float = 0.0
    start_rss_mib: float = 0.0
    samples: list = field(default_factory=list)

    @property
    def cpu_utilization(self) -> float:
        return self.cpu_s / self.wall_s if self.wall_s else 0.0


def _rss_mib() -> float:
    try:
        with open("/proc/self/statm") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20
    except OSError:  # pragma: no cover - non-Linux
        return 0.0


class ResourceMonitor:
    """Polls process RSS every 20 ms and measures wall and process CPU time (all threads)."""

    def __enter__(self):
        self.r = ResourceSample(start_rss_mib=_rss_mib())
        self.r.peak_rss_mib = self.r.start_rss_mib
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._poll, daemon=True)
        self._w0, self._c0 = time.perf_counter(), time.process_time()
        self._t.start()
        return self.r

    def _poll(self):
        while not self._stop.wait(0.02):
            self.r.peak_rss_mib = max(self.r.peak_rss_mib, _rss_mib())

    def __exit__(self, *exc):
        self.r.wall_s = time.perf_counter() - self._w0
        self.r.cpu_s = time.process_time() - self._c0
        self._stop.set()
        self._t.join()
        self.r.peak_rss_mib = max(self.r.peak_rss_mib, _rss_mib())
        return False
