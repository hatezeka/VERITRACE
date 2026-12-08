"""Post-hoc probability calibration fitted on the dedicated calibration split only.

Platt scaling on the logit of the classifier probability: p' = sigma(a * logit(clip(p)) + b).
Parameters are two floats, serialized as JSON. Anomaly scores (Isolation Forest, robust MAD) are not
calibrated into probabilities in B01: they keep the declared semantics "uncalibrated anomaly score".
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.linear_model import LogisticRegression

EPS = 1e-6


def logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(np.asarray(p, float), EPS, 1 - EPS)
    return np.log(p / (1 - p))


@dataclass
class PlattCalibrator:
    a: float = 1.0
    b: float = 0.0
    fitted_on: str = ""
    n: int = 0

    def fit(self, prob: np.ndarray, y: np.ndarray, split_name: str) -> "PlattCalibrator":
        if split_name != "calibration":
            raise ValueError("calibration may only be fitted on the calibration split")
        y = np.asarray(y).astype(int)
        if y.min() == y.max():
            raise ValueError("calibration split needs both classes")
        lr = LogisticRegression(C=1e6, max_iter=1000)
        lr.fit(logit(prob).reshape(-1, 1), y)
        self.a, self.b = float(lr.coef_[0, 0]), float(lr.intercept_[0])
        self.fitted_on, self.n = split_name, int(y.size)
        return self

    def transform(self, prob: np.ndarray) -> np.ndarray:
        z = self.a * logit(prob) + self.b
        return 1.0 / (1.0 + np.exp(-z))

    def to_dict(self) -> dict:
        return {"method": "platt-logit", "a": self.a, "b": self.b, "fittedOn": self.fitted_on, "n": self.n}

    @classmethod
    def from_dict(cls, d: dict) -> "PlattCalibrator":
        if d.get("method") != "platt-logit":
            raise ValueError("unsupported calibrator")
        return cls(float(d["a"]), float(d["b"]), d.get("fittedOn", ""), int(d.get("n", 0)))
