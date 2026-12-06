"""Leakage diagnostics run on training data (and split-overlap checks)."""

from __future__ import annotations

import numpy as np

from .metrics import roc_auc

SINGLE_FEATURE_AUC_ALERT = 0.995


def single_feature_scan(X: np.ndarray, y: np.ndarray, names: list[str]) -> dict:
    """Flag features that alone (nearly) separate the classes on TRAINING data, and identifier-like
    features (a distinct value for almost every unit). Flags trigger review; they are not auto-removed,
    because log content that the dataset's labelling rules looked at can legitimately be predictive."""
    flagged, idlike = [], []
    for j, name in enumerate(names):
        col = X[:, j]
        auc = roc_auc(y, col)
        if auc is not None and max(auc, 1 - auc) >= SINGLE_FEATURE_AUC_ALERT:
            flagged.append({"feature": name, "auc": round(max(auc, 1 - auc), 6)})
        if np.unique(col).size > 0.9 * col.size:
            idlike.append(name)
    return {"singleFeatureAucAlert": SINGLE_FEATURE_AUC_ALERT, "nearSeparatingFeatures": flagged,
            "identifierLikeFeatures": idlike}


def vector_overlap(X_ref: np.ndarray, X_other: np.ndarray, y_other: np.ndarray, y_ref: np.ndarray | None = None) -> dict:
    """Share of ``X_other`` rows identical to some ``X_ref`` row (identical behaviour of distinct units,
    not shared units) and whether the reference labels agree."""
    ref = {}
    for i, r in enumerate(map(bytes, np.ascontiguousarray(X_ref))):
        if y_ref is None:
            ref[r] = None
        else:
            ref.setdefault(r, set()).add(int(y_ref[i]))
    hit = np.array([bytes(r) in ref for r in np.ascontiguousarray(X_other)])
    out = {"rows": int(X_other.shape[0]), "identicalToReference": int(hit.sum()),
           "share": round(float(hit.mean()), 6) if hit.size else None,
           "positivesIdenticalToReference": int((hit & (y_other == 1)).sum()),
           "positives": int(y_other.sum())}
    if y_ref is not None:
        conflict = sum(1 for r, yy in zip(map(bytes, np.ascontiguousarray(X_other)), y_other)
                       if r in ref and int(yy) not in ref[r])
        out["rowsWhoseReferenceLabelsDisagree"] = int(conflict)
    return out, ~hit
