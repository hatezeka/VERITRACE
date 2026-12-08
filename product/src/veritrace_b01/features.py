"""Training-only feature pipeline over event-key counts.

``FeaturePipeline.fit`` sees only training units. It learns:
* the event-key vocabulary (keys present in >= min_support training units, top ``max_keys`` by support);
* per-feature training ranges and robust location/scale used by the out-of-distribution guard and the
  non-learning baseline.
Everything else (OOV counts, totals, duration) is a fixed transformation. The pipeline serializes to JSON
(no pickle) and is applied identically at inference.

Feature contract (per unit):
  cnt::<event key>   count of that key in the unit (vocabulary from training only)
  oov_events         events whose key is not in the vocabulary
  oov_distinct       distinct out-of-vocabulary keys
  total_events       number of events
  distinct_keys      number of distinct event keys
  log_duration       log1p(t_end - t_start) seconds
  side::<name>       dataset-specific numeric side columns (e.g. BGL distinct_nodes)
Unit identifiers, label fields and absolute timestamps are never features.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

import numpy as np

from .dataset import UnitDataset

FIXED = ("oov_events", "oov_distinct", "total_events", "distinct_keys", "log_duration")
MAD_SCALE = 1.4826


@dataclass
class FeaturePipeline:
    min_support: int = 5
    max_keys: int = 300
    side_columns: tuple[str, ...] = ()
    vocabulary: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    fitted: bool = False

    @property
    def feature_names(self) -> list[str]:
        return [f"cnt::{k}" for k in self.vocabulary] + list(FIXED) + [f"side::{s}" for s in self.side_columns]

    def fit(self, train: UnitDataset) -> "FeaturePipeline":
        support = np.bincount(train.indices, minlength=len(train.event_keys))
        cand = [(int(s), train.event_keys[i]) for i, s in enumerate(support) if s >= self.min_support]
        cand.sort(key=lambda t: (-t[0], t[1]))
        self.vocabulary = [k for _, k in cand[: self.max_keys]]
        self.side_columns = tuple(sorted(train.side)) if not self.side_columns else self.side_columns
        self.fitted = True
        X = self.transform(train)
        med = np.median(X, axis=0)
        mad = np.median(np.abs(X - med), axis=0) * MAD_SCALE
        self.stats = {
            "trainUnits": len(train),
            "min": X.min(axis=0).tolist(),
            "max": X.max(axis=0).tolist(),
            "median": med.tolist(),
            "mad": mad.tolist(),
            "meanAbsDev": np.mean(np.abs(X - med), axis=0).tolist(),
            "oovEventShareP99": float(np.quantile(X[:, len(self.vocabulary)] / np.maximum(X[:, len(self.vocabulary) + 2], 1), 0.99)),
        }
        return self

    def transform_counts(self, rows: list[dict[str, int]], durations: np.ndarray, side: dict[str, np.ndarray] | None = None) -> np.ndarray:
        """Transform raw key->count mappings (the inference path)."""
        if not self.fitted:
            raise RuntimeError("pipeline not fitted")
        vix = {k: i for i, k in enumerate(self.vocabulary)}
        V = len(self.vocabulary)
        X = np.zeros((len(rows), V + len(FIXED) + len(self.side_columns)), dtype=np.float64)
        for r, row in enumerate(rows):
            oov_e = oov_d = tot = 0
            for k, c in row.items():
                tot += c
                j = vix.get(k)
                if j is None:
                    oov_e += c
                    oov_d += 1
                else:
                    X[r, j] = c
            X[r, V:V + 5] = (oov_e, oov_d, tot, len(row), np.log1p(max(float(durations[r]), 0.0)))
        for s_i, s in enumerate(self.side_columns):
            X[:, V + len(FIXED) + s_i] = (side or {}).get(s, np.zeros(len(rows)))
        return X

    def transform(self, ds: UnitDataset) -> np.ndarray:
        if not self.fitted:
            raise RuntimeError("pipeline not fitted")
        V = len(self.vocabulary)
        key_to_col = np.full(len(ds.event_keys), -1, dtype=np.int64)
        vix = {k: i for i, k in enumerate(self.vocabulary)}
        for i, k in enumerate(ds.event_keys):
            key_to_col[i] = vix.get(k, -1)
        n = len(ds)
        X = np.zeros((n, V + len(FIXED) + len(self.side_columns)), dtype=np.float64)
        rows = np.repeat(np.arange(n), np.diff(ds.indptr))
        cols = key_to_col[ds.indices]
        inv = cols >= 0
        np.add.at(X, (rows[inv], cols[inv]), ds.counts[inv])
        X[:, V] = np.bincount(rows[~inv], weights=ds.counts[~inv], minlength=n)
        X[:, V + 1] = np.bincount(rows[~inv], minlength=n)
        X[:, V + 2] = np.bincount(rows, weights=ds.counts, minlength=n)
        X[:, V + 3] = np.diff(ds.indptr)
        X[:, V + 4] = np.log1p(np.maximum(ds.t_end - ds.t_start, 0.0))
        for s_i, s in enumerate(self.side_columns):
            X[:, V + len(FIXED) + s_i] = ds.side[s]
        return X

    def to_json(self) -> str:
        return json.dumps({"schema": "veritrace.b01.feature-pipeline.v1", "min_support": self.min_support,
                           "max_keys": self.max_keys, "side_columns": list(self.side_columns),
                           "vocabulary": self.vocabulary, "feature_names": self.feature_names,
                           "stats": self.stats}, indent=1, sort_keys=True)

    def digest(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_json(cls, text: str) -> "FeaturePipeline":
        d = json.loads(text)
        if d.get("schema") != "veritrace.b01.feature-pipeline.v1":
            raise ValueError("unsupported feature pipeline schema")
        p = cls(d["min_support"], d["max_keys"], tuple(d["side_columns"]), d["vocabulary"], d["stats"], True)
        if p.feature_names != d["feature_names"]:
            raise ValueError("feature name mismatch")
        return p
