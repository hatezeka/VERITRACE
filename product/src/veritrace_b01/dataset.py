"""Pickle-free container for grouped event-count datasets.

A dataset is a set of *units* (an HDFS block trace or a BGL time window). Each unit has an identifier,
an observed start/end time, a sparse count vector over raw event keys, a binary label and optional
numeric side columns. Raw data is never modified; this is a derived representation, saved with
``numpy.savez`` and loaded with ``allow_pickle=False``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np


class SchemaError(ValueError):
    pass


@dataclass
class UnitDataset:
    name: str
    unit_ids: np.ndarray  # str array, unique
    t_start: np.ndarray  # float64 seconds
    t_end: np.ndarray  # float64 seconds, >= t_start
    indptr: np.ndarray  # CSR over event keys (int64)
    indices: np.ndarray  # int32 event-key index
    counts: np.ndarray  # int32 counts > 0
    event_keys: list[str]
    labels: np.ndarray  # int8 in {0,1}
    side: dict[str, np.ndarray] = field(default_factory=dict)  # extra numeric per-unit columns
    meta: dict = field(default_factory=dict)

    def __len__(self) -> int:
        return int(self.unit_ids.shape[0])

    def validate(self) -> None:
        n = len(self)
        if len(set(self.unit_ids.tolist())) != n:
            raise SchemaError("unit identifiers are not unique")
        for name in ("t_start", "t_end", "labels"):
            if getattr(self, name).shape != (n,):
                raise SchemaError(f"{name} has wrong shape")
        if not np.all(np.isfinite(self.t_start)) or not np.all(np.isfinite(self.t_end)):
            raise SchemaError("non-finite timestamps")
        if np.any(self.t_end < self.t_start):
            raise SchemaError("t_end precedes t_start")
        if not set(np.unique(self.labels).tolist()) <= {0, 1}:
            raise SchemaError("labels must be binary 0/1")
        if self.indptr.shape != (n + 1,) or self.indptr[0] != 0 or self.indptr[-1] != self.indices.shape[0]:
            raise SchemaError("invalid CSR indptr")
        if np.any(np.diff(self.indptr) < 0):
            raise SchemaError("indptr must be non-decreasing")
        if self.indices.shape != self.counts.shape:
            raise SchemaError("indices/counts mismatch")
        if self.indices.size and (self.indices.min() < 0 or self.indices.max() >= len(self.event_keys)):
            raise SchemaError("event-key index out of range")
        if np.any(self.counts <= 0):
            raise SchemaError("counts must be positive")
        if len(set(self.event_keys)) != len(self.event_keys):
            raise SchemaError("duplicate event keys")
        for k, v in self.side.items():
            if v.shape != (n,) or not np.all(np.isfinite(v)):
                raise SchemaError(f"side column {k} invalid")

    def unit_counts(self, i: int) -> dict[str, int]:
        a, b = self.indptr[i], self.indptr[i + 1]
        return {self.event_keys[j]: int(c) for j, c in zip(self.indices[a:b], self.counts[a:b])}

    def subset(self, idx: np.ndarray) -> "UnitDataset":
        idx = np.asarray(idx, dtype=np.int64)
        starts, ends = self.indptr[idx], self.indptr[idx + 1]
        lens = ends - starts
        indptr = np.concatenate([[0], np.cumsum(lens)]).astype(np.int64)
        take = np.concatenate([np.arange(s, e) for s, e in zip(starts, ends)]) if idx.size else np.array([], int)
        return UnitDataset(
            self.name,
            self.unit_ids[idx],
            self.t_start[idx],
            self.t_end[idx],
            indptr,
            self.indices[take].astype(np.int32),
            self.counts[take].astype(np.int32),
            self.event_keys,
            self.labels[idx],
            {k: v[idx] for k, v in self.side.items()},
            dict(self.meta),
        )

    def content_digest(self) -> str:
        h = hashlib.sha256()
        for arr in (self.t_start, self.t_end, self.indptr, self.indices, self.counts, self.labels):
            h.update(np.ascontiguousarray(arr).tobytes())
        h.update("\n".join(self.unit_ids.tolist()).encode())
        h.update("\n".join(self.event_keys).encode())
        for k in sorted(self.side):
            h.update(k.encode())
            h.update(np.ascontiguousarray(self.side[k]).tobytes())
        return h.hexdigest()

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        arrays = {
            "unit_ids": self.unit_ids.astype(str),
            "t_start": self.t_start,
            "t_end": self.t_end,
            "indptr": self.indptr,
            "indices": self.indices,
            "counts": self.counts,
            "labels": self.labels,
            "event_keys": np.array(self.event_keys, dtype=str),
        }
        for k, v in self.side.items():
            arrays[f"side__{k}"] = v
        np.savez(path, **arrays)
        path.with_suffix(".meta.json").write_text(
            json.dumps({"name": self.name, "meta": self.meta, "digest": self.content_digest()}, indent=2)
        )

    @classmethod
    def load(cls, path: Path) -> "UnitDataset":
        meta = json.loads(path.with_suffix(".meta.json").read_text())
        with np.load(path, allow_pickle=False) as z:
            side = {k[6:]: z[k] for k in z.files if k.startswith("side__")}
            ds = cls(
                meta["name"],
                z["unit_ids"],
                z["t_start"],
                z["t_end"],
                z["indptr"],
                z["indices"],
                z["counts"],
                z["event_keys"].tolist(),
                z["labels"],
                side,
                meta["meta"],
            )
        if ds.content_digest() != meta["digest"]:
            raise SchemaError("derived dataset digest mismatch")
        ds.validate()
        return ds


def build_csr(unit_index: np.ndarray, key_index: np.ndarray, n_units: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Aggregate (unit, key) event pairs into CSR counts."""
    order = np.lexsort((key_index, unit_index))
    u, k = unit_index[order], key_index[order]
    if u.size == 0:
        return np.zeros(n_units + 1, np.int64), np.array([], np.int32), np.array([], np.int32)
    change = np.concatenate([[True], (u[1:] != u[:-1]) | (k[1:] != k[:-1])])
    starts = np.flatnonzero(change)
    cnt = np.diff(np.concatenate([starts, [u.size]]))
    uu, kk = u[starts], k[starts]
    indptr = np.zeros(n_units + 1, np.int64)
    np.add.at(indptr, uu + 1, 1)
    return np.cumsum(indptr), kk.astype(np.int32), cnt.astype(np.int32)
