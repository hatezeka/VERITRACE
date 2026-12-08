"""Sealed held-out test access.

The held-out split is wrapped so that its labels and features cannot be read until a *freeze record*
exists. The freeze record lists every frozen decision (selected hyper-parameters, feature pipeline digest,
thresholds, calibrator and artifact digests) and is written to disk with its SHA-256 before the seal
opens. Every unseal is logged; a second unseal of the same dataset is refused, so the test set cannot be
used iteratively for tuning within a run.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import numpy as np


class SealViolation(RuntimeError):
    pass


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class SealedTestSet:
    def __init__(self, X: np.ndarray, y: np.ndarray, blocks: np.ndarray, log_path: Path):
        self.__X, self.__y, self.__blocks = X, y, blocks
        self.n = int(y.shape[0])
        self.content_sha256 = hashlib.sha256(np.ascontiguousarray(X).tobytes() + np.ascontiguousarray(y).tobytes()).hexdigest()
        self._log = log_path
        self._opened = False

    def unseal(self, freeze_record_path: Path):
        if self._opened:
            raise SealViolation("held-out test set already unsealed in this run")
        if not freeze_record_path.exists():
            raise SealViolation("no freeze record: decisions are not frozen")
        raw = freeze_record_path.read_bytes()
        rec = json.loads(raw)
        for key in ("models", "featurePipelineSha256", "testContentSha256"):
            if key not in rec:
                raise SealViolation(f"freeze record lacks {key}")
        if rec["testContentSha256"] != self.content_sha256:
            raise SealViolation("freeze record refers to a different test set")
        self._opened = True
        entry = {"event": "UNSEAL", "time": time.time(), "freezeRecordSha256": hashlib.sha256(raw).hexdigest(),
                 "testContentSha256": self.content_sha256}
        with self._log.open("a") as fh:
            fh.write(json.dumps(entry) + "\n")
        return self.__X, self.__y, self.__blocks
