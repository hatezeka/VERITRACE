"""Dataset-specific streaming adapters (HDFS_v1 block traces, BGL time windows).

These adapters target the published Loghub file layouts only. They are research adapters and do not
define VERITRACE production event schemas.

Leakage decisions (recorded in the preparation report):
* HDFS: the block ID groups events and is never a feature (masked to <BLK> in event keys).
  The label file is joined only after parsing; it is validated for uniqueness and coverage.
* BGL: the first field is the alert-category label and is *never* parsed into features. Node
  identifiers are not features (only the distinct-node count per window).
"""

from __future__ import annotations

import calendar
import csv
import re
import time
from array import array
from pathlib import Path

import numpy as np

from .dataset import SchemaError, UnitDataset, build_csr
from .templating import block_ids, event_key

HDFS_LINE = re.compile(r"^(\d{6}) (\d{6}) (\d+) ([A-Z]+) ([^:\s]+): (.*)$")


def _hdfs_ts(date: str, hms: str) -> float:
    # yymmdd HHMMSS; timezone is not stated by the source: treated as a naive, monotone clock.
    return float(
        calendar.timegm((2000 + int(date[:2]), int(date[2:4]), int(date[4:6]), int(hms[:2]), int(hms[2:4]), int(hms[4:6])))
    )


def parse_hdfs(log_path: Path, label_path: Path, max_lines: int | None = None) -> tuple[UnitDataset, dict]:
    t0 = time.perf_counter()
    key_ix: dict[str, int] = {}
    blk_ix: dict[str, int] = {}
    ev_blk, ev_key = array("i"), array("i")
    first: list[float] = []
    last: list[float] = []
    stats = {"lines": 0, "parseFailures": 0, "linesWithoutBlock": 0, "multiBlockLines": 0, "events": 0}
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stats["lines"] += 1
            if max_lines and stats["lines"] > max_lines:
                stats["lines"] -= 1
                break
            m = HDFS_LINE.match(line.rstrip("\n"))
            if not m:
                stats["parseFailures"] += 1
                continue
            date, hms, _pid, level, comp, msg = m.groups()
            blks = block_ids(msg)
            if not blks:
                stats["linesWithoutBlock"] += 1
                continue
            if len(blks) > 1:
                stats["multiBlockLines"] += 1
            ts = _hdfs_ts(date, hms)
            k = key_ix.setdefault(event_key(comp, level, msg), len(key_ix))
            for b in blks:
                bi = blk_ix.get(b)
                if bi is None:
                    bi = blk_ix[b] = len(first)
                    first.append(ts)
                    last.append(ts)
                else:
                    if ts < first[bi]:
                        first[bi] = ts
                    if ts > last[bi]:
                        last[bi] = ts
                ev_blk.append(bi)
                ev_key.append(k)
                stats["events"] += 1
    labels: dict[str, int] = {}
    with label_path.open(newline="") as fh:
        rd = csv.reader(fh)
        header = next(rd)
        if header != ["BlockId", "Label"]:
            raise SchemaError(f"unexpected label header {header}")
        for row in rd:
            if len(row) != 2 or row[1] not in ("Normal", "Anomaly"):
                raise SchemaError(f"invalid label row {row}")
            if row[0] in labels:
                raise SchemaError(f"duplicate label for {row[0]}")
            labels[row[0]] = 1 if row[1] == "Anomaly" else 0
    ids = np.array(list(blk_ix), dtype=str)
    observed = set(blk_ix)
    stats["labelRows"] = len(labels)
    stats["blocksObserved"] = len(observed)
    stats["labelledButUnobserved"] = len(set(labels) - observed)
    stats["observedButUnlabelled"] = len(observed - set(labels))
    keep = np.array([b in labels for b in blk_ix], dtype=bool)
    indptr, indices, counts = build_csr(np.frombuffer(ev_blk, np.int32), np.frombuffer(ev_key, np.int32), len(blk_ix))
    y = np.array([labels.get(b, 0) for b in blk_ix], dtype=np.int8)
    keys = [None] * len(key_ix)
    for k, i in key_ix.items():
        keys[i] = k
    ds = UnitDataset(
        "HDFS_v1", ids, np.array(first), np.array(last), indptr, indices, counts, keys, y,
        meta={"unit": "block trace", "timeNote": "yymmdd HHMMSS, timezone unstated; naive monotone clock"},
    )
    if not keep.all():
        ds = ds.subset(np.flatnonzero(keep))
        stats["excludedUnlabelledUnits"] = int((~keep).sum())
    ds.validate()
    stats["units"] = len(ds)
    stats["positives"] = int(ds.labels.sum())
    stats["eventKeys"] = len(keys)
    stats["seconds"] = round(time.perf_counter() - t0, 3)
    return ds, stats


def parse_bgl(log_path: Path, window_seconds: int = 300, max_lines: int | None = None) -> tuple[UnitDataset, dict]:
    t0 = time.perf_counter()
    key_ix: dict[str, int] = {}
    win_ix: dict[int, int] = {}
    ev_win, ev_key = array("i"), array("i")
    win_first: list[float] = []
    win_last: list[float] = []
    win_label: list[int] = []
    win_nodes: list[set] = []
    stats = {"lines": 0, "parseFailures": 0, "alertLines": 0, "events": 0, "nonMonotoneEpochSteps": 0}
    prev_epoch = None
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stats["lines"] += 1
            if max_lines and stats["lines"] > max_lines:
                stats["lines"] -= 1
                break
            parts = line.rstrip("\n").split(" ", 9)
            if len(parts) < 9 or not parts[1].isdigit():
                stats["parseFailures"] += 1
                continue
            label_tag = parts[0]  # LABEL: used for the target only, never as a feature
            epoch = float(parts[1])
            node, comp, level = parts[3], parts[7], parts[8]
            msg = parts[9] if len(parts) > 9 else ""
            if prev_epoch is not None and epoch < prev_epoch:
                stats["nonMonotoneEpochSteps"] += 1
            prev_epoch = epoch
            w = int(epoch // window_seconds)
            wi = win_ix.get(w)
            if wi is None:
                wi = win_ix[w] = len(win_first)
                win_first.append(epoch)
                win_last.append(epoch)
                win_label.append(0)
                win_nodes.append(set())
            else:
                win_first[wi] = min(win_first[wi], epoch)
                win_last[wi] = max(win_last[wi], epoch)
            alert = label_tag != "-"
            if alert:
                stats["alertLines"] += 1
                win_label[wi] = 1
            win_nodes[wi].add(node)
            k = key_ix.setdefault(event_key(comp, level, msg), len(key_ix))
            ev_win.append(wi)
            ev_key.append(k)
            stats["events"] += 1
    indptr, indices, counts = build_csr(np.frombuffer(ev_win, np.int32), np.frombuffer(ev_key, np.int32), len(win_ix))
    keys = [None] * len(key_ix)
    for k, i in key_ix.items():
        keys[i] = k
    ds = UnitDataset(
        "BGL",
        np.array([f"w{w}" for w in win_ix], dtype=str),
        np.array(win_first),
        np.array(win_last),
        indptr,
        indices,
        counts,
        keys,
        np.array(win_label, dtype=np.int8),
        side={"distinct_nodes": np.array([len(s) for s in win_nodes], dtype=np.float64)},
        meta={"unit": f"{window_seconds}s non-overlapping time window", "windowSeconds": window_seconds,
              "timeNote": "Unix epoch field"},
    )
    ds.validate()
    stats.update(units=len(ds), positives=int(ds.labels.sum()), eventKeys=len(keys),
                 seconds=round(time.perf_counter() - t0, 3))
    return ds, stats
