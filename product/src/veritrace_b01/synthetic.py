"""SYNTHETIC fixtures for unit tests and benchmarks.

Everything here is generated, labelled SYNTHETIC, and supports pipeline/algorithm tests only. Nothing
generated here is evidence of real-data model validity.
"""

from __future__ import annotations

import numpy as np

SYNTHETIC_LABEL = "SYNTHETIC — pipeline/algorithm test fixture, not real-data evidence"

NORMAL_TEMPLATES = [
    ("dfs.DataNode$DataXceiver", "INFO", "Receiving block {blk} src: /10.0.0.{a}:{p} dest: /10.0.0.{b}:50010"),
    ("dfs.FSNamesystem", "INFO", "BLOCK* NameSystem.addStoredBlock: blockMap updated: 10.0.0.{a}:50010 is added to {blk} size {n}"),
    ("dfs.DataNode$PacketResponder", "INFO", "PacketResponder {k} for block {blk} terminating"),
    ("dfs.DataNode$PacketResponder", "INFO", "Received block {blk} of size {n} from /10.0.0.{a}"),
]
ANOMALY_TEMPLATES = [
    ("dfs.DataNode", "WARN", "{blk} Got exception while serving to /10.0.0.{a}:"),
    ("dfs.DataNode$DataXceiver", "INFO", "writeBlock {blk} received exception java.io.IOException: Connection reset by peer"),
]


def hdfs_lines(n_blocks: int, anomaly_rate: float, seed: int = 7) -> tuple[list[str], dict[str, int]]:
    """Synthetic HDFS-format log lines and block labels (SYNTHETIC)."""
    rng = np.random.default_rng(seed)
    lines, labels = [], {}
    t = 0
    for i in range(n_blocks):
        blk = f"blk_{-1 if i % 2 else 1}{1000000 + i}"
        anomalous = rng.random() < anomaly_rate
        labels[blk] = int(anomalous)
        events = [NORMAL_TEMPLATES[j % 4] for j in range(int(rng.integers(4, 9)))]
        if anomalous:
            events += [ANOMALY_TEMPLATES[int(rng.integers(0, 2))]] * int(rng.integers(1, 4))
        for comp, lvl, msg in events:
            t += int(rng.integers(0, 3))
            hh, mm, ss = (t // 3600) % 24, (t // 60) % 60, t % 60
            text = msg.format(blk=blk, a=int(rng.integers(1, 250)), b=int(rng.integers(1, 250)), p=int(rng.integers(1000, 60000)),
                              n=int(rng.integers(1, 1 << 26)), k=int(rng.integers(0, 3)))
            lines.append(f"0811{9 + t // 86400:02d} {hh:02d}{mm:02d}{ss:02d} {int(rng.integers(1, 999))} {lvl} {comp}: {text}")
    return lines, labels


def bgl_lines(n_lines: int, alert_rate: float, seed: int = 11) -> list[str]:
    """Synthetic BGL-format lines (SYNTHETIC). Alert lines carry a category tag in field 1."""
    rng = np.random.default_rng(seed)
    out = []
    epoch = 1_000_000_000  # synthetic clock, not a dataset timestamp
    for _ in range(n_lines):
        epoch += int(rng.integers(0, 40))
        node = f"R{int(rng.integers(0, 64)):02d}-M1-N0-C:J12-U11"
        if rng.random() < alert_rate:
            out.append(f"KERNDTLB {epoch} 2001.09.09 {node} 2001-09-09-01.46.40.000000 {node} RAS KERNEL FATAL synthetic fatal fixture event")
        else:
            out.append(f"- {epoch} 2001.09.09 {node} 2001-09-09-01.46.40.000000 {node} RAS KERNEL INFO synthetic informational fixture event")
    return out


def tabular(n: int, d: int, prevalence: float, seed: int = 3, shift: float = 2.0) -> tuple[np.ndarray, np.ndarray]:
    """Non-negative count-like synthetic features with a class-dependent shift (SYNTHETIC)."""
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < prevalence).astype(int)
    lam = np.where(y[:, None] == 1, 3.0 + shift, 3.0)
    X = rng.poisson(np.broadcast_to(lam, (n, d)) * (1 + np.arange(d) / d)).astype(float)
    X[:, d // 2:] = rng.poisson(3.0, (n, d - d // 2))  # uninformative half
    return X, y
