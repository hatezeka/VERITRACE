"""SYNTHETIC HDFS-like workload for F02 ML qualification (EXP-10 pipeline qualification only).

Everything produced here is generated and labelled SYNTHETIC. It qualifies software behaviour
(training protocol, guards, abstention, artifact parity, latency); it is NOT evidence of real-data
detection performance. Unlike ``veritrace_b01.synthetic`` (whose anomalies are trivially separable),
this generator adds overlap on purpose:
  * hard negatives: 1.5 % of normal units contain one exception event;
  * subtle anomalies: replica under-count and incomplete lifecycles that resemble normal units;
  * 1 % label noise (recorded, so the noise ceiling is known);
  * template drift: after 85 % of the timeline, a share of nodes emit a reworded "Receiving block"
    template unseen in training (tests the unknown-input guards inside the chronological test split).
A separate ``unknown_input_set`` returns units with expected guard outcomes fixed by construction.
"""

from __future__ import annotations

import numpy as np

SYNTHETIC_LABEL = "SYNTHETIC — F02 pipeline qualification fixture, not real-data evidence"
PROFILE = "F02_SYNTH_HDFS"
GENERATOR_VERSION = "f02-synth-hdfs/1"

T = {
    "alloc": ("dfs.FSNamesystem", "INFO", "BLOCK* NameSystem.allocateBlock: /user/job_{j}/part-{p}. {blk}"),
    "recv": ("dfs.DataNode$DataXceiver", "INFO", "Receiving block {blk} src: /10.0.{a}.{b}:{port} dest: /10.0.{c}.{d}:50010"),
    "recv_v2": ("dfs.DataNode$DataXceiver", "INFO", "Receiving block {blk} from peer 10.0.{a}.{b} via pipeline stage {k}"),
    "rcvd": ("dfs.DataNode$PacketResponder", "INFO", "Received block {blk} of size {n} from /10.0.{a}.{b}"),
    "store": ("dfs.FSNamesystem", "INFO", "BLOCK* NameSystem.addStoredBlock: blockMap updated: 10.0.{a}.{b}:50010 is added to {blk} size {n}"),
    "term": ("dfs.DataNode$PacketResponder", "INFO", "PacketResponder {k} for block {blk} terminating"),
    "verify": ("dfs.DataBlockScanner", "INFO", "Verification succeeded for {blk}"),
    "delete": ("dfs.FSDataset", "INFO", "Deleting block {blk} file /mnt/hadoop/dfs/data/current/subdir{k}/{blk}"),
    "slow": ("dfs.DataNode$BlockReceiver", "WARN", "Slow BlockReceiver write packet to mirror took {n}ms"),
    "exc": ("dfs.DataNode", "WARN", "{blk} Got exception while serving to /10.0.{a}.{b}:"),
    "reset": ("dfs.DataNode$DataXceiver", "INFO", "writeBlock {blk} received exception java.io.IOException: Connection reset by peer"),
    "retry": ("dfs.DataNode$PacketResponder", "INFO", "PacketResponder {blk} {k} Exception java.io.InterruptedIOException: Interrupted receiveBlock"),
}
ANOMALY_KINDS = ("EXCEPTION", "INCOMPLETE", "RETRY_STORM", "UNDER_REPLICATED")


def _msg(rng, key: str, blk: str) -> tuple[str, str, str]:
    comp, lvl, m = T[key]
    return comp, lvl, m.format(blk=blk, j=int(rng.integers(1, 9999)), p=int(rng.integers(0, 99)),
                               a=int(rng.integers(0, 255)), b=int(rng.integers(1, 255)), c=int(rng.integers(0, 255)),
                               d=int(rng.integers(1, 255)), port=int(rng.integers(1024, 65535)),
                               n=int(rng.integers(1000, 67108864)), k=int(rng.integers(0, 3)))


def generate(n_units: int = 6000, *, prevalence: float = 0.06, label_noise: float = 0.01, seed: int = 20261208,
             drift_after: float = 0.85, drift_node_share: float = 0.3) -> dict:
    rng = np.random.default_rng(seed)
    units, labels, kinds, noisy = [], [], [], []
    t = 1_700_000_000.0
    nodes = [f"dn-{i:02d}" for i in range(24)]
    drift_nodes = set(rng.choice(nodes, size=int(len(nodes) * drift_node_share), replace=False).tolist())
    for i in range(n_units):
        blk = f"blk_{'-' if i % 2 else ''}{4_000_000_000 + i}"
        anomalous = rng.random() < prevalence
        kind = str(rng.choice(ANOMALY_KINDS)) if anomalous else "NORMAL"
        reps = int(rng.integers(2, 4))
        seq = ["alloc"] + ["recv"] * reps + ["rcvd"] * reps + ["store"] * reps + ["term"] * reps
        if rng.random() < 0.2:
            seq.append("verify")
        if rng.random() < 0.1:
            seq.append("delete")
        if rng.random() < 0.05:
            seq.append("slow")
        if kind == "NORMAL" and rng.random() < 0.015:
            seq.append("exc")  # hard negative
        if kind == "EXCEPTION":
            seq += [str(rng.choice(["exc", "reset"]))] * int(rng.integers(1, 3))
        elif kind == "INCOMPLETE":
            seq = [s for s in seq if s not in ("store", "term")] + ["store"] * int(rng.integers(0, 2))
        elif kind == "RETRY_STORM":
            seq += ["retry"] * int(rng.integers(3, 10))
        elif kind == "UNDER_REPLICATED":
            seq = [s for s in seq if s != "store"] + ["store"]
        start = t
        events = []
        late = i >= drift_after * n_units
        for s in seq:
            t += float(rng.integers(0, 4))
            node = str(rng.choice(nodes))
            key = "recv_v2" if (s == "recv" and late and node in drift_nodes) else s
            comp, lvl, msg = _msg(rng, key, blk)
            events.append({"time": t, "component": comp, "level": lvl, "message": msg, "node": node})
        t = start + float(rng.integers(5, 40))
        y = int(anomalous)
        flipped = rng.random() < label_noise
        if flipped:
            y = 1 - y
        units.append({"schema": "veritrace.b01.unit.v1", "profile": PROFILE, "unit_id": blk, "events": events})
        labels.append(y)
        kinds.append(kind)
        noisy.append(bool(flipped))
    return {"units": units, "labels": labels, "kinds": kinds, "labelNoise": noisy, "label": SYNTHETIC_LABEL,
            "generator": GENERATOR_VERSION, "seed": seed, "nUnits": n_units, "prevalence": prevalence,
            "labelNoiseRate": label_noise, "driftAfter": drift_after, "driftNodes": sorted(drift_nodes)}


def unknown_input_set(seed: int = 7) -> list[tuple[str, object, frozenset[str]]]:
    """(case id, unit, permitted states) with expected outcomes fixed by construction (BB-13 style, same-author)."""
    rng = np.random.default_rng(seed)
    base = generate(3, prevalence=0.0, seed=seed)["units"][0]
    cases: list[tuple[str, object, frozenset[str]]] = []
    cases.append(("U1-other-profile", {**base, "profile": "BGL"}, frozenset({"UNSUPPORTED"})))
    alien = [{"time": 1.0 + i, "component": f"kernel.mod{i}", "level": "FATAL",
              "message": f"machine check {int(rng.integers(0, 999))} in bank {i}"} for i in range(12)]
    cases.append(("U2-all-unseen-templates", {"schema": "veritrace.b01.unit.v1", "profile": PROFILE, "events": alien},
                  frozenset({"UNSUPPORTED"})))
    huge = [dict(e) for e in base["events"]] * 60
    cases.append(("U3-extreme-volume", {**base, "events": huge}, frozenset({"UNCERTAIN", "UNSUPPORTED"})))
    cases.append(("U4-unknown-field", {**base, "extra": 1}, frozenset({"INVALID"})))
    cases.append(("U5-empty-events", {**base, "events": []}, frozenset({"INVALID"})))
    cases.append(("U6-bad-time", {**base, "events": [{**base["events"][0], "time": float("nan")}]},
                  frozenset({"INVALID"})))
    cases.append(("U7-not-object", ["not", "a", "unit"], frozenset({"INVALID"})))
    half = [dict(e) for e in base["events"][:3]] + alien[:6]
    cases.append(("U8-majority-unseen", {**base, "events": half}, frozenset({"UNSUPPORTED"})))
    cases.append(("U9-oversized-message", {**base, "events": [{**base["events"][0], "message": "x" * 5000}]},
                  frozenset({"INVALID"})))
    return cases
