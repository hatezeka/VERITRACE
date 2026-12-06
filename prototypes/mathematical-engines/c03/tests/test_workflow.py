"""Combined offline C01-C03 reference workflow across all eleven engines (SYNTHETIC + preserved P04.01)."""

from __future__ import annotations

import json

from veritrace_c03 import batching, workflow as wf


def test_demo_runs_end_to_end_and_labels_its_scope():
    d = wf.run_demo()
    assert d["label"].startswith("OFFLINE REFERENCE DEMONSTRATION")
    assert len(d["engines"]) == 11
    s = d["stages"]
    assert s["clean"]["disposition"] == "VERIFIED_IN_DECLARED_SCOPE"
    t = s["clean"]["trust"]
    assert t["interpretation"] == "VERIFIED_IN_DECLARED_SCOPE"
    assert t["ignoredAssertions"] == ["ML:synthetic-anomaly-model/0:INTEGRITY_VERIFIED"]
    tam = s["tamperedEvidenceByte"]
    assert (tam["disposition"], tam["proofGate"], tam["raw"]["outcome"]) == ("FAILED_INVALID", "PROOF_FAILED",
                                                                            "INVALID")
    assert s["registryBoundary"]["registryContract"] == {"INDETERMINATE/CONTRACT_UNRESOLVED": 17}
    assert all(s["batchValidation"].values()) and s["conservation"]["accepted"] == 8
    assert all(b["simulated"] and b["state"] == "QUEUED" for b in s["batches"])  # never ANCHORED
    json.dumps(d, default=str)


def test_every_trust_assumption_is_listed():
    d = wf.run_demo()
    text = "\n".join(d["trustAssumptions"])
    assert "SYNTHETIC" in text and "P04.01" in text and "encoding undefined" in text


def test_world_is_internally_consistent_and_deterministic():
    a, b = wf.build_world(), wf.build_world()
    assert a.h_m == b.h_m and a.sigs == b.sigs and [x.root for x in a.batches] == [x.root for x in b.batches]
    assert sum(x.tree_size for x in a.batches) == a.n and a.scheduler.conservation().conserved
    for x in a.batches:
        assert all(c.is_valid for c in batching.validate_batch(x))


def test_world_scales_and_batches_respect_cap():
    w = wf.build_world(23, batch_cap=5)
    assert all(x.tree_size <= 5 for x in w.batches) and sum(x.tree_size for x in w.batches) == 23
