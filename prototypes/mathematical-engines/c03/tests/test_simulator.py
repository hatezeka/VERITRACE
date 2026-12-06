"""Offline batching simulator: determinism, labels, conservation and comparator behaviour (all SIMULATED)."""

from __future__ import annotations

import random

import pytest

from veritrace_c03 import batching as bt
from veritrace_c03 import simulator as sim
from veritrace_c03.common import ValidationError

TIMING = {"merkleSeconds", "proofSeconds", "simulatedCost"}


def strip(m):
    return {k: v for k, v in m.items() if k not in TIMING}


def run(pattern="steady", n=400, policy=None, **kw):
    svc = sim.ServiceModel(200, 40.0)
    s_b = svc.empirical_bound(0.99, 1000, 1)
    trace = sim.make_trace(pattern, n, 9, deadline=3000, **kw)
    pol = policy or bt.AdaptiveDeadlinePolicy(s_b, 1.0, 0.0)
    return sim.simulate(trace, pol, bt.Limits(64, 100_000), svc, service_bound=s_b,
                        cost=sim.CostParams(1.0, 0.0, 0.0), seed=4, validate=True)


def test_simulation_is_deterministic_and_labelled():
    a, b = run(), run()
    assert strip(a) == strip(b)
    assert a["label"].startswith("SIMULATED") and a["simulatedCost"]["label"].startswith("SIMULATED")
    assert a["anchoredStates"] == 0 and a["invalidBatches"] == 0 and a["conserved"]
    assert a["simulatedAnchoringOperations"] == a["batches"]


@pytest.mark.parametrize("pattern", ["steady", "sparse", "bursty", "rate_change"])
@pytest.mark.parametrize("which", ["size", "time", "adaptive"])
def test_every_policy_conserves_items_on_every_pattern(pattern, which):
    pol = {"size": bt.FixedSizePolicy(32), "time": bt.FixedTimePolicy(500), "adaptive": None}[which]
    m = run(pattern, 300, pol)
    assert m["conserved"] and m["invalidBatches"] == 0 and m["accepted"] == 300
    assert m["batches"] >= 300 / 64 and m["completionMs"]["max"] >= m["waitMs"]["max"]


def test_independent_scopes_never_share_batches():
    m = run("steady", 300, scopes=5)
    assert m["conserved"] and m["batches"] >= 5


def test_urgent_items_are_generated_and_tracked():
    trace = sim.make_trace("steady", 500, 2, deadline=5000, urgent_deadline=300, urgent_fraction=0.2)
    urgent = [t for t in trace if t.deadline == 300]
    assert 50 < len(urgent) < 150 and all(t.priority == 1 for t in urgent)


def test_empirical_bound_is_nearest_rank():
    svc = sim.ServiceModel(10, 5.0)
    rng = random.Random(42)
    xs = sorted(svc.sample(rng) for _ in range(100))
    assert svc.empirical_bound(0.95, 100, 42) == xs[94]
    assert svc.empirical_bound(1.0, 100, 42) == xs[-1]
    assert sim.ServiceModel(7, 0.0).sample(rng) == 7
    with pytest.raises(ValidationError):
        svc.empirical_bound(0.0, 10, 1)


def test_cost_is_computed_only_from_supplied_weights():
    svc = sim.ServiceModel(100, 0.0)
    trace = sim.make_trace("steady", 100, 1, deadline=10_000)
    m = sim.simulate(trace, bt.FixedSizePolicy(10), bt.Limits(10, 1000), svc, service_bound=100,
                     cost=sim.CostParams(3.0, 0.5, 0.0), seed=1)
    c = m["simulatedCost"]
    assert c["anchor"] == 3.0 * m["batches"] and c["cpu"] == 0.0
    assert c["latency"] == pytest.approx(0.5 * m["completionMs"]["mean"] * 100)


def test_backpressure_refusals_are_counted_not_dropped():
    svc = sim.ServiceModel(500, 0.0)
    trace = sim.make_trace("bursty", 400, 3, deadline=100_000)
    m = sim.simulate(trace, bt.FixedSizePolicy(400), bt.Limits(400, 50), svc, service_bound=500,
                     cost=sim.CostParams(1.0, 0.0, 0.0), seed=1)
    assert m["refusedBackpressure"] > 0 and m["accepted"] + m["refusedBackpressure"] == 400 and m["conserved"]


@pytest.mark.parametrize("build", [
    lambda: sim.make_trace("poisson", 10, 1, deadline=1), lambda: sim.make_trace("steady", 0, 1, deadline=1),
    lambda: sim.ServiceModel(-1, 0.0), lambda: sim.ServiceModel(1, -2.0), lambda: sim.CostParams(-1.0, 0.0, 0.0),
])
def test_invalid_simulation_inputs(build):
    with pytest.raises(ValidationError):
        build()


def test_sweep_and_adaptive_from_cost():
    cost = sim.CostParams(5.0, 0.01, 0.0)
    pol = sim.adaptive_from_cost(cost, 300, 10)
    assert (pol.anchor_cost, pol.latency_weight, pol.guard) == (5.0, 0.01, 10)
    out = sim.sweep(lambda: sim.make_trace("sparse", 50, 1, deadline=5000), [pol, bt.FixedTimePolicy(1000)],
                    bt.Limits(16, 1000), sim.ServiceModel(100, 10.0), 300, cost, 2)
    assert [o["policy"]["policy"] for o in out] == ["adaptive-edf", "fixed-time"] and all(o["conserved"] for o in out)
