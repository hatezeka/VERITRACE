"""Engine J: admission, conservation, scope isolation, SM-03, brute-force oracles and tamper checks."""

from __future__ import annotations

import dataclasses
import random

import pytest
from helpers import h
from hypothesis import given
from hypothesis import strategies as st
from oracles import batch_oracle, merkle_oracle

from veritrace_c03 import batching as bt
from veritrace_c03.common import Outcome, ValidationError
from veritrace_c03.trustconfig import TrustedMerkleCheckpoint

ADMIT = bt.Admission


def item(i, arrival=0, deadline=None, *, tenant="t", stream="s", epoch="e", source=None, digest=None):
    return bt.BatchItem(tenant, f"ev-{i}", digest or h(("d", tenant, i)), arrival, deadline, source, stream, epoch)


def sched(policy=None, cap=4, backlog=1000, s=10, writer=None, simulated=True, partition=("stream", "epoch")):
    return bt.BatchScheduler(policy=policy or bt.FixedSizePolicy(cap), limits=bt.Limits(cap, backlog, partition),
                             service_bound=s, writer_estimate=writer, simulated=simulated)


def drive(sc: bt.BatchScheduler, items: list[bt.BatchItem]) -> int:
    """Event-driven driver: jumps between arrivals and the scheduler's own wake-ups."""
    items = sorted(items, key=lambda x: x.arrival)
    i, now = 0, items[0].arrival if items else 0
    while True:
        while i < len(items) and items[i].arrival <= now:
            sc.admit(items[i], now)
            i += 1
        sc.step(now)
        nxt = [x for x in (items[i].arrival if i < len(items) else None, sc.next_wakeup(now)) if x is not None]
        if not nxt:
            return now
        now = max(now + 1, min(nxt))


def sealed(sc):
    bs = sorted(sc.batches.values(), key=lambda b: (b.sealed_at, b.scope, b.sequence))
    policy = [(b.sealed_at, [m.evidence_ref for m in b.members]) for b in bs if b.trigger != "FINAL_PARTIAL"]
    final = [[m.evidence_ref for m in b.members] for b in bs if b.trigger == "FINAL_PARTIAL"]
    return policy, final


ARRIVALS = st.lists(st.tuples(st.integers(0, 15), st.one_of(st.none(), st.integers(0, 60))), min_size=1, max_size=25)


def _items(spec):
    t, out = 0, []
    for k, (gap, d) in enumerate(spec):
        t += gap
        out.append(item(k, t, d))
    return out


def _oracle_items(items):
    return [(it.evidence_ref, it.arrival, it.deadline) for it in items]


# ---------------------------------------------------------- brute-force oracles


@given(ARRIVALS, st.integers(1, 6), st.integers(1, 6))
def test_fixed_size_matches_oracle(spec, cap, size):
    items = _items(spec)
    sc = sched(bt.FixedSizePolicy(size), cap=cap)
    end = drive(sc, items)
    sc.close(end, final="SEAL_PARTIAL")
    exp, fin = batch_oracle.run(_oracle_items(items), policy="fixed-size", cap=cap, size=size)
    assert sealed(sc) == ([(t, ids) for t, ids, _ in exp], fin)


@given(ARRIVALS, st.integers(1, 6), st.integers(1, 30))
def test_fixed_time_matches_oracle(spec, cap, period):
    items = _items(spec)
    sc = sched(bt.FixedTimePolicy(period), cap=cap)
    end = drive(sc, items)
    sc.close(end, final="SEAL_PARTIAL")
    exp, fin = batch_oracle.run(_oracle_items(items), policy="fixed-time", cap=cap, period=period)
    assert sealed(sc) == ([(t, ids) for t, ids, _ in exp], fin)
    assert fin == []  # a timer policy leaves nothing for the final partial batch


@given(ARRIVALS, st.integers(1, 6), st.integers(0, 12), st.integers(0, 3),
       st.sampled_from([(0.0, 0.0), (1.0, 7.0), (0.5, 9.0), (2.0, 30.0)]))
def test_adaptive_matches_brute_force_oracle(spec, cap, s, guard, cost):
    lam, anchor = cost
    items = _items(spec)
    sc = sched(bt.AdaptiveDeadlinePolicy(s, anchor, lam, guard), cap=cap, s=s)
    end = drive(sc, items)
    sc.close(end, final="SEAL_PARTIAL")
    exp, fin = batch_oracle.run(_oracle_items(items), policy="adaptive", cap=cap, service=s, guard=guard,
                                lam=lam, anchor=anchor)
    assert sealed(sc) == ([(t, ids) for t, ids, _ in exp], fin)


def test_adaptive_seals_exactly_at_latest_feasible_time():
    sc = sched(bt.AdaptiveDeadlinePolicy(10, 0.0, 0.0, 2), cap=10, s=10)
    sc.admit(item(0, 0, 50), 0)
    assert sc.step(0) == [] and sc.next_wakeup(0) == 38
    assert sc.step(37) == []
    (b,) = sc.step(38)
    assert b.trigger == "DEADLINE" and b.planned_dispatch + b.service_bound <= 50 and b.infeasible_members == ()


def test_regression_fixed_size_seals_exactly_size_items():
    # Regression (C03 defect D-J-2): the comparator sealed up to `cap` items once `size` were pending.
    sc = sched(bt.FixedSizePolicy(2), cap=8)
    for k in range(5):
        sc.admit(item(k), 0)
    assert [b.tree_size for b in sc.step(0)] == [2, 2]
    assert [b.tree_size for b in sc.close(0, final="SEAL_PARTIAL")] == [1]


def test_edf_selection_and_admission_order_leaves():
    sc = sched(bt.AdaptiveDeadlinePolicy(0, 0.0, 0.0), cap=2, s=0)
    for k, d in enumerate([100, 5, 50, 1]):
        sc.admit(item(k, 0, d), 0)
    b1, b2 = sc.step(0)  # cap reached: EDF picks deadlines 1 and 5 (ev-3, ev-1), leaves in admission order
    assert [m.evidence_ref for m in b1.members] == ["ev-1", "ev-3"] and b1.trigger == "CAP"
    assert [m.evidence_ref for m in b2.members] == ["ev-0", "ev-2"]


def test_regression_writer_busy_does_not_fragment_batches():
    # Regression (C03 defect D-J-1): with the writer busy, DEADLINE/COST triggers sealed ~1-item batches,
    # each adding writer load (positive feedback). Now the policy accumulates until the writer is free.
    busy_until = 1000
    sc = sched(bt.AdaptiveDeadlinePolicy(10, 1.0, 1.0), cap=100, s=10,
               writer=lambda now: max(now, busy_until))
    for k in range(20):
        sc.admit(item(k, k * 5, 30), k * 5)
        assert sc.step(k * 5) == []
        assert sc.next_wakeup(k * 5) == busy_until
    (b,) = sc.step(busy_until)
    assert b.tree_size == 20 and len(b.infeasible_members) == 20  # misses are reported, never hidden


def test_regression_writer_busy_simulation_stays_bounded():
    from veritrace_c03 import simulator as sim
    trace = sim.make_trace("steady", 600, 7, deadline=5000)
    svc = sim.ServiceModel(1000, 100.0)
    s_b = svc.empirical_bound(0.99, 2000, 11)
    m = sim.simulate(trace, bt.AdaptiveDeadlinePolicy(s_b, 1.0, 0.001, 0), bt.Limits(256, 100_000), svc,
                     service_bound=s_b, cost=sim.CostParams(1.0, 0.001, 0.0), seed=3)
    assert m["batches"] < 600 / 4 and m["completionMs"]["max"] < 10 * 5000 and m["conserved"]


# ------------------------------------------------------------------- admission


def test_duplicate_conflict_and_backpressure():
    sc = sched(cap=10, backlog=2)
    assert sc.admit(item(0), 0).status is ADMIT.ACCEPTED
    assert sc.admit(item(0), 0).status is ADMIT.DUPLICATE
    r = sc.admit(item(0, digest=h("other")), 0)
    assert r.status is ADMIT.CONFLICT and sc.conflicts[0][:2] == ("t", "ev-0")
    assert sc.admit(item(1), 0).status is ADMIT.ACCEPTED
    r = sc.admit(item(2), 0)
    assert r.status is ADMIT.REFUSED_BACKPRESSURE and not r.status.accepted
    assert sc.conservation().accepted == 2 and sc.backlog() == 2
    assert [x[1] for x in sc.log] == ["ACCEPTED", "DUPLICATE", "CONFLICT", "ACCEPTED", "REFUSED_BACKPRESSURE"]


def test_same_reference_in_two_tenants_is_two_items():
    sc = sched(cap=10)
    assert sc.admit(item(0, tenant="a"), 0).status is ADMIT.ACCEPTED
    assert sc.admit(item(0, tenant="b"), 0).status is ADMIT.ACCEPTED


@pytest.mark.parametrize("bad", [
    "not an item",
    item(0, digest=b"short"),
    item(0, arrival=5),  # later than admission time 0
    item(0, deadline=-1),
    item(0, tenant=""),
    dataclasses.replace(item(0), priority=-1),
    dataclasses.replace(item(0), arrival=1.5),
])
def test_malformed_input_is_rejected_and_not_counted(bad):
    sc = sched()
    assert sc.admit(bad, 0).status is ADMIT.REJECTED_INVALID
    assert sc.conservation().accepted == 0 and sc.backlog() == 0


def test_unresolved_scope_is_held_reported_and_resolvable():
    sc = sched(cap=1)
    r = sc.admit(item(0, stream=None), 0)
    assert r.status is ADMIT.HELD_SCOPE_UNRESOLVED and r.status.accepted
    assert sc.step(0) == [] and sc.held_refs() == [("t", "ev-0")]
    assert sc.close(0, final="SEAL_PARTIAL") == []  # held items are never sealed into a guessed scope
    # Corrections are atomic: an incomplete correction is refused and changes nothing.
    assert sc.resolve_held("t", "ev-0", epoch="e2").status is ADMIT.HELD_SCOPE_UNRESOLVED
    assert sc.held_refs() == [("t", "ev-0")]
    r = sc.resolve_held("t", "ev-0", stream="s")
    assert r.status is ADMIT.ACCEPTED and r.scope == ("t", "s", "e")
    (b,) = sc.step(1)
    assert b.scope == ("t", "s", "e") and sc.conservation().conserved
    with pytest.raises(bt.InvalidTransition):
        sc.resolve_held("t", "ev-0", stream="s")


def test_infeasible_deadline_is_admitted_with_explicit_state():
    sc = sched(bt.AdaptiveDeadlinePolicy(10, 0.0, 0.0), s=10)
    r = sc.admit(item(0, 0, 5), 0)
    assert r.status is ADMIT.ACCEPTED_DEADLINE_INFEASIBLE
    (b,) = sc.step(0)
    assert b.infeasible_members == ("ev-0",)
    assert bt.deadline_report(b, None) == {"status": "NOT_COMPLETED", "met": 0, "missed": 0, "unknown": 1}
    assert bt.deadline_report(b, 10)["missed"] == 1 and bt.deadline_report(b, 5)["met"] == 1


# ------------------------------------------------- conservation and isolation


OPS = st.lists(st.tuples(st.sampled_from(["admit", "dup", "conflict", "held", "step", "resolve"]),
                         st.integers(0, 3), st.integers(0, 2), st.integers(0, 2)), min_size=1, max_size=60)


@given(OPS, st.sampled_from(["SEAL_PARTIAL", "HOLD_PARTIAL"]), st.integers(1, 5), st.integers(3, 40),
       st.sampled_from(["size", "time", "adaptive"]))
def test_conservation_and_scope_isolation(ops, final, cap, backlog, which):
    pol = {"size": bt.FixedSizePolicy(3), "time": bt.FixedTimePolicy(4),
           "adaptive": bt.AdaptiveDeadlinePolicy(2, 3.0, 1.0)}[which]
    sc = sched(pol, cap=cap, backlog=backlog, s=2)
    admitted: dict[str, tuple] = {}
    digests: dict[str, bytes] = {}
    now, k = 0, 0
    history: list[bt.BatchItem] = []
    for op, tn, st_, ep in ops:
        now += 1
        tenant, stream, epoch = f"t{tn}", f"s{st_}", f"e{ep}"
        if op in ("admit", "held"):
            it = item(k, now, 5, tenant=tenant, stream=None if op == "held" else stream, epoch=epoch)
            k += 1
            history.append(it)
            r = sc.admit(it, now)
            if r.status.accepted:
                admitted[f"{tenant}|{it.evidence_ref}"] = r.scope
                digests[f"{tenant}|{it.evidence_ref}"] = it.manifest_digest
        elif op in ("dup", "conflict") and history:
            prev = history[tn % len(history)]
            cand = prev if op == "dup" else dataclasses.replace(prev, manifest_digest=h(("x", now)))
            key = f"{cand.tenant}|{cand.evidence_ref}"
            r = sc.admit(cand, now)
            if key in admitted:
                assert r.status is (ADMIT.DUPLICATE if op == "dup" else ADMIT.CONFLICT)
            elif r.status.accepted:
                admitted[key], digests[key] = r.scope, cand.manifest_digest
        elif op == "resolve":
            for t_, e_ in sc.held_refs()[:1]:
                r = sc.resolve_held(t_, e_, stream=stream)
                admitted[f"{t_}|{e_}"] = r.scope
        else:
            sc.step(now)
    sc.step(now + 100)
    sc.close(now + 200, final=final)
    cons = sc.conservation()
    assert cons.conserved, cons
    assert sc.backlog() == cons.pending + cons.held
    if final == "SEAL_PARTIAL":
        assert cons.pending == 0
    batches = list(sc.batches.values())
    assert bt.assert_no_mixed_scope(batches, {k_: v for k_, v in admitted.items() if v is not None}) == []
    seen = set()
    for b in batches:
        assert b.tree_size <= cap and {b.tenant} == {b.scope[0]}
        assert all(ch.is_valid for ch in bt.validate_batch(b))
        for m in b.members:
            key = f"{b.tenant}|{m.evidence_ref}"
            assert key not in seen and m.manifest_digest == digests[key]  # no duplicates; original reference
            seen.add(key)
        assert [m.admission_seq for m in b.members] == sorted(m.admission_seq for m in b.members)


def test_partition_policy_separates_streams_and_tenants():
    sc = sched(cap=2)
    for k, (t, s) in enumerate([("a", "x"), ("b", "x"), ("a", "y"), ("a", "x"), ("b", "x"), ("a", "y")]):
        sc.admit(item(k, 0, tenant=t, stream=s), 0)
    out = sc.step(0)
    assert sorted(b.scope for b in out) == [("a", "x", "e"), ("a", "y", "e"), ("b", "x", "e")]
    coarse = sched(cap=2, partition=())
    coarse.admit(item(0, 0, stream="x"), 0)
    coarse.admit(item(1, 0, stream="y"), 0)
    (b,) = coarse.step(0)
    assert b.scope == ("t",)


def test_hold_partial_reports_remaining_items():
    sc = sched(bt.FixedSizePolicy(5), cap=5)
    for k in range(3):
        sc.admit(item(k), 0)
    assert sc.close(0, final="HOLD_PARTIAL") == [] and len(sc.pending_refs()) == 3
    with pytest.raises(ValidationError):
        sc.close(0, final="DROP")


# ---------------------------------------------------- Merkle facts and tampering


def _one_batch(n=5):
    sc = sched(bt.FixedSizePolicy(n), cap=n)
    for k in range(n):
        sc.admit(item(k), 0)
    (b,) = sc.step(0)
    return sc, b


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13])
def test_batch_root_and_proofs_match_rfc9162_oracle(n):
    _, b = _one_batch(n)
    leaves = [m.manifest_digest for m in b.members]
    assert b.root == merkle_oracle.veritrace_root(leaves)
    assert all(list(b.proofs[i]) == merkle_oracle.path(i, leaves) for i in range(n))
    assert all(ch.is_valid for ch in bt.validate_batch(b))


def _bad(b, **kw):
    t = dataclasses.replace(b, **kw)
    return {ch.check: ch for ch in bt.validate_batch(t) if not ch.is_valid}


def test_validate_batch_detects_tampering():
    _, b = _one_batch(5)
    m = list(b.members)
    assert "batch_root" in _bad(b, root=h("r"))
    assert "batch_order" in _bad(b, members=(m[1], m[0], *m[2:]))
    assert "batch_order" in _bad(b, members=tuple(dataclasses.replace(x, admission_seq=10 - x.index) for x in m))
    dup = dataclasses.replace(m[1], evidence_ref=m[0].evidence_ref)
    assert "batch_unique_members" in _bad(b, members=(m[0], dup, *m[2:]))
    swapped = dataclasses.replace(m[2], manifest_digest=h("forged"))
    bad = _bad(b, members=(*m[:2], swapped, *m[3:]))
    assert {"batch_root", "batch_proofs"} <= set(bad)
    proofs = list(b.proofs)
    proofs[0] = (h("p"),) + proofs[0][1:]
    assert "batch_proofs" in _bad(b, proofs=tuple(proofs))
    assert "batch_proofs" in _bad(b, proofs=b.proofs[:-1])
    assert "batch_scope" in _bad(b, scope=("other", "s", "e"))
    (empty,) = bt.validate_batch(dataclasses.replace(b, members=()))
    assert empty.outcome is Outcome.INVALID


def test_trusted_binding_root_and_size():
    _, b = _one_batch(4)
    good = TrustedMerkleCheckpoint(b.tenant, b.batch_ref, 4, b.root, "SYNTHETIC")
    assert bt.verify_trusted_binding(b, good).is_valid
    assert bt.verify_trusted_binding(b, None).outcome is Outcome.MISSING
    cases = {"WRONG_CHAIN_IDENTITY": dataclasses.replace(good, batch_ref="other"),
             "TREE_SIZE_MISMATCH": dataclasses.replace(good, tree_size=5),
             "ROOT_MISMATCH": dataclasses.replace(good, root=h("x"))}
    for reason, cp in cases.items():
        r = bt.verify_trusted_binding(b, cp)
        assert (r.outcome, r.reason) == (Outcome.INVALID, reason)


# ---------------------------------------------------------------------- SM-03


def test_sm03_transition_table_is_closed():
    B = bt.BatchState
    assert bt.SM03[B.ANCHORED] == frozenset() and bt.SM03[B.REJECTED] == frozenset()
    _, b = _one_batch(2)
    assert b.state is B.QUEUED and [x[1] for x in b.history] == ["SEALED", "QUEUED"]
    for to in B:
        if to not in bt.SM03[B.QUEUED]:
            with pytest.raises(bt.InvalidTransition):
                dataclasses.replace(b, history=list(b.history)).transition(to, 1, "x")


def obs(b, kind, verified=True, **kw):
    args = dict(batch_id=b.batch_id, tenant=b.tenant, tree_size=b.tree_size, root=b.root, kind=kind,
                independently_verified=verified, observed_at=99, basis="SYNTHETIC observation")
    args.update(kw)
    return bt.AnchorObservation(**args)


def test_simulated_batch_is_never_anchored():
    sc, b = _one_batch(3)
    with pytest.raises(ValidationError, match="simulated"):
        sc.record_anchor_observation(obs(b, "MATCHED"))
    sc.record_simulated_confirmation(b.batch_id, 50)
    assert b.state is bt.BatchState.QUEUED and b.simulated_confirmation_at == 50
    assert b.projection()["simulated"] is True and b.projection()["state"] == "QUEUED"


def test_anchored_only_from_independent_exact_observation():
    sc = sched(bt.FixedSizePolicy(2), cap=2, simulated=False)
    sc.admit(item(0), 0)
    sc.admit(item(1), 0)
    (b,) = sc.step(0)
    with pytest.raises(ValidationError):
        sc.record_simulated_confirmation(b.batch_id, 1)
    with pytest.raises(ValidationError, match="independently"):
        sc.record_anchor_observation(obs(b, "MATCHED", verified=False))
    for kw in (dict(root=h("x")), dict(tree_size=3), dict(tenant="other")):
        with pytest.raises(ValidationError, match="match"):
            sc.record_anchor_observation(obs(b, "MATCHED", **kw))
    assert sc.record_anchor_observation(obs(b, "OUTAGE")) is bt.BatchState.BLOCKED
    sc.requeue(b.batch_id, 100)
    assert sc.record_anchor_observation(obs(b, "MATCHED")) is bt.BatchState.ANCHORED
    with pytest.raises(bt.InvalidTransition):
        sc.requeue(b.batch_id, 101)
    with pytest.raises(ValidationError):
        sc.record_anchor_observation(obs(b, "MATCHED", batch_id="nope"))


def test_rejection_creates_explicit_new_version_without_rebuild():
    sc = sched(bt.FixedSizePolicy(2), cap=2, simulated=False)
    sc.admit(item(0), 0)
    sc.admit(item(1), 0)
    (b,) = sc.step(0)
    with pytest.raises(bt.InvalidTransition):
        sc.new_version(b.batch_id, 1)
    assert sc.record_anchor_observation(obs(b, "REJECTED")) is bt.BatchState.REJECTED
    nb = sc.new_version(b.batch_id, 5)
    assert nb.batch_id.endswith("v2") and nb.version == 2 and (nb.members, nb.root) == (b.members, b.root)
    assert b.state is bt.BatchState.REJECTED and sc.conservation().conserved  # v1 counted once
    with pytest.raises(ValidationError):
        bt.AnchorObservation("b", "t", 1, b.root, "CONFIRMED", True, 0, "x")
    with pytest.raises(ValidationError):
        bt.AnchorObservation("b", "t", 1, b.root, "MATCHED", True, 0, "")


# ---------------------------------------------------------------- validation


@pytest.mark.parametrize("build", [
    lambda: bt.Limits(0, 10), lambda: bt.Limits(1, 0), lambda: bt.Limits(1, 1, ("tenant",)),
    lambda: bt.Limits(1, 1, ("stream", "stream")), lambda: bt.Limits(1, 1, ["stream"]),
    lambda: bt.FixedSizePolicy(0), lambda: bt.FixedTimePolicy(0),
    lambda: bt.AdaptiveDeadlinePolicy(-1, 0.0, 0.0), lambda: bt.AdaptiveDeadlinePolicy(1, -1.0, 0.0),
    lambda: bt.AdaptiveDeadlinePolicy(1, 1.0, float("nan")), lambda: bt.AdaptiveDeadlinePolicy(1, 1.0, 1.0, -1),
    lambda: bt.BatchScheduler(policy="p", limits=bt.Limits(1, 1), service_bound=0),
    lambda: bt.BatchScheduler(policy=bt.FixedSizePolicy(1), limits=bt.Limits(1, 1), service_bound=-1),
    lambda: bt.BatchScheduler(policy=bt.FixedSizePolicy(1), limits=bt.Limits(1, 1), service_bound=0, simulated=1),
    lambda: sched().step(1.5),
])
def test_invalid_configuration(build):
    with pytest.raises(ValidationError):
        build()


def test_policies_describe_experimental_parameters():
    d = bt.AdaptiveDeadlinePolicy(5, 2.0, 0.1, 1).describe()
    assert d["label"] == "EXPERIMENTAL_PARAMETERS" and d["serviceBound"] == 5
    assert bt.FixedSizePolicy(3).describe() == {"policy": "fixed-size", "size": 3}
    assert bt.FixedTimePolicy(7).describe() == {"policy": "fixed-time", "period": 7}


def test_scheduler_is_deterministic():
    rng = random.Random(5)
    spec = [(rng.randrange(5), rng.choice([None, 20, 40])) for _ in range(200)]

    def run():
        sc = sched(bt.AdaptiveDeadlinePolicy(3, 5.0, 0.5, 1), cap=7, s=3)
        sc.close(drive(sc, _items(spec)), final="SEAL_PARTIAL")
        return [(b.batch_id, b.root, b.sealed_at, b.trigger) for b in sc.batches.values()]
    assert run() == run()
