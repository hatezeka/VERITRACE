"""Engine J preparation (dry run only) and the corrected oracle for historical test-oracle defect F01-HT-01."""

from __future__ import annotations

import dataclasses
import hashlib
import random

import pytest
from conftest import SEED

from veritrace_c03 import batching as bt
from veritrace_f01 import j_dryrun as J


def h(x) -> bytes:
    return hashlib.sha256(repr(x).encode()).digest()


def item(i, arrival=0, deadline=None, *, tenant="t", stream="s", epoch="e", digest=None):
    return bt.BatchItem(tenant, f"ev-{i}", digest or h(("d", tenant, i)), arrival, deadline, None, stream, epoch)


POLICIES = {"size": lambda: bt.FixedSizePolicy(3), "time": lambda: bt.FixedTimePolicy(4),
            "adaptive": lambda: bt.AdaptiveDeadlinePolicy(2, 3.0, 1.0)}


def test_genuine_mode_cannot_be_constructed():
    with pytest.raises(J.GenuineWriteForbidden):
        J.DryRunBatcher(policy=bt.FixedSizePolicy(2), limits=bt.Limits(4, 100), service_bound=1, simulated=False)


def test_matched_anchor_observation_refused_before_engine():
    b = J.DryRunBatcher(policy=bt.FixedSizePolicy(2), limits=bt.Limits(2, 100), service_bound=1)
    b.admit(item(0), 0)
    b.admit(item(1), 0)
    (sb,) = b.step(0)
    obs = bt.AnchorObservation(sb.batch_id, sb.tenant, sb.tree_size, sb.root, "MATCHED", True, 5, "forged")
    with pytest.raises(J.GenuineWriteForbidden):
        b.record_anchor_observation(obs)
    assert sb.state is not bt.BatchState.ANCHORED


def test_write_plan_is_labelled_and_has_no_transport():
    b = J.DryRunBatcher(policy=bt.FixedSizePolicy(2), limits=bt.Limits(2, 100), service_bound=1)
    for i in range(5):
        b.admit(item(i, i), i)
        b.step(i)
    b.close(10, final="SEAL_PARTIAL")
    plan = b.write_plan()
    assert plan and all(w.label == "DRY_RUN_NOT_SUBMITTED" for w in plan)
    assert not any(hasattr(J, n) for n in ("dispatch", "submit", "send", "post"))


@pytest.mark.parametrize("which", sorted(POLICIES))
def test_property_dry_run_invariants_hold_for_every_policy(which):
    rnd = random.Random(SEED + 70 + len(which))
    for _ in range(150):
        b = J.DryRunBatcher(policy=POLICIES[which](), limits=bt.Limits(rnd.randint(1, 6), rnd.randint(5, 60)),
                            service_bound=rnd.randint(0, 5))
        now = 0
        for k in range(rnd.randint(1, 40)):
            now += rnd.randint(0, 4)
            b.admit(item(k, now, rnd.choice([None, rnd.randint(0, 40)]), stream=f"s{rnd.randint(0, 2)}",
                         tenant=f"t{rnd.randint(0, 1)}"), now)
            b.step(now)
        b.step(now + 100)
        b.close(now + 200, final="SEAL_PARTIAL")
        assert b.invariant_violations() == []
        assert b.scheduler.conservation().conserved


# ------------------------------------------------------------- F01-HT-01: corrected historical oracle
OPS_KINDS = ["admit", "dup", "conflict", "held", "step", "resolve"]


def test_corrected_conservation_oracle_including_the_historical_falsifying_case():
    """The historical test expected DUPLICATE whenever the identity had been admitted, without comparing the
    digest that was admitted. After a refused original and an admitted conflicting variant, re-submitting the
    original is a CONFLICT. Corrected oracle: DUPLICATE iff the admitted digest equals the candidate's."""
    rnd = random.Random(SEED + 80)
    hits = 0
    for _ in range(400):
        which = rnd.choice(sorted(POLICIES))
        sc = bt.BatchScheduler(policy=POLICIES[which](), limits=bt.Limits(rnd.randint(1, 5), rnd.randint(3, 40)),
                               service_bound=2, simulated=True)
        admitted: dict[str, bytes] = {}
        history: list[bt.BatchItem] = []
        now = k = 0
        for _ in range(rnd.randint(1, 60)):
            now += 1
            op = rnd.choice(OPS_KINDS)
            tn, st_, ep = rnd.randint(0, 3), rnd.randint(0, 2), rnd.randint(0, 2)
            if op in ("admit", "held"):
                it = bt.BatchItem(f"t{tn}", f"ev-{k}", h(("d", k)), now, 5, None,
                                  None if op == "held" else f"s{st_}", f"e{ep}")
                k += 1
                history.append(it)
                r = sc.admit(it, now)
                if r.status.accepted:
                    admitted[f"{it.tenant}|{it.evidence_ref}"] = it.manifest_digest
            elif op in ("dup", "conflict") and history:
                prev = history[tn % len(history)]
                cand = prev if op == "dup" else dataclasses.replace(prev, manifest_digest=h(("x", now)))
                key = f"{cand.tenant}|{cand.evidence_ref}"
                r = sc.admit(cand, now)
                if key in admitted:
                    want = bt.Admission.DUPLICATE if admitted[key] == cand.manifest_digest else bt.Admission.CONFLICT
                    assert r.status is want
                    hits += op == "dup" and want is bt.Admission.CONFLICT
                elif r.status.accepted:
                    admitted[key] = cand.manifest_digest
            elif op == "resolve":
                for t_, e_ in sc.held_refs()[:1]:
                    sc.resolve_held(t_, e_, stream=f"s{st_}")
            else:
                sc.step(now)
        sc.step(now + 100)
        sc.close(now + 200, final=rnd.choice(["SEAL_PARTIAL", "HOLD_PARTIAL"]))
        assert sc.conservation().conserved
    assert hits > 0  # the historically mis-predicted situation occurs and is now predicted correctly
