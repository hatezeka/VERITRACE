"""P26: Engine H boundary. Delayed, missing, reordered, duplicated, conflicting and unavailable stay distinct;
an absent heartbeat is never confirmed evidence loss (US-M14-002/003/004, SM-06)."""

from __future__ import annotations

import datetime as dt
import hashlib

import pytest
from soc_fixtures import T0, TA, TB, configure_stream, heartbeats

from veritrace.errors import Forbidden, NotVisible, StateNotReady
from veritrace_c02 import gaps as H
from veritrace_soc.missing import ARRIVAL_CLASS, GAP_CLASS, MissingEvidenceBoundary, StreamConfig


def d(x) -> str:
    return hashlib.sha256(repr(x).encode()).hexdigest()


def obs(p, a, seq, t, *, epoch="e1", ev=None, dig=None, source="src-auth"):
    return p.gaps.observe(a["wk"], source_id=source, stream_id="s1", epoch=epoch, sequence=seq,
                          evidence_id=ev or f"ev-{seq}", digest_hex=dig or d(("c", seq)),
                          receipt_time=t, observation_id=f"o-{seq}-{t.timestamp()}")


@pytest.fixture
def g(plat, A):
    configure_stream(plat, A)
    return plat


def at(s):
    return T0 + dt.timedelta(seconds=s)


class TestArrivalClassification:
    def test_every_engine_arrival_is_classified(self):
        assert set(ARRIVAL_CLASS) == set(H.Arrival) and set(GAP_CLASS) == set(H.GapState)
        assert {v for k, v in ARRIVAL_CLASS.items()} >= {"IN_ORDER", "GAP_OPENED", "REORDERED", "DELAYED",
                                                          "DUPLICATED", "CONFLICT", "UNAVAILABLE", "REJECTED"}

    def test_reordered_duplicated_conflict(self, g, A):
        assert obs(g, A, 0, at(0))["classification"] == "IN_ORDER"
        r = obs(g, A, 3, at(1))
        assert r["classification"] == "GAP_OPENED" and r["is_missing_evidence"] is False
        assert obs(g, A, 1, at(2))["classification"] == "REORDERED"  # before deadline: reorder, not delay
        assert obs(g, A, 1, at(3))["classification"] == "DUPLICATED"
        assert obs(g, A, 1, at(4), dig=d("other"))["classification"] == "CONFLICT"
        assert obs(g, A, 9, at(5), ev="ev-0")["classification"] == "CONFLICT"  # identity bound elsewhere

    def test_delayed_after_deadline_resolves_not_missing(self, g, A):
        heartbeats(g, A, T0, 2, every_s=30)
        obs(g, A, 0, at(0))
        obs(g, A, 2, at(1))
        r = obs(g, A, 1, at(100))  # past grace (120 s from basis? not yet evaluated) -> still pending fill
        assert r["classification"] in ("REORDERED", "DELAYED")
        assert [x["classification"] for x in g.gaps.gaps(A["an"])] == ["DELAYED_RESOLVED"]

    def test_unauthenticated_or_unknown_epoch_is_unavailable(self, g, A):
        g.gaps.register_epoch(A["cus"], source_id="src-auth", stream_id="s1", epoch="e-unauth", authenticated=False,
                              start_sequence=None, basis_ref=None, correlation_id="c")
        assert obs(g, A, 0, at(0), epoch="e-unauth")["classification"] == "UNAVAILABLE"
        assert obs(g, A, 0, at(0), epoch="never-registered")["classification"] == "UNAVAILABLE"
        assert obs(g, A, 0, at(0), source="no-profile")["classification"] == "UNAVAILABLE"
        assert g.gaps.gaps(A["an"]) == []


class TestConfirmationRequiresObservableBasis:
    def test_confirmed_only_with_health_clock_epoch(self, g, A):
        heartbeats(g, A, T0, 10)
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))
        assert g.gaps.evaluate(A["wk"], at(60)) == []  # within grace
        t = g.gaps.evaluate(A["wk"], at(200))
        assert [(x["to"], x["to_class"]) for x in t] == [("CONFIRMED_OBSERVABLE", "MISSING_CONFIRMED_OBSERVABLE")]
        assert g.gaps.gaps(A["an"])[0]["is_missing_evidence"] is True

    def test_absent_heartbeat_is_never_missing_evidence(self, g, A):
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))  # no heartbeat ever recorded
        t = g.gaps.evaluate(A["wk"], at(600))
        assert [(x["to"], x["reason"]) for x in t] == [("UNKNOWN", "HEALTH_UNKNOWN")]
        gaps = g.gaps.gaps(A["an"])
        assert gaps[0]["classification"] == "UNAVAILABLE_UNKNOWN" and gaps[0]["is_missing_evidence"] is False
        assert g.gaps.stream_health(A["an"], source_id="src-auth", stream_id="s1", now=at(600))["health"] == "UNKNOWN"

    def test_collector_silence_is_health_signal_only(self, g, A):
        heartbeats(g, A, T0, 1)  # heartbeats stop after one minute
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))
        t = g.gaps.evaluate(A["wk"], at(600))
        assert [(x["to"], x["reason"]) for x in t] == [("UNKNOWN", "COLLECTOR_SILENT")]
        h = g.gaps.stream_health(A["an"], source_id="src-auth", stream_id="s1", now=at(600))
        assert h["health"] == "SILENT" and "not evidence loss" in h["meaning"]

    def test_heartbeats_alone_never_create_gaps(self, g, A):
        heartbeats(g, A, T0, 30)
        assert g.gaps.evaluate(A["wk"], at(3600)) == [] and g.gaps.gaps(A["an"]) == []

    def test_unqualified_clock_holds_confirmation(self, plat, A):
        configure_stream(plat, A, clock_ok=False)
        heartbeats(plat, A, T0, 10)
        obs(plat, A, 0, at(0))
        obs(plat, A, 3, at(1))
        assert [x["reason"] for x in plat.gaps.evaluate(A["wk"], at(300))] == ["CLOCK_UNQUALIFIED"]

    def test_premature_confirmation_reopens(self, g, A):
        heartbeats(g, A, T0, 10)
        obs(g, A, 0, at(0))
        obs(g, A, 2, at(1))
        g.gaps.evaluate(A["wk"], at(200))
        r = obs(g, A, 1, at(300))
        assert r["classification"] == "DELAYED" and r["engine_arrival"] == "ACCEPTED_LATE_REOPENED"
        st = {x["state"] for x in g.gaps.gaps(A["an"])}
        assert "CONFIRMED_OBSERVABLE" not in st

    def test_service_emits_evidence_trust_signal_only_for_confirmed(self, g, A):
        heartbeats(g, A, T0, 10)
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))
        out = g.evaluate_gaps(A["wk"], at(200))
        assert len(out["signals"]) == 1
        det = g.repo.read(TA, "detection", out["signals"][0]["detection_id"])
        assert det["rule_id"] == "builtin.evidence-trust.confirmed-observable-gap" and det["family"] == \
            "EVIDENCE_TRUST"
        assert "Tail loss" in det["explanation"]

    def test_unknown_produces_availability_signal_not_loss(self, g, A):
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))
        out = g.evaluate_gaps(A["wk"], at(600))
        det = g.repo.read(TA, "detection", out["signals"][0]["detection_id"])
        assert det["rule_id"] == "builtin.telemetry.availability-unknown"
        assert det["uncertainty"]["level"] == "HIGH" and "Not evidence loss" in det["explanation"]

    def test_authenticated_reset_moves_old_gaps_to_unknown(self, g, A):
        heartbeats(g, A, T0, 10)
        obs(g, A, 0, at(0))
        obs(g, A, 4, at(1))
        g.gaps.register_epoch(A["cus"], source_id="src-auth", stream_id="s1", epoch="e2", authenticated=True,
                              start_sequence=0, basis_ref="restart-2", correlation_id="c")
        r = obs(g, A, 0, at(2), epoch="e2", ev="ev2-0", dig=d(("e2", 0)))
        assert r["epoch_transition"] == "AUTHENTICATED_RESET"
        assert {x["state"] for x in g.gaps.gaps(A["an"])} == {"UNKNOWN"}


class TestAdjudicationAndIsolation:
    def test_close_scope_and_revise_basis_authorized(self, g, A):
        obs(g, A, 0, at(0))
        obs(g, A, 3, at(1))
        g.gaps.evaluate(A["wk"], at(600))
        gid = g.gaps.gaps(A["an"])[0]["gap_id"]
        with pytest.raises(NotVisible):
            g.gaps.close_scope(A["an"], gid, reason="x", at=at(700), correlation_id="c")
        t = g.gaps.close_scope(A["cus"], gid, reason="collector decommissioned", at=at(700), correlation_id="c")
        assert t["to"] == "CLOSED_SCOPE"
        with pytest.raises(StateNotReady):
            g.gaps.close_scope(A["cus"], gid, reason="again", at=at(800), correlation_id="c")

    def test_tenant_isolation_in_engine_boundary(self, plat, A, B):
        configure_stream(plat, A)
        configure_stream(plat, B, tenant=TB)
        heartbeats(plat, A, T0, 10)
        obs(plat, A, 0, at(0))
        obs(plat, A, 3, at(1))
        obs(plat, B, 0, at(0))
        obs(plat, B, 5, at(1))
        tb_trans = plat.gaps.evaluate(B["wk"], at(200))
        assert [(x["to"], x["reason"]) for x in tb_trans] == [("UNKNOWN", "HEALTH_UNKNOWN")]
        assert all(x["gap_id"].startswith("gap:t-bravo/") for x in tb_trans)
        tb = [x["state"] for x in plat.gaps.gaps(B["an"])]
        ta_before = [x["state"] for x in plat.gaps.gaps(A["an"])]
        assert ta_before == ["PENDING"]  # B's evaluation never advanced A's gap
        assert all(x["scope"]["source_id"] == "src-auth" for x in plat.gaps.gaps(B["an"])) and tb
        gid_a = plat.gaps.gaps(A["an"])[0]["gap_id"]
        with pytest.raises(NotVisible):
            plat.gaps.close_scope(B["cus"], gid_a, reason="cross", at=at(300), correlation_id="c")
        assert plat.gaps.coverage(TB, "src-auth", T0, at(60))["reason"] == "HEALTH_UNKNOWN"
        assert plat.gaps.coverage(TA, "src-auth", at(10), at(60))["status"] == "PARTIAL"  # A's own open gap

    def test_configuration_requires_adjudicator_and_tenant(self, plat, A, B):
        cfg = StreamConfig(TA, "src", "s1", "pv", True, (60_000, 0, 0), H.FixedGracePolicy(1, "f"), True)
        with pytest.raises(Forbidden):
            plat.gaps.configure_stream(A["an"], cfg, correlation_id="c")
        from veritrace_soc.common import ValidationFailed
        with pytest.raises(ValidationFailed):
            plat.gaps.configure_stream(B["cus"], cfg, correlation_id="c")

    def test_coverage_statuses(self, plat, A):
        assert plat.gaps.coverage(TA, "src-auth", T0, at(60))["status"] == "NOT_OBSERVABLE"
        configure_stream(plat, A)
        assert plat.gaps.coverage(TA, "src-auth", T0, at(60))["reason"] == "HEALTH_UNKNOWN"
        heartbeats(plat, A, T0, 5)
        assert plat.gaps.coverage(TA, "src-auth", at(10), at(120))["status"] == "COMPLETE"
        assert plat.gaps.coverage(TA, "src-auth", at(10), at(3600))["status"] == "PARTIAL"
        configure_stream(plat, A, source="src-unseq", contiguous=False)
        assert "UNSEQUENCED_STREAM" in plat.gaps.coverage(TA, "src-unseq", T0, at(60))["reason"]

    def test_engine_boundary_signal_mapping(self):
        assert MissingEvidenceBoundary.signal_for({"to": "PENDING"}, {}) is None
        assert MissingEvidenceBoundary.signal_for({"to": "DELAYED_RESOLVED"}, {}) is None
