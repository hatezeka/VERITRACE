"""P25 unit tests: normalized events, source/asset attribution, rules and detections (US-M13-001/002)."""

from __future__ import annotations

import datetime as dt
import json

import pytest
from soc_fixtures import (RULE_BRUTE, RULE_FAIL, RULE_INTEGRITY, T0, TA, activate_rule, heartbeats, payload, profile,
                      raw)

from veritrace.errors import Forbidden, StateNotReady
from veritrace_soc.common import ValidationFailed
from veritrace_soc.events import RawRecord, SourceProfile, normalize
from veritrace_soc.rules import evaluate_event, evaluate_predicate, validate_definition


class TestNormalization:
    def test_fields_times_attribution_and_digest(self):
        p = profile()
        n = normalize(p, raw(TA, "o1", T0, payload(T0, 4)))
        assert n["status"] == "PARSED" and n["fields"]["source.ip"] == "192.0.2.7"
        assert n["fields"]["file.sha256"] is None  # absent in the record: stays None, never defaulted
        assert {"field": "file.sha256", "path": "sha", "code": "FIELD_ABSENT"} in n["parse_issues"]
        assert n["times"]["source_time"] == "2026-12-01T10:00:00Z" and n["times"]["clock_quality"] == "SYNCHRONIZED"
        assert n["attribution"] == {"source_id": "src-auth", "profile_id": "src-auth-json", "profile_version": "1",
                                    "collector_id": None, "asset_id": "asset-web-01", "asset_resolution": "RESOLVED"}
        assert n["stream"] == {"stream_id": "s1", "sequence": 4, "epoch": None}
        assert n["raw"]["digest"].startswith("sha256:")

    def test_partial_and_absent_fields_never_invented(self):
        n = normalize(profile(), raw(TA, "o1", T0, json.dumps({"type": "authentication", "ip": "not-an-ip"}).encode()))
        assert n["status"] == "PARTIAL"
        assert n["fields"]["source.ip"] is None and n["fields"]["event.outcome"] is None
        codes = {(i["field"], i["code"]) for i in n["parse_issues"]}
        assert ("source.ip", "INVALID_IP") in codes and ("event.outcome", "FIELD_ABSENT") in codes
        assert "PARTIAL_INPUT" in n["uncertainty"]["reasons"]
        assert n["times"]["clock_quality"] == "RECEIPT_ONLY" and n["times"]["effective_basis"] == "RECEIPT"

    def test_skew_and_unknown_clock(self):
        late = T0 + dt.timedelta(minutes=10)
        n = normalize(profile(), raw(TA, "o", late, payload(T0)))
        assert n["times"]["clock_quality"] == "SKEWED" and n["times"]["skew_ms"] == -600000
        assert n["times"]["effective_time"] == "2026-12-01T10:10:00Z"  # receipt time used when unqualified
        n = normalize(profile(clock="UNKNOWN"), raw(TA, "o", T0, payload(T0)))
        assert n["times"]["clock_quality"] == "UNKNOWN" and "TIMING_UNQUALIFIED" in n["uncertainty"]["reasons"]

    @pytest.mark.parametrize("body", [b"", b"[]", b"not json", b'{"a":1,"a":2}', b"\xef\xbb\xbf{}", b"{" * 100,
                                      b'{"x":' + b'[' * 30 + b']' * 30 + b'}', b"x" * (64 * 1024 + 1)])
    def test_unsupported_payloads_preserved_not_raised(self, body):
        n = normalize(profile(), raw(TA, "o", T0, body))
        assert n["status"] == "UNSUPPORTED" and all(v is None for v in n["fields"].values())

    def test_asset_unresolved(self):
        n = normalize(profile(), raw(TA, "o", T0, payload(T0, host="db-99")))
        assert n["attribution"]["asset_resolution"] == "UNRESOLVED" and n["attribution"]["asset_id"] is None
        assert "ASSET_UNRESOLVED" in n["uncertainty"]["reasons"]

    @pytest.mark.parametrize("bad", [
        dict(field_map={"no.such": "x"}), dict(field_map={"user.name": "a..b"}), dict(time_format="unix"),
        dict(clock_declared="GPS"), dict(skew_tolerance_ms=-1), dict(stream_id="s", sequence_path=None),
        dict(required_fields=("file.md5",))])
    def test_profile_validation(self, bad):
        base = profile().to_dict()
        base.update(bad)
        with pytest.raises(ValidationFailed):
            SourceProfile.from_dict(base).validate()


class TestIngest:
    def test_idempotent_duplicate_conflict_and_revision(self, ready, A):
        r1 = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert r1.outcome == "ACCEPTED" and r1.event["event_revision"] == 1
        r2 = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert r2.outcome == "DUPLICATE" and r2.event["event_id"] == r1.event["event_id"]
        r3 = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0, user="mallory")), correlation_id="c")
        assert r3.outcome == "CONFLICT" and r3.event["fields"]["user.name"] == "alice"  # original retained
        assert len(ready.repo.scan(TA, "event_conflict")) == 1
        ready.events.register_profile(A["mgr"], profile(version="2"), correlation_id="c")
        r4 = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert r4.outcome == "NEW_REVISION" and r4.event["event_revision"] == 2
        revs = sorted(ready.repo.scan(TA, "event", lambda e: e["event_id"] == r1.event["event_id"]),
                      key=lambda e: e["event_revision"])
        assert [e["state"] for e in revs] == ["SUPERSEDED", "CURRENT"] and revs[0]["superseded_by"] == 2

    def test_profile_version_is_immutable(self, ready, A):
        p = profile()
        changed = SourceProfile.from_dict({**p.to_dict(), "skew_tolerance_ms": 1})
        with pytest.raises(ValidationFailed):
            ready.events.register_profile(A["mgr"], changed, correlation_id="c")

    def test_no_profile_is_held_not_dropped(self, ready, A):
        with pytest.raises(StateNotReady):
            ready.events.ingest(A["wk"], raw(TA, "o", T0, payload(T0), source="src-unknown"), correlation_id="c")
        assert ready.audit.records(TA)[-1].outcome == "HELD"

    def test_outbox_intent_with_mutation(self, ready, A):
        ready.events.ingest(A["wk"], raw(TA, "o-9", T0, payload(T0, 0)), correlation_id="c")
        assert [w.kind for w in ready.repo.work(TA)] == ["SOC_DETECT_EVALUATE"]

    def test_query_states_scope_and_coverage(self, ready, A, clock):
        heartbeats(ready, A, T0, 10)
        for i in range(3):
            ready.events.ingest(A["wk"], raw(TA, f"o-{i}", T0 + dt.timedelta(seconds=i), payload(
                T0 + dt.timedelta(seconds=i), i)), correlation_id="c")
        q = ready.events.query(A["an"], start=T0, end=T0 + dt.timedelta(minutes=5), limit=2)
        assert len(q["items"]) == 2 and q["next_cursor"] and q["coverage"]["overall"] == "COMPLETE"
        q2 = ready.events.query(A["an"], start=T0, end=T0 + dt.timedelta(minutes=5), limit=2, cursor=q["next_cursor"])
        assert len(q2["items"]) == 1 and q2["next_cursor"] is None
        q3 = ready.events.query(A["an"], start=T0, end=T0 + dt.timedelta(minutes=5), filters={"user.name": "nobody"})
        assert q3["items"] == [] and q3["empty_result_meaning"] == "NO_MATCHING_EVENTS_IN_COMPLETE_COVERAGE"
        later = T0 + dt.timedelta(hours=2)
        q4 = ready.events.query(A["an"], start=later, end=later + dt.timedelta(minutes=5))
        assert q4["coverage"]["overall"] == "PARTIAL"
        assert q4["empty_result_meaning"] == "NOT_A_CLEAN_NEGATIVE_COVERAGE_INCOMPLETE"

    @pytest.mark.parametrize("kw", [dict(filters={"evil": 1}), dict(filters={"user.name": True}),
                                    dict(end=T0 + dt.timedelta(days=40)), dict(end=T0), dict(limit=0),
                                    dict(limit=201), dict(cursor="nope")])
    def test_query_input_validation(self, ready, A, kw):
        args = dict(start=T0, end=T0 + dt.timedelta(hours=1))
        args.update(kw)
        with pytest.raises(ValidationFailed):
            ready.events.query(A["an"], **args)


class TestRules:
    def test_valid_definition_canonical(self):
        canon, reasons = validate_definition(RULE_BRUTE)
        assert reasons == [] and canon["required_fields"] == ["event.outcome", "user.name"]

    @pytest.mark.parametrize("mut,reason", [
        ({"family": "MAGIC"}, "INVALID_FAMILY"), ({"severity": "SEVERE"}, "INVALID_SEVERITY"),
        ({"condition": {"field": "no.field", "op": "eq", "value": 1}}, "UNKNOWN_FIELD"),
        ({"condition": {"field": "user.name", "op": "regex", "value": ".*"}}, "UNKNOWN_OPERATOR"),
        ({"condition": {"field": "user.name", "op": "gt", "value": 1}}, "ORDERING_ON_NON_NUMERIC"),
        ({"condition": {"field": "source.ip", "op": "cidr", "value": "192.0.2.1/24"}}, "CIDR_VALUE"),
        ({"condition": {"all": []}}, "BOOLEAN_ARITY"),
        ({"condition": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {
            "field": "user.name", "op": "exists"}}}}}}}}}}}, "CONDITION_TOO_LARGE"),
        ({"dedup": {"key_fields": ["x"], "window_seconds": 10}}, "INVALID_DEDUP_KEYS"),
        ({"aggregate": {"group_by": ["user.name"], "window_seconds": 0, "threshold": 1}}, "INVALID_WINDOW"),
        ({"extra": 1}, "UNKNOWN_DEFINITION_KEY")])
    def test_invalid_rules_quarantined(self, plat, A, mut, reason):
        d = {**RULE_FAIL, **mut}
        r = plat.rules.prepare(A["an"], d, correlation_id="c")
        assert r["state"] == "QUARANTINED" and reason in r["quarantine_reasons"]
        with pytest.raises(StateNotReady):
            plat.rules.approve(A["mgr"], r["rule_id"], 1, expected_revision=r["revision"], correlation_id="c")

    def test_lifecycle_separation_of_duties_and_supersede(self, plat, A):
        r = plat.rules.prepare(A["an"], RULE_FAIL, correlation_id="c")
        with pytest.raises(Forbidden):  # analyst cannot approve at all
            plat.rules.approve(A["an"], "r-auth-fail", 1, expected_revision=r["revision"], correlation_id="c")
        mgr_as_preparer = plat.rules.prepare(A["an"], {**RULE_FAIL, "version": 2}, correlation_id="c")
        assert mgr_as_preparer["prepared_by"] == A["an"].principal_id
        v1 = activate_rule(plat, A, {**RULE_FAIL, "version": 3})
        v2 = activate_rule(plat, A, {**RULE_FAIL, "version": 4})
        assert plat.rules.get(A["an"], "r-auth-fail", 3)["state"] == "SUPERSEDED" and v2["state"] == "ACTIVE"
        assert v1["state"] == "ACTIVE"  # returned at activation time; history preserved
        with pytest.raises(ValidationFailed):
            plat.rules.prepare(A["an"], {**RULE_FAIL, "version": 4, "title": "changed"}, correlation_id="c")

    def test_manager_cannot_self_approve(self, plat, A):
        from veritrace_soc.model import Actor
        both = Actor("t-alpha:both", TA, ("ACT-ANALYST", "ACT-SOC-MANAGER"))
        r = plat.rules.prepare(both, RULE_FAIL, correlation_id="c")
        with pytest.raises(Forbidden):
            plat.rules.approve(both, "r-auth-fail", 1, expected_revision=r["revision"], correlation_id="c")

    def test_three_valued_evaluation(self):
        canon, _ = validate_definition(RULE_INTEGRITY)
        ev = {"attribution": {"source_id": "s"}, "status": "PARSED", "fields": {"integrity.outcome": "INVALID"}}
        assert evaluate_event(canon, ev).outcome == "MATCHED"
        ev["fields"] = {"integrity.outcome": "VALID"}
        assert evaluate_event(canon, ev).outcome == "NOT_MATCHED"
        ev["fields"] = {"integrity.outcome": None}
        r = evaluate_event(canon, ev)
        assert r.outcome == "MISSING_FIELDS" and r.missing_fields == ("integrity.outcome",)
        ev["status"] = "UNSUPPORTED"
        assert evaluate_event(canon, ev).outcome == "INDETERMINATE"
        m: set = set()
        assert evaluate_predicate({"any": [{"field": "a", "op": "eq", "value": 1}, {"field": "b", "op": "eq",
                                                                                   "value": 1}]}, {"b": 1}, m) is True
        assert evaluate_predicate({"all": [{"field": "a", "op": "eq", "value": 1}, {"field": "b", "op": "eq",
                                                                                   "value": 2}]}, {"b": 1}, m) is False

    def test_event_detection_alert_chain(self, ready, A):
        r = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        dets = ready.repo.scan(TA, "detection")
        assert len(dets) == 1 and dets[0]["outcome"] == "MATCHED" and dets[0]["inputs"][0]["ref_id"] == \
            r.event["event_id"]
        ev = ready.repo.read(TA, "evaluation", f"{r.event['event_id']}#1")
        assert ev["rules"]["r-auth-fail@1"]["outcome"] == "MATCHED"
        assert len(ready.repo.scan(TA, "alert")) == 1 and ready.repo.scan(TA, "incident") == []

    def test_missing_field_detection_is_indeterminate_not_alert(self, ready, A):
        ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0, outcome=None)), correlation_id="c")
        dets = ready.repo.scan(TA, "detection")
        assert [d["outcome"] for d in dets] == ["MISSING_FIELDS"] and ready.repo.scan(TA, "alert") == []

    def test_window_aggregate_and_coverage_negative(self, ready, A, clock):
        activate_rule(ready, A, RULE_BRUTE)
        heartbeats(ready, A, T0, 10)
        for i in range(3):
            ready.events.ingest(A["wk"], raw(TA, f"o-{i}", T0 + dt.timedelta(seconds=i), payload(
                T0 + dt.timedelta(seconds=i), i)), correlation_id="c")
        res = ready.detections.evaluate_window(A["wk"], "r-brute", 1, T0, T0 + dt.timedelta(minutes=10),
                                               correlation_id="c")
        assert res["groups"] == [{"group": {"user.name": "alice"}, "outcome": "MATCHED", "count": 3}]
        assert len(res["alerts"]) == 1
        later = T0 + dt.timedelta(hours=3)  # no heartbeats -> coverage not complete -> no clean negative
        res = ready.detections.evaluate_window(A["wk"], "r-brute", 1, later, later + dt.timedelta(minutes=10),
                                               correlation_id="c")
        assert res["window_without_groups"] == "INDETERMINATE"

    def test_group_below_threshold_is_indeterminate_without_coverage(self, ready, A):
        activate_rule(ready, A, RULE_BRUTE)
        later = T0 + dt.timedelta(hours=5)  # no heartbeats here: coverage is not COMPLETE
        for i in range(2):
            t = later + dt.timedelta(seconds=i)
            ready.events.ingest(A["wk"], raw(TA, f"late-{i}", t, payload(t, 100 + i)), correlation_id="c")
        res = ready.detections.evaluate_window(A["wk"], "r-brute", 1, later, later + dt.timedelta(minutes=10),
                                               correlation_id="c")
        assert res["groups"] == [{"group": {"user.name": "alice"}, "outcome": "INDETERMINATE", "count": 2}]
        heartbeats(ready, A, later - dt.timedelta(minutes=1), 15)
        ok = later + dt.timedelta(minutes=1)
        res = ready.detections.evaluate_window(A["wk"], "r-brute", 1, ok, ok + dt.timedelta(minutes=5),
                                               correlation_id="c")
        assert res["window_without_groups"] in ("NOT_MATCHED", "INDETERMINATE")

    def test_window_bounds_enforced(self, ready, A):
        activate_rule(ready, A, RULE_BRUTE)
        with pytest.raises(ValidationFailed):
            ready.detections.evaluate_window(A["wk"], "r-brute", 1, T0, T0 + dt.timedelta(hours=1),
                                             correlation_id="c")
