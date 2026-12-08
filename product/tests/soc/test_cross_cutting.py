"""Cross-cutting qualification: authorization matrix, tenant isolation, concurrency, audit chain and frontend
projections (BR-F03-06)."""

from __future__ import annotations

import datetime as dt
import json
import threading

import pytest
from soc_fixtures import RULE_FAIL, T0, TA, TB, activate_rule, actors, payload, profile, raw

from veritrace.errors import Conflict, Forbidden, NotVisible
from veritrace.permissions import matrix
from veritrace_soc import authz, projections
from veritrace_soc.store import StaleRevision
from test_p27_cti import IND, env

ROLES = ["ACT-SOC-MANAGER", "ACT-ANALYST", "ACT-INCIDENT", "ACT-FORENSIC", "ACT-CUSTODIAN", "ACT-CTI", "ACT-AUDITOR",
         "ACT-ORG-ADMIN", "ACT-COLLECTOR", "ACT-WORKER", "ACT-INTEGRATION", "ACT-VERIFIER", "ACT-PLATFORM"]


class TestAuthorizationMatrix:
    def test_every_operation_is_grantable_and_canonical(self):
        grants = matrix()
        for op, (cap, verbs) in authz.SOC_OPERATIONS.items():
            assert any((r, cap, v) in grants for r in ROLES for v in verbs), op

    def test_role_operation_table_snapshot(self):
        table = {r: authz.operations_for([r]) for r in ROLES}
        assert "bcbcti.share.approve" not in table["ACT-CTI"] and "bcbcti.share.request" in table["ACT-CTI"]
        assert "incident.close.approve" in table["ACT-SOC-MANAGER"] and "incident.close.approve" not in \
            table["ACT-INCIDENT"]
        assert table["ACT-PLATFORM"] == [] and "soc.alert.read" not in table["ACT-AUDITOR"]
        assert all(not op.startswith(("soc.alert.triage", "incident.manage")) for op in table["ACT-WORKER"])
        # no operation anywhere performs a BCBCTI write
        assert not any("submit" in op or "dispatch" in op for op in authz.SOC_OPERATIONS)

    @pytest.mark.parametrize("role", ROLES)
    def test_collection_ops_deny_with_403(self, plat, role):
        from veritrace_soc.model import Actor
        a = Actor(f"{TA}:x", TA, (role,))
        if not authz.allowed([role], "soc.alert.read"):
            with pytest.raises(Forbidden):
                plat.alerts.list(a)
        if not authz.allowed([role], "cti.prepare"):
            with pytest.raises(Forbidden):
                plat.cti.create_collection(a, collection_id="c", name="n", classification="TLP:RED",
                                           correlation_id="c")


class TestTenantIsolation:
    def test_no_cross_tenant_read_or_write(self, ready, A, B):
        ra = ready.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        rb = ready.events.ingest(B["wk"], raw(TB, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert ra.event["event_id"] != rb.event["event_id"]  # identity is tenant-qualified
        alert_a = ready.repo.scan(TA, "alert")[0]
        with pytest.raises(NotVisible):
            ready.events.get(B["an"], ra.event["event_id"])
        with pytest.raises(NotVisible):
            ready.alerts.get(B["an"], alert_a["alert_id"])
        with pytest.raises(NotVisible):
            ready.alerts.triage(B["an"], alert_a["alert_id"], category="OTHER", priority="P4", reason="x",
                                scope_evidence=[{"kind": "EVIDENCE", "ref_id": "e"}], expected_revision=1,
                                correlation_id="c")
        q = ready.events.query(B["an"], start=T0, end=T0 + dt.timedelta(hours=1))
        assert [e["tenant_id"] for e in q["items"]] == [TB]
        inc = ready.incidents.open(A["an"], title="A", trigger=[{"kind": "EVIDENCE", "ref_id": "e"}],
                                   correlation_id="c")
        with pytest.raises(NotVisible):
            ready.incidents.get(B["inc"], inc["incident_id"])
        with pytest.raises(NotVisible):  # cannot escalate own alert into a foreign incident
            ab = ready.repo.scan(TB, "alert")[0]
            ab = ready.alerts.triage(B["an"], ab["alert_id"], category="OTHER", priority="P4", reason="x",
                                     scope_evidence=[{"kind": "EVIDENCE", "ref_id": "e"}],
                                     expected_revision=ab["revision"], correlation_id="c")
            ready.alerts.escalate(B["an"], ab["alert_id"], incident_id=inc["incident_id"], reason="x",
                                  expected_revision=ab["revision"], correlation_id="c")

    def test_tenant_mismatch_inputs_refused(self, ready, A, B):
        from veritrace_soc.common import ValidationFailed
        with pytest.raises(ValidationFailed):
            ready.events.ingest(A["wk"], raw(TB, "o", T0, payload(T0)), correlation_id="c")
        with pytest.raises(ValidationFailed):
            ready.events.register_profile(A["mgr"], profile(TB), correlation_id="c")
        ev = ready.events.ingest(B["wk"], raw(TB, "o", T0, payload(T0, 0)), correlation_id="c").event
        with pytest.raises(NotVisible):
            ready.detections.evaluate_event(A["wk"], ev, correlation_id="c")
        with pytest.raises(NotVisible):
            ready.matches.correlate_event(A["wk"], ev)

    def test_audit_chains_are_per_tenant_and_valid(self, ready, A, B):
        ready.events.ingest(A["wk"], raw(TA, "o", T0, payload(T0, 0)), correlation_id="c")
        va, vb = ready.audit.verify(TA), ready.audit.verify(TB)
        assert va["valid"] and vb["valid"] and va["head"] != vb["head"]
        assert all(r.tenant_id == TA for r in ready.audit.records(TA))

    def test_audit_tamper_detected(self, ready, A):
        ready.events.ingest(A["wk"], raw(TA, "o", T0, payload(T0, 0)), correlation_id="c")
        recs = ready.audit._chains[TA]
        import dataclasses
        recs[2] = dataclasses.replace(recs[2], outcome="FORGED")
        assert ready.audit.verify(TA) == {"valid": False, "entries": len(recs), "first_invalid_seq": 3}


class TestConcurrency:
    def test_concurrent_ingest_same_observation_single_event(self, ready, A):
        out, errs = [], []

        def go():
            try:
                out.append(ready.events.ingest(A["wk"], raw(TA, "o-same", T0, payload(T0, 0)),
                                               correlation_id="c").outcome)
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        ths = [threading.Thread(target=go) for _ in range(16)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        assert not errs and sorted(out) == ["ACCEPTED"] + ["DUPLICATE"] * 15
        assert len(ready.repo.scan(TA, "event")) == 1 and len(ready.repo.scan(TA, "alert")) == 1

    def test_concurrent_triage_exactly_one_wins(self, ready, A):
        ready.events.ingest(A["wk"], raw(TA, "o", T0, payload(T0, 0)), correlation_id="c")
        al = ready.repo.scan(TA, "alert")[0]
        wins, stale = [], []
        barrier = threading.Barrier(12)

        def go(i):
            barrier.wait()
            try:
                ready.alerts.triage(A["an"], al["alert_id"], category="OTHER", priority="P4", reason=f"r{i}",
                                    scope_evidence=[{"kind": "EVIDENCE", "ref_id": "e"}],
                                    expected_revision=al["revision"], correlation_id="c")
                wins.append(i)
            except StaleRevision:
                stale.append(i)
        ths = [threading.Thread(target=go, args=(i,)) for i in range(12)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        assert len(wins) == 1 and len(stale) == 11
        assert len([h for h in ready.alerts.get(A["an"], al["alert_id"])["history"] if h["to"] == "TRIAGED"]) == 1

    def test_concurrent_distinct_ingest_dedups_to_one_alert(self, ready, A):
        def go(i):
            t = T0 + dt.timedelta(seconds=i)
            ready.events.ingest(A["wk"], raw(TA, f"o-{i}", t, payload(t, i)), correlation_id="c")
        ths = [threading.Thread(target=go, args=(i,)) for i in range(40)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        alerts = ready.repo.scan(TA, "alert")
        assert len(alerts) == 1 and alerts[0]["occurrences"] == 40 and len(ready.repo.scan(TA, "detection")) == 40

    def test_concurrent_cti_activation_single_active(self, plat, A):
        plat.cti.create_collection(A["cti"], collection_id="col", name="n", classification="TLP:AMBER",
                                   correlation_id="c")
        keys = [plat.cti.receive(A["cti"], collection_id="col", envelope=env({**IND, "modified": f"2026-12-0{i}T00:00:00.000Z"}),
                                 source_id="s", assertion_kind="REPORTED_INDICATOR", correlation_id="c")["items"][0]["key"]
                for i in range(1, 6)]
        errs = []

        def go(k):
            try:
                plat.cti.activate(A["cus"], k, policy_ref="p", reason="r", expected_revision=1, correlation_id="c")
            except Exception as e:  # noqa: BLE001
                errs.append(type(e).__name__)
        ths = [threading.Thread(target=go, args=(k,)) for k in keys]
        [t.start() for t in ths]
        [t.join() for t in ths]
        states = [r["state"] for r in plat.cti.versions(A["an"], "col", IND["id"])]
        assert states.count("ACTIVE") == 1 and states[-1] in ("ACTIVE", "ACCEPTED")
        assert set(errs) <= {"StateNotReady"}

    def test_repository_port_enforces_expected_revision(self, plat):
        with plat.repo.transaction(TA) as tx:
            tx.insert("x", "k", {"a": 1})
        for bad in (2, 0, None, True, "1"):
            with pytest.raises(StaleRevision):
                with plat.repo.transaction(TA) as tx:
                    tx.update("x", "k", {"a": 9}, expected_revision=bad)
        with plat.repo.transaction(TA) as tx:
            assert tx.update("x", "k", {"a": 2}, expected_revision=1)["revision"] == 2
        assert plat.repo.read(TA, "x", "k") == {"a": 2, "revision": 2}
        with pytest.raises(RuntimeError):  # an exception inside a transaction commits nothing
            with plat.repo.transaction(TA) as tx:
                tx.update("x", "k", {"a": 3}, expected_revision=2)
                tx.enqueue("CTI_CORRELATE", "k")
                raise RuntimeError
        assert plat.repo.read(TA, "x", "k")["a"] == 2 and plat.repo.work(TA) == []

    def test_duplicate_insert_conflict(self, plat):
        with plat.repo.transaction(TA) as tx:
            tx.insert("x", "k", {"a": 1})
        with pytest.raises(Conflict):
            with plat.repo.transaction(TA) as tx:
                tx.insert("x", "k", {"a": 2})
        assert plat.repo.read(TA, "x", "k")["a"] == 1


class TestProjections:
    def _walk(self, v, path=""):
        if isinstance(v, dict):
            for k, x in v.items():
                yield from self._walk(x, f"{path}.{k}")
        elif isinstance(v, list):
            for x in v:
                yield from self._walk(x, path + "[]")
        else:
            yield path, v

    def test_indicator_values_are_data_and_fields_are_separate(self, ready, A):
        ready.cti.create_collection(A["cti"], collection_id="col-1", name="P", classification="TLP:AMBER",
                                    correlation_id="c")
        k = ready.cti.receive(A["cti"], collection_id="col-1", envelope=env({**IND, "pattern":
                              "[url:value = 'http://malicious.invalid/x'] OR [ipv4-addr:value = '192.0.2.7']"}),
                              source_id="s", assertion_kind="REPORTED_INDICATOR", correlation_id="c")["items"][0]["key"]
        rec = ready.repo.read(TA, "cti_object", k)
        ready.cti.activate(A["cus"], k, policy_ref="p", reason="r", expected_revision=rec["revision"],
                           correlation_id="c")
        ready.events.ingest(A["wk"], raw(TA, "o", T0, payload(T0, 0)), correlation_id="c")
        views = [projections.cti_view(ready.cti.get(A["an"], k))]
        views += [projections.match_view(m) for m in ready.repo.scan(TA, "intel_match")]
        views += [projections.alert_view(a) for a in ready.repo.scan(TA, "alert")]
        views += [projections.detection_view(d) for d in ready.repo.scan(TA, "detection")]
        for v in views:
            keys = [p for p, _ in self._walk(v)]
            assert not any(p.rsplit(".", 1)[-1] in ("href", "link", "url") for p in keys)
            for p, val in self._walk(v):
                if isinstance(val, str) and val.startswith("http"):
                    assert p.endswith(".value") and v.get("entity") in ("CTI_OBJECT", "INTELLIGENCE_MATCH")
        a = projections.alert_view(ready.repo.scan(TA, "alert")[0])
        assert {"severity", "severity_basis", "uncertainty"} <= set(a) and a["not_a_confirmed_incident"]
        m = projections.match_view(ready.repo.scan(TA, "intel_match")[0])
        assert m["observable"]["value"]["render"] == "TEXT_ONLY" and m["not_proof_of_compromise"]
        e = projections.event_view(ready.repo.scan(TA, "event")[0])
        assert {"source_attribution", "uncertainty", "times"} <= set(e) and e["entity"] == "EVENT"
        assert len({v["entity"] for v in views}) == 4

    def test_query_view_never_empty_when_coverage_partial(self, ready, A):
        q = ready.events.query(A["an"], start=T0 + dt.timedelta(days=2), end=T0 + dt.timedelta(days=2, hours=1))
        v = projections.event_query_view(q)
        assert v["status"] == "partial" and v["missing_parts"] == ["COVERAGE_INCOMPLETE"]
        assert projections.incidents_unavailable()["status"] == "unavailable"

    def test_share_views_declare_kind_and_no_submission(self, plat):
        s = {"intent_id": "i", "state": "BLOCKED", "reason": "GENUINE_WRITE_NOT_AUTHORIZED",
             "upstream_kind": "RECORDED_GENUINE_REPLAY", "upstream": {}, "items": [], "audience": [],
             "envelope_digest": None, "requested_by": "a", "approved_by": "b", "external_writes": 0, "history": []}
        v = projections.share_view(s)
        assert v["genuine_submission_performed"] is False and v["upstream_kind"] == "RECORDED_GENUINE_REPLAY"
        json.dumps(v)
