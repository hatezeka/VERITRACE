"""P25 lifecycle tests: alert dedup/correlation (SM-08) and incidents (SM-09), authorized review and reopening."""

from __future__ import annotations

import datetime as dt
import itertools

import pytest
from soc_fixtures import T0, TA, payload, raw

from veritrace.errors import Forbidden, NotVisible, StateNotReady
from veritrace_soc import alerts as AL
from veritrace_soc import incidents as INC
from veritrace_soc.common import ValidationFailed
from veritrace_soc.store import StaleRevision

# Literal transcriptions of docs/product/STATE_MACHINE_SPECIFICATION.md (independent of the implementation tables)
SM08 = {("OPEN", "TRIAGED"), ("TRIAGED", "ESCALATED"), ("TRIAGED", "CLOSED"), ("ESCALATED", "CLOSED"),
        ("CLOSED", "REOPENED"), ("REOPENED", "TRIAGED")}
SM09 = {("OPEN", "TRIAGE"), ("TRIAGE", "INVESTIGATING"), ("INVESTIGATING", "REVIEW"), ("INVESTIGATING", "HOLD"),
        ("REVIEW", "CLOSED"), ("REVIEW", "INVESTIGATING"), ("REVIEW", "HOLD"), ("CLOSED", "REOPENED"),
        ("REOPENED", "INVESTIGATING"), ("HOLD", "INVESTIGATING"), ("HOLD", "REVIEW")}
SM08_STATES = ("OPEN", "TRIAGED", "ESCALATED", "CLOSED", "REOPENED")
SM09_STATES = ("OPEN", "TRIAGE", "INVESTIGATING", "REVIEW", "HOLD", "CLOSED", "REOPENED")

EV = [{"kind": "EVIDENCE", "ref_id": "ev-1", "version": "1", "digest": "sha256:" + "a" * 64, "owner": "MEC03"}]
FX = [{"kind": "FORENSIC_EXAMINATION", "ref_id": "exam-7", "version": "3", "owner": "MEC05",
       "note": "pending independent review"}]


def ingest(p, a, n, user="alice", start=0, minutes=0):
    out = []
    for i in range(start, start + n):
        t = T0 + dt.timedelta(minutes=minutes, seconds=i)
        out.append(p.events.ingest(a["wk"], raw(TA, f"o-{user}-{i}", t, payload(t, i, user=user)), correlation_id="c"))
    return out


class TestAlertCorrelation:
    def test_dedup_attaches_references_only(self, ready, A):
        ingest(ready, A, 5)
        alerts = ready.repo.scan(TA, "alert")
        assert len(alerts) == 1
        a = alerts[0]
        assert a["occurrences"] == 5 and len(a["detections"]) == 5 and len(a["events"]) == 5
        assert a["severity"] == "MEDIUM" and a["uncertainty"]["level"] in ("LOW", "MODERATE")

    def test_distinct_key_and_window_make_distinct_alerts(self, ready, A):
        ingest(ready, A, 2, user="alice")
        ingest(ready, A, 2, user="bob")
        ingest(ready, A, 1, user="alice", start=50, minutes=61)  # next dedup bucket
        assert len(ready.repo.scan(TA, "alert")) == 3

    def test_redelivered_detection_is_idempotent(self, ready, A):
        r = ingest(ready, A, 1)[0]
        det = ready.repo.scan(TA, "detection")[0]
        out = ready.alerts.correlate(A["wk"], det)
        assert out["outcome"] == "DUPLICATE_DETECTION" and out["alert"]["occurrences"] == 1
        assert r.outcome == "ACCEPTED"

    def test_closed_alert_collects_reopen_candidate(self, ready, A):
        ingest(ready, A, 1)
        a = ready.repo.scan(TA, "alert")[0]
        a = ready.alerts.triage(A["an"], a["alert_id"], category="AUTHENTICATION", priority="P3", reason="looked",
                                scope_evidence=EV, expected_revision=a["revision"], correlation_id="c")
        a = ready.alerts.close(A["an"], a["alert_id"], disposition="FALSE_POSITIVE", reason="test user",
                               expected_revision=a["revision"], correlation_id="c")
        ingest(ready, A, 1, start=10)
        a = ready.alerts.get(A["an"], a["alert_id"])
        assert a["state"] == "CLOSED" and len(a["reopen_candidates"]) == 1 and a["occurrences"] == 1


class TestAlertLifecycle:
    def _alert(self, p, a):
        ingest(p, a, 1)
        return p.repo.scan(TA, "alert")[0]

    def test_full_path_with_escalation_and_reopen(self, ready, A):
        a = self._alert(ready, A)
        a = ready.alerts.triage(A["an"], a["alert_id"], category="AUTHENTICATION", priority="P2", reason="r",
                                scope_evidence=EV, expected_revision=a["revision"], correlation_id="c")
        inc = ready.incidents.open(A["inc"], title="Brute force", trigger=EV, alert_ids=[a["alert_id"]],
                                   correlation_id="c")
        a = ready.alerts.escalate(A["an"], a["alert_id"], incident_id=inc["incident_id"], reason="needs case",
                                  expected_revision=a["revision"], correlation_id="c")
        with pytest.raises(ValidationFailed):  # escalated alert closes only with the linked incident disposition
            ready.alerts.close(A["mgr"], a["alert_id"], disposition="ESCALATED_INCIDENT_RESOLVED", reason="x",
                               expected_revision=a["revision"], correlation_id="c")
        a = ready.alerts.close(A["mgr"], a["alert_id"], disposition="ESCALATED_INCIDENT_RESOLVED", reason="case done",
                               expected_revision=a["revision"], correlation_id="c",
                               incident_disposition_ref={"kind": "REVIEW", "ref_id": inc["incident_id"]})
        with pytest.raises(ValidationFailed):
            ready.alerts.reopen(A["an"], a["alert_id"], grounds=[], reason="no", expected_revision=a["revision"],
                                correlation_id="c")
        a = ready.alerts.reopen(A["an"], a["alert_id"], grounds=EV, reason="new evidence",
                                expected_revision=a["revision"], correlation_id="c")
        assert a["state"] == "REOPENED" and a["disposition"] is None
        assert a["history"][-1]["previous_disposition"]["value"] == "ESCALATED_INCIDENT_RESOLVED"
        a = ready.alerts.retriage(A["an"], a["alert_id"], reason="again", expected_revision=a["revision"],
                                  correlation_id="c")
        assert [h["to"] for h in a["history"]] == ["OPEN", "TRIAGED", "ESCALATED", "CLOSED", "REOPENED", "TRIAGED"]

    def test_implementation_table_equals_specification(self):
        assert {(f, t) for f, ts in AL.TRANSITIONS.items() for t in ts} == SM08 and AL.STATES == SM08_STATES

    @pytest.mark.parametrize("frm,to", [(f, t) for f, t in itertools.product(SM08_STATES, SM08_STATES)
                                        if (f, t) not in SM08])
    def test_every_invalid_transition_refused(self, ready, A, frm, to):
        a = self._alert(ready, A)
        a["state"] = frm
        with ready.repo.transaction(TA) as tx:
            a = tx.update("alert", a["alert_id"], a, expected_revision=a["revision"])
        with pytest.raises(StateNotReady):
            ready.alerts._transition(A["an"], a["alert_id"], to, expected_revision=a["revision"], reason="x",
                                     correlation_id="c")

    def test_stale_revision_and_authorization(self, ready, A):
        a = self._alert(ready, A)
        ready.alerts.triage(A["an"], a["alert_id"], category="OTHER", priority="P4", reason="r", scope_evidence=EV,
                            expected_revision=a["revision"], correlation_id="c")
        with pytest.raises(StaleRevision):
            ready.alerts.close(A["an2"], a["alert_id"], disposition="FALSE_POSITIVE", reason="stale",
                               expected_revision=a["revision"], correlation_id="c")
        with pytest.raises(NotVisible):  # ACT-INCIDENT may read alerts (CAP-14-01 read), never close them
            ready.alerts.close(A["inc"], a["alert_id"], disposition="FALSE_POSITIVE", reason="x",
                               expected_revision=a["revision"] + 1, correlation_id="c")
        assert ready.alerts.get(A["inc"], a["alert_id"])["state"] == "TRIAGED"
        with pytest.raises(NotVisible):  # the matrix grants ACT-AUDITOR no CAP-14-01 verb
            ready.alerts.get(A["aud"], a["alert_id"])


class TestIncidents:
    def _case(self, p, a):
        return p.incidents.open(a["an"], title="Case", trigger=EV, correlation_id="c")

    def _to_review(self, p, a):
        i = self._case(p, a)
        i = p.incidents.triage(a["inc"], i["incident_id"], assignees=[a["inc"].principal_id], reason="assign",
                               expected_revision=i["revision"], correlation_id="c")
        i = p.incidents.start_investigation(a["inc"], i["incident_id"], reason="go", expected_revision=i["revision"],
                                            correlation_id="c")
        i = p.incidents.add_finding(a["for"], i["incident_id"], statement="Exam 7 shows altered log", basis="OBSERVED",
                                    evidence=FX, uncertainty_reasons=["TIMING_UNQUALIFIED"],
                                    expected_revision=i["revision"], correlation_id="c")
        return p.incidents.submit_review(a["inc"], i["incident_id"], reason="ready", expected_revision=i["revision"],
                                         correlation_id="c")

    def test_review_close_reopen_preserves_history(self, ready, A):
        i = self._to_review(ready, A)
        assert i["findings"][0]["evidence"][0]["owner"] == "MEC05" and i["findings"][0]["review_status"] == "UNREVIEWED"
        with pytest.raises(NotVisible):  # investigator lacks CAP-15-02 approve: uniform resource-scoped 404 (MEC05)
            ready.incidents.close(A["inc"], i["incident_id"], disposition="CONFIRMED_INCIDENT", reason="x",
                                  expected_revision=i["revision"], correlation_id="c")
        i = ready.incidents.close(A["mgr"], i["incident_id"], disposition="CONFIRMED_INCIDENT", reason="reviewed",
                                  expected_revision=i["revision"], correlation_id="c")
        assert i["state"] == "CLOSED" and i["decisions"][0]["case_revision"] == 1
        assert i["findings"][0]["review_status"] == "REVIEWED"
        i = ready.incidents.reopen(A["inc"], i["incident_id"], grounds=[{"kind": "REVIEW", "ref_id": "rev-2"}],
                                   reason="new review", expected_revision=i["revision"], correlation_id="c")
        assert i["case_revision"] == 2 and i["decisions"][0]["disposition"] == "CONFIRMED_INCIDENT"
        i = ready.incidents.resume_after_reopen(A["inc"], i["incident_id"], reason="continue",
                                                expected_revision=i["revision"], correlation_id="c")
        assert i["state"] == "INVESTIGATING"

    def test_self_review_refused(self, ready, A):
        from veritrace_soc.model import Actor
        dual = Actor("t-alpha:dual", TA, ("ACT-INCIDENT", "ACT-SOC-MANAGER"))
        i = self._case(ready, A)
        i = ready.incidents.triage(dual, i["incident_id"], assignees=["x"], reason="r", expected_revision=i["revision"],
                                   correlation_id="c")
        i = ready.incidents.start_investigation(dual, i["incident_id"], reason="r", expected_revision=i["revision"],
                                                correlation_id="c")
        i = ready.incidents.add_finding(dual, i["incident_id"], statement="s", basis="HUMAN_CONCLUSION", evidence=[],
                                        uncertainty_reasons=[], expected_revision=i["revision"], correlation_id="c")
        i = ready.incidents.submit_review(dual, i["incident_id"], reason="r", expected_revision=i["revision"],
                                          correlation_id="c")
        with pytest.raises(Forbidden):
            ready.incidents.close(dual, i["incident_id"], disposition="NOT_AN_INCIDENT", reason="x",
                                  expected_revision=i["revision"], correlation_id="c")

    def test_hold_and_resume_rules(self, ready, A):
        i = self._to_review(ready, A)
        i = ready.incidents.hold(A["inc"], i["incident_id"], hold_reason="AWAITING_APPROVAL", reason="approval",
                                 expected_revision=i["revision"], correlation_id="c")
        i = ready.incidents.resume(A["inc"], i["incident_id"], to="REVIEW", reason="approved",
                                   expected_revision=i["revision"], correlation_id="c")
        assert i["state"] == "REVIEW" and i["hold"] is None

    def test_findings_require_evidence_and_state(self, ready, A):
        i = self._case(ready, A)
        with pytest.raises(StateNotReady):
            ready.incidents.add_finding(A["for"], i["incident_id"], statement="s", basis="OBSERVED", evidence=FX,
                                        uncertainty_reasons=[], expected_revision=i["revision"], correlation_id="c")
        with pytest.raises(ValidationFailed):
            ready.incidents.open(A["an"], title="no trigger", trigger=[], correlation_id="c")

    def test_finding_versioning(self, ready, A):
        i = self._to_review(ready, A)
        i = ready.incidents.return_for_changes(A["mgr"], i["incident_id"], reason="clarify",
                                               expected_revision=i["revision"], correlation_id="c")
        fid = i["findings"][0]["finding_id"]
        i = ready.incidents.add_finding(A["for"], i["incident_id"], statement="revised", basis="INFERRED", evidence=FX,
                                        uncertainty_reasons=["MISSING_FIELDS"], expected_revision=i["revision"],
                                        correlation_id="c", supersedes=fid)
        assert [(f["finding_id"], f["version"]) for f in i["findings"]] == [(fid, 1), (fid, 2)]

    def test_handoff_is_request_only(self, ready, A):
        i = self._to_review(ready, A)
        with pytest.raises(ValidationFailed):
            ready.incidents.request_handoff(A["inc"], i["incident_id"], recipient="org-x", purpose="p",
                                            evidence=[{"kind": "EVIDENCE", "ref_id": "not-in-case"}],
                                            expected_revision=i["revision"], correlation_id="c")
        i = ready.incidents.request_handoff(A["inc"], i["incident_id"], recipient="org-x", purpose="legal review",
                                            evidence=FX, expected_revision=i["revision"], correlation_id="c")
        h = i["handoffs"][0]
        assert h["state"] == "PENDING_CUSTODIAL_APPROVAL" and h["released"] is False
        i = ready.incidents.decide_handoff(A["cus"], i["incident_id"], h["handoff_id"], approve=True, reason="ok",
                                           expected_revision=i["revision"], correlation_id="c")
        assert i["handoffs"][0]["state"] == "APPROVED_PENDING_CUSTODY_TRANSFER" and i["handoffs"][0]["released"] is False
        assert [w.kind for w in ready.repo.work(TA) if w.kind == "INCIDENT_HANDOFF_REQUEST"] == [
            "INCIDENT_HANDOFF_REQUEST"]

    def test_implementation_table_equals_specification(self):
        assert {(f, t) for f, ts in INC.TRANSITIONS.items() for t in ts} == SM09 and INC.STATES == SM09_STATES

    @pytest.mark.parametrize("frm,to", [(f, t) for f, t in itertools.product(SM09_STATES, SM09_STATES)
                                        if (f, t) not in SM09])
    def test_every_invalid_transition_refused(self, ready, A, frm, to):
        i = self._case(ready, A)
        i["state"] = frm
        with ready.repo.transaction(TA) as tx:
            i = tx.update("incident", i["incident_id"], i, expected_revision=i["revision"])
        with pytest.raises(StateNotReady):
            ready.incidents._move(A["mgr"], i["incident_id"], to, op="incident.manage", reason="x",
                                  expected_revision=i["revision"], correlation_id="c")
