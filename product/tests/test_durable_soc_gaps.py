"""Engine H state and exact observation ordering across PostgreSQL transactions."""

from datetime import datetime, timedelta, timezone
import hashlib
import uuid

import pytest

from veritrace.soc_gaps import DurableGaps, GapJournal
from veritrace_soc.model import Actor


def test_engine_h_restarts_with_identical_gap_history_and_tenant_isolation(lab_env, services):
    alpha = lab_env["creds"]["t-alpha"]["tenant_id"]
    bravo = lab_env["creds"]["t-bravo"]["tenant_id"]
    custodian = Actor(str(uuid.uuid4()), alpha, ("ACT-CUSTODIAN",))
    observer = Actor(str(uuid.uuid4()), alpha, ("ACT-WORKER",))
    foreign = Actor(str(uuid.uuid4()), bravo, ("ACT-ANALYST",))
    cid = "engine-h-qualification"
    service = DurableGaps(services.db, capacity=32)
    keys = {"source_id": "fixture-gap-source", "stream_id": "fixture-stream"}
    base = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)

    def at(milliseconds):
        return (base + timedelta(milliseconds=milliseconds)).isoformat()

    def observation(sequence, when):
        return {**keys, "epoch": "fixture-epoch", "sequence": sequence, "evidence_id": f"sample-{sequence}",
                "digest_hex": hashlib.sha256(f"sample-{sequence}".encode()).hexdigest(),
                "receipt_time": at(when), "observation_id": f"observation-{sequence}"}

    service.apply(custodian, "configure_stream", {
        **keys, "profile_version": "1", "contiguous": True, "heartbeat": [1000, 0, 0],
        "clock_qualified": True, "grace": {"kind": "fixed", "window": 100, "policy_id": "lab-only"},
    }, correlation_id=cid)
    service.apply(custodian, "register_epoch", {**keys, "epoch": "fixture-epoch", "authenticated": True,
                  "start_sequence": 1, "basis_ref": "synthetic-epoch-proof"}, correlation_id=cid)
    assert service.apply(observer, "observe", observation(1, 1), correlation_id=cid)["classification"] == "IN_ORDER"
    assert service.apply(observer, "heartbeat", {**keys, "epoch": "fixture-epoch", "receipt_time": at(2),
                         "heartbeat_id": "fixture-heartbeat", "authenticated": True}, correlation_id=cid) == "ACCEPTED"
    gap = service.apply(observer, "observe", observation(3, 5), correlation_id=cid)
    assert gap["classification"] == "GAP_OPENED" and len(gap["gaps_opened"]) == 1
    assert service.list(custodian)[0]["state"] == "PENDING"
    restarted = DurableGaps(services.db, capacity=None)
    assert restarted.list(custodian) == service.list(custodian)
    assert restarted.list(foreign) is None
    confirmed = restarted.apply(observer, "evaluate", {"now": at(400)}, correlation_id=cid)
    assert [item["to"] for item in confirmed] == ["CONFIRMED_OBSERVABLE"]
    assert restarted.list(custodian)[0]["is_missing_evidence"]
    with pytest.raises(RuntimeError, match="fixture rollback"):
        with services.db.tenant_tx(alpha) as t:
            journal = GapJournal(t, alpha, write=True)
            journal.append(observer, "observe", observation(2, 500), correlation_id=cid)
            raise RuntimeError("fixture rollback")
    assert restarted.list(custodian)[0]["is_missing_evidence"]
    assert restarted.apply(observer, "observe", observation(2, 500), correlation_id=cid)["classification"] == "DELAYED"
    after = DurableGaps(services.db, capacity=None).list(custodian)
    assert [(record["interval"], record["state"]) for record in after] == [([2, 2], "DELAYED_RESOLVED")]
    assert after[0]["gap_id"] != gap["gaps_opened"][0]
    assert not any(record["is_missing_evidence"] for record in after)
    with services.db.tenant_tx(alpha) as t:
        assert t.one("SELECT count(*) AS n FROM vt.soc_gap_input")["n"] == 7
        assert t.one("SELECT count(*) AS n FROM vt.soc_observation WHERE source_id=$1", keys["source_id"])["n"] == 3
        resolved = t.one("SELECT state,parent_gap_id FROM vt.soc_gap WHERE gap_id=$1", after[0]["gap_id"])
        assert resolved == {"state": "DELAYED_RESOLVED", "parent_gap_id": gap["gaps_opened"][0]}
        parent = t.one("SELECT state,superseded_by FROM vt.soc_gap WHERE gap_id=$1", gap["gaps_opened"][0])
        assert parent == {"state": "CONFIRMED_OBSERVABLE", "superseded_by": [after[0]["gap_id"]]}
        audit = t.one("SELECT count(*) AS n FROM vt.audit WHERE correlation_id=$1 AND action='soc.gap.observe'", cid)
        assert audit["n"] == 3
