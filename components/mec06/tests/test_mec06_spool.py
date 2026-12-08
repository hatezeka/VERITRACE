"""Collector spool: exact bytes until a matching receipt, safe retry classification, bounds, crash recovery,
interrupted collection runs and signed collection manifests (collector side, no database)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import uuid

import pytest

from vt_mec06 import envelope as E
from vt_mec06 import manifest as M
from vt_mec06 import spool as SP

T, C = str(uuid.uuid4()), str(uuid.uuid4())


def sub_for(key, data: bytes, seq: int | None, acq: str):
    env = E.build(kind="DATA", tenant_id=T, collector_id=C, enrollment_version=1, source_id="src.a", stream_id="st.a",
                  profile_version=1, epoch_no=1, sequence=seq, acquisition_id=acq,
                  payload={"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "media_type": "text/plain"},
                  clocks={"acquired_at_claimed": None, "emitted_at_claimed": None})
    can, sig = E.sign(env, key)
    return can, sig, E.parse_and_verify(can, sig, key.public_key)


def cap(sp, key, data, seq, acq=None):
    can, sig, sub = sub_for(key, data, seq, acq or "acq." + uuid.uuid4().hex[:20])
    return sp.capture(canonical=can, signature=sig, submission=sub, chunks=[data])


def receipt(e, **over):
    r = {"raw_sha256": e.payload_sha256, "size_bytes": e.payload_size, "stream_id": e.stream_id, "epoch_no": e.epoch_no,
         "sequence": e.sequence, "acquisition_id": e.acquisition_id, "disposition": "ADMIT"}
    r.update(over)
    return r


def test_capture_is_exact_idempotent_and_bound_to_envelope(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    e = cap(sp, k, b"exact\x00bytes", 1, "acq.fixed00001")
    assert sp.payload(e) == b"exact\x00bytes"
    assert cap(sp, k, b"exact\x00bytes", 1, "acq.fixed00001").envelope_sha256 == e.envelope_sha256
    can, sig, sub = sub_for(k, b"other", 2, "acq.fixed00001")
    with pytest.raises(SP.SpoolIntegrityError):
        sp.capture(canonical=can, signature=sig, submission=sub, chunks=[b"other"])
    can, sig, sub = sub_for(k, b"abc", 3, "acq.fixed00002")
    with pytest.raises(Exception):
        sp.capture(canonical=can, signature=sig, submission=sub, chunks=[b"abd"])     # bytes differ from signed
    assert sp.get("acq.fixed00002") is None
    assert list((tmp_path / "staging").iterdir()) == []


def test_backpressure_records_coverage_and_never_evicts(tmp_path):
    sp, k = SP.Spool(tmp_path, max_entries=2, max_bytes=1000), E.LabCollectorKey()
    a, b = cap(sp, k, b"a", 1), cap(sp, k, b"b", 2)
    with pytest.raises(SP.SpoolFull, match="SPOOL_ENTRY_LIMIT"):
        cap(sp, k, b"c", 3)
    assert sp.get(a.acquisition_id) and sp.get(b.acquisition_id)
    cov = sp.coverage()
    assert cov[-1]["kind"] == "CAPTURE_REFUSED_BACKPRESSURE" and cov[-1]["sequence"] == 3
    sp2 = SP.Spool(tmp_path / "b", max_bytes=3)
    cap(sp2, k, b"ab", 1)
    with pytest.raises(SP.SpoolFull, match="SPOOL_BYTE_LIMIT"):
        cap(sp2, k, b"cd", 2)


@pytest.mark.parametrize("status, body, transport, expected", [
    (None, None, "timeout", SP.RETRYABLE),
    (None, None, "connection_reset", SP.RETRYABLE),
    (201, {}, None, SP.ACCEPTED_D),
    (200, {}, None, SP.ACCEPTED_D),
    (202, {"reason": "EPOCH_PENDING_AUTHORIZATION"}, None, SP.HOLD_D),
    (401, None, None, SP.AUTH_D),
    (409, {"error": {"code": "CONFLICT"}}, None, SP.CONFLICT_D),
    (413, None, None, SP.REJECTED_D),
    (422, {"error": {"code": "SUBMISSION_REJECTED"}}, None, SP.REJECTED_D),
    (429, None, None, SP.RETRYABLE),
    (503, None, None, SP.RETRYABLE),
    (418, None, None, SP.RECONCILE_D),
])
def test_retry_classification(status, body, transport, expected):
    assert SP.classify_response(status, body, transport_error=transport).disposition == expected


def test_retry_after_is_bounded():
    r = SP.classify_response(503, None, retry_after="999999")
    assert r.retry_after == SP.LAB_BOUNDS["retry_max_backoff_seconds"]
    assert SP.backoff_seconds(50) == SP.LAB_BOUNDS["retry_max_backoff_seconds"]


def test_settle_requires_matching_receipt(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    e = sp.begin(cap(sp, k, b"payload", 5))
    bad = sp.settle(e, SP.Classified(SP.ACCEPTED_D, "RECEIPT"), receipt(e, raw_sha256="00" * 32))
    assert bad.state == SP.TERMINAL and bad.last_reason == "RECEIPT_DIGEST_MISMATCH"
    assert sp.payload(bad) == b"payload"                      # bytes retained for reconciliation
    e2 = sp.begin(cap(sp, k, b"payload2", 6))
    for wrong in ({"sequence": 7}, {"epoch_no": 2}, {"stream_id": "x"}, {"acquisition_id": "acq.someoneelse"}):
        assert not SP.receipt_matches(e2, receipt(e2, **wrong))[0]
    assert SP.receipt_matches(e2, receipt(e2, acquisition_id="acq.original1", disposition="DUPLICATE"))[0]
    done = sp.settle(e2, SP.Classified(SP.ACCEPTED_D, "RECEIPT"), receipt(e2))
    assert done.state == SP.ACCEPTED and sp.get(e2.acquisition_id).state == SP.ACCEPTED
    assert not (tmp_path / "payload" / e2.payload_sha256).exists()          # released only after the match


def test_retry_keeps_identity_and_backs_off_then_gives_up_with_coverage(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    e = cap(sp, k, b"x", 1)
    identity = (e.acquisition_id, e.envelope_sha256, e.signature_b64, e.payload_sha256)
    now = dt.datetime.now(dt.timezone.utc)
    for i in range(SP.LAB_BOUNDS["retry_max_attempts"]):
        e = sp.begin(e)
        e = sp.settle(e, SP.classify_response(None, transport_error="timeout"), now=now)
        stored = sp.get(identity[0])
        assert (stored.acquisition_id, stored.envelope_sha256, stored.signature_b64, stored.payload_sha256) == identity
    assert e.state == SP.TERMINAL
    assert sp.coverage()[-1]["kind"] == "DELIVERY_ABANDONED_BYTES_RETAINED"
    assert sp.payload(e) == b"x"
    e3 = cap(sp, k, b"y", 2)
    e3 = sp.settle(sp.begin(e3), SP.classify_response(503, None), now=now)
    assert e3.state == SP.PENDING and sp.due(now) == [] and len(sp.due(now + dt.timedelta(hours=1))) == 1


def test_recovery_after_crash(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    sending = sp.begin(cap(sp, k, b"in-flight", 1))           # crash while SENDING
    corrupt = cap(sp, k, b"will-be-corrupted", 2)
    os.chmod(tmp_path / "payload" / corrupt.payload_sha256, 0o600)
    (tmp_path / "payload" / corrupt.payload_sha256).write_bytes(b"bitrot!!!!!!!!!!!")
    (tmp_path / "staging" / "torn.part").write_bytes(b"half")          # interrupted capture
    (tmp_path / "payload" / ("ab" * 32)).write_bytes(b"orphan")       # payload without metadata
    os.symlink("/etc/hostname", tmp_path / "payload" / "planted")
    (tmp_path / "entry" / "broken.json").write_bytes(b'{"acquisition_id": ')   # torn metadata
    rep = sp.recover()
    assert rep.staging_discarded == 1 and rep.sending_reset == 1 and rep.corrupt_quarantined == 1
    assert rep.orphan_payloads_quarantined == 1 and rep.links_or_special_quarantined == 1
    assert rep.torn_metadata_quarantined == 1
    assert sp.get(sending.acquisition_id).state == SP.PENDING
    assert sp.get(sending.acquisition_id).envelope_sha256 == sending.envelope_sha256
    assert sp.get(corrupt.acquisition_id).state == SP.CORRUPT
    kinds = {c["kind"] for c in sp.coverage()}
    assert {"SPOOLED_BYTES_CORRUPT", "SPOOL_MATERIAL_QUARANTINED"} <= kinds
    assert not os.path.islink(tmp_path / "payload" / "planted")
    assert len(list((tmp_path / "quarantine").iterdir())) == 3
    assert [e.acquisition_id for e in sp.due()] == [sending.acquisition_id]


def ctx(key, **over):
    base = dict(tenant_id=T, collector_id=C, enrollment_version=1, source_id="src.a", stream_id="st.a",
                profile_version=1, epoch_no=1, key=key)
    base.update(over)
    return M.RunContext(**base)


def items(n):
    return [M.SourceItem(index=i, data=f"synthetic record {i}\n".encode(), media_type="text/plain", sequence=i)
            for i in range(n)]


def test_interrupted_collection_resumes_with_same_identities(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    with pytest.raises(InterruptedError):
        M.run_collection(ctx(k), sp, "run-001", items(10), planned=10, interrupt_after=4)
    before = {e.acquisition_id: e.envelope_sha256 for e in sp._entries()}
    assert len(before) == 4
    st = M.run_collection(ctx(k), sp, "run-001", items(10), planned=10)
    after = {e.acquisition_id: e.envelope_sha256 for e in sp._entries()}
    assert len(after) == 10 and all(after[a] == h for a, h in before.items())
    assert sorted(st.captured) == list(range(10))
    assert {M.acquisition_id_for("run-001", i) for i in range(10)} == set(after)


def test_torn_journal_tail_is_detected_not_repaired(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    M.run_collection(ctx(k), sp, "run-002", items(3), planned=5)
    j = M.CollectionJournal(sp, "run-002")
    with open(tmp_path / "runs" / j.name, "ab") as fh:
        fh.write(b'{"event": "CAPTURED", "index": 3')             # crash mid-append
    st = j.state()
    assert st.torn_tail and sorted(st.captured) == [0, 1, 2]
    signed, entry = M.finish_run(ctx(k), sp, "run-002", started_at_claimed=None, finished_at_claimed=None)
    body = M.verify_collection_manifest(signed, k.public_key)
    assert [i["index"] for i in body["items"]] == [0, 1, 2]
    reasons = {(c.get("index"), c["kind"], c["reason"]) for c in body["coverage"]}
    assert (3, "NOT_CAPTURED", "RUN_ENDED_BEFORE_ITEM") in reasons and (4, "NOT_CAPTURED", "RUN_ENDED_BEFORE_ITEM") in reasons
    assert (None, "JOURNAL_TORN_TAIL", "INTERRUPTED_APPEND") in reasons
    assert sp.payload(entry) == signed and entry.kind == "DATA"


def test_collection_manifest_tamper_and_key_checks(tmp_path):
    sp, k = SP.Spool(tmp_path), E.LabCollectorKey()
    M.run_collection(ctx(k), sp, "run-003", items(2), planned=2)
    signed, _ = M.finish_run(ctx(k), sp, "run-003", started_at_claimed="2026-12-08T09:00:00+00:00",
                             finished_at_claimed="2026-12-08T09:01:00+00:00")
    with pytest.raises(ValueError, match="SIGNATURE"):
        M.verify_collection_manifest(signed, E.LabCollectorKey().public_key)
    obj = json.loads(signed)
    obj["manifest"]["items"][0]["size"] += 1
    from veritrace_math import jcs
    with pytest.raises(ValueError):
        M.verify_collection_manifest(jcs.canonicalize_value(obj), k.public_key)
    with pytest.raises(ValueError, match="NOT_CANONICAL"):
        M.verify_collection_manifest(json.dumps(json.loads(signed), indent=2).encode(), k.public_key)
