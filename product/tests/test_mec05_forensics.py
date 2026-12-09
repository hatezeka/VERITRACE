"""MEC05 P19: digital forensics (M09, CAP-09-01/02, IF-11) against real PostgreSQL.

Fixtures are synthetic files built here with independently known properties (signature bytes, embedded
timestamps, archive member names), so expected observations do not come from the implementation.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import os
import struct
import uuid
import zipfile
import zlib

import pytest

from mec05_helpers import audit_rows, evidence, examination, stored_path, stored_plaintext
from test_workflow_services import login
from veritrace.errors import BadRequest, Conflict, Forbidden, NotVisible, StateNotReady
from veritrace.forensics import examine as X

UTC = dt.timezone.utc


def _zip(names_dates: list[tuple[str, tuple]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, date in names_dates:
            info = zipfile.ZipInfo(name, date_time=date)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, b"A" * 50_000 if name.endswith(".bin") else b"hello")
    return buf.getvalue()


def _png_with_time(year=2026, month=3, day=4) -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    tme = struct.pack(">HBBBBB", year, month, day, 10, 20, 30)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tIME", tme) + chunk(b"IEND", b"")


def obs_of(run, kind):
    return [o for o in run["observations"] if o["kind"] == kind]


# ------------------------------------------------------------------ pure recipe (independent fixtures)
@pytest.mark.parametrize("data,label", [
    (b"%PDF-1.7\n%...", "PDF"), (b"\x89PNG\r\n\x1a\nxxxx", "PNG"), (b"\xff\xd8\xff\xe0", "JPEG"),
    (b"PK\x03\x04rest", "ZIP"), (b"\x7fELF\x02\x01", "ELF"), (b"MZ\x90\x00", "PE_MZ"),
    (b"SQLite format 3\x00rest", "SQLITE"), (b"\x1f\x8b\x08", "GZIP"), (b'{"a": 1}', "TEXT_JSON_LIKE"),
    (b"plain text\n", "TEXT"), (b"\x00\x01\x02\xfe", "UNKNOWN_BINARY"), (b"", "EMPTY"),
    ("é".encode() * 3000, "TEXT"),
])
def test_signature_identification(data, label):
    assert X.identify(data)["label"] == label


def test_declared_type_contradiction_and_statistics():
    rec = {"sha256": hashlib.sha256(b"%PDF-1.4 x").digest(), "size_bytes": 10, "media_type": "text/plain",
           "received_at": dt.datetime(2026, 1, 2, tzinfo=UTC), "acquired_at": None}
    out = X.examine(b"%PDF-1.4 x", rec)
    kinds = {o["kind"]: o for o in out}
    assert kinds["SHA256_VERIFICATION"]["outcome"] == "VALID"
    assert kinds["DECLARED_TYPE_CONSISTENCY"]["outcome"] == "INVALID"
    st = X.statistics(bytes(range(256)) * 4)
    assert st["shannon_entropy_bits_per_byte"] == 8.0 and st["nul_bytes"] == 4  # independently: uniform bytes


def test_zip_listing_is_metadata_only_and_flags_unsafe_names(tmp_path):
    data = _zip([("ok.txt", (2020, 1, 2, 3, 4, 6)), ("../evil.txt", (2020, 1, 2, 3, 4, 6)),
                 ("bomb.bin", (2020, 1, 2, 3, 4, 6))])
    before = set(os.listdir(tmp_path))
    rec = {"sha256": hashlib.sha256(data).digest(), "size_bytes": len(data), "media_type": "application/zip",
           "received_at": dt.datetime(2026, 1, 2, tzinfo=UTC), "acquired_at": None}
    out = X.examine(data, rec)
    listing = [o for o in out if o["kind"] == "ARCHIVE_LISTING"][0]
    assert listing["value"]["extraction"] == "NOT_PERFORMED" and listing["value"]["entries"] == 3
    assert "PATH_TRAVERSAL_NAME" in listing["value"]["flags"] and "HIGH_COMPRESSION_RATIO" in listing["value"]["flags"]
    stamps = [o for o in out if o["kind"] == "EMBEDDED_TIMESTAMP"]
    c = int(dt.datetime(2020, 1, 2, 3, 4, 6, tzinfo=UTC).timestamp() * 1000)
    assert stamps and stamps[0]["interval_ms"] == [c - X.DOS_LOCAL_TIME_UNCERTAINTY_MS, c + X.DOS_LOCAL_TIME_UNCERTAINTY_MS]
    assert set(os.listdir(tmp_path)) == before  # nothing written


def test_malformed_archive_is_unsupported_not_guessed():
    data = b"PK\x03\x04" + b"\x00" * 40
    rec = {"sha256": hashlib.sha256(data).digest(), "size_bytes": len(data), "media_type": "application/zip",
           "received_at": dt.datetime(2026, 1, 2, tzinfo=UTC), "acquired_at": None}
    listing = [o for o in X.examine(data, rec) if o["kind"] == "ARCHIVE_LISTING"][0]
    assert listing["outcome"] == "UNSUPPORTED"


def test_pdf_and_png_embedded_times():
    pdf = b"%PDF-1.4\n<< /CreationDate (D:20250102030405+02'00') /ModDate (D:2030) >>"
    times = X._pdf_times(pdf)
    exact = int(dt.datetime(2025, 1, 2, 1, 4, 5, tzinfo=UTC).timestamp() * 1000)
    assert times[0]["interval_ms"] == [exact, exact + 999] and times[0]["source"] == "pdf-info-date-with-offset"
    assert times[1]["source"] == "pdf-info-date-no-zone"  # year only: wide, zone-less interval
    png = X._png_times(_png_with_time())
    t = int(dt.datetime(2026, 3, 4, 10, 20, 30, tzinfo=UTC).timestamp() * 1000)
    assert png == [{"source": "png-tIME-utc", "label": "tIME", "interval_ms": [t, t + 999]}]


def test_future_embedded_time_is_a_contradiction():
    pdf = b"%PDF-1.4\n<< /CreationDate (D:20990101000000Z) >>"
    rec = {"sha256": hashlib.sha256(pdf).digest(), "size_bytes": len(pdf), "media_type": "application/pdf",
           "received_at": dt.datetime(2026, 1, 2, tzinfo=UTC), "acquired_at": dt.datetime(2026, 1, 3, tzinfo=UTC)}
    out = {o["kind"]: o for o in X.examine(pdf, rec)}
    assert out["EMBEDDED_TIMESTAMP"]["outcome"] == "INVALID"
    assert out["CLAIMED_ACQUISITION_TIME"]["outcome"] == "INVALID"  # claimed after receipt


# ------------------------------------------------------------------ service, real PostgreSQL
def test_examination_run_preserves_originals_and_is_reproducible(lab_env, services):
    s = services
    data = _png_with_time()
    eid = evidence(s, data=data, media="image/png")
    f, xid = examination(s, evidence_ids=[eid])
    with s.db.tenant_tx(f.tenant_id) as t:
        ref = t.one("SELECT storage_ref FROM vt.evidence WHERE evidence_id = $1", eid)["storage_ref"]
    before = s.store.resolve(ref, f.tenant_id).read_bytes()
    run = s.forensics.run(f, xid, correlation_id="t")
    assert run["status"] == "COMPLETED" and run["tool"] == {"name": "veritrace-examine", "version": "1.0.0"}
    assert obs_of(run, "SHA256_VERIFICATION")[0]["outcome"] == "VALID"
    assert obs_of(run, "FILE_TYPE")[0]["value"]["label"] == "PNG"
    assert obs_of(run, "DECLARED_TYPE_CONSISTENCY")[0]["outcome"] == "VALID"
    assert obs_of(run, "MANIFEST_CONSISTENCY")[0]["outcome"] == "VALID"
    assert obs_of(run, "EMBEDDED_TIMESTAMP")[0]["clock_source"] == "png-tIME-utc"
    assert s.store.resolve(ref, f.tenant_id).read_bytes() == before  # stored object unchanged
    assert stored_plaintext(s.store.root, s.store.resolve(ref, f.tenant_id)) == data
    rep = s.forensics.run(f, xid, correlation_id="t", reproduce_run_id=run["run_id"])
    assert rep["reproduction_outcome"] == "REPRODUCED" and rep["output_sha256"] == run["output_sha256"]
    assert rep["run_version"] == run["run_version"] + 1
    # the run report is a separate derived artifact linked to the original in the provenance graph
    d = s.forensics.detail(f, xid)
    report = [x for x in d["derived_artifacts"] if x["run_id"] == run["run_id"]][0]
    assert report["sha256"] != hashlib.sha256(data).hexdigest() and report["parents"][0]["id"] == eid
    content, meta = s.forensics.derived_content(f, report["derived_id"], correlation_id="t")
    assert hashlib.sha256(content).hexdigest() == meta["sha256"] == report["sha256"]


def test_tampered_or_missing_original_is_detected(lab_env, services):
    s = services
    eid = evidence(s, data=f"forensic tamper {uuid.uuid4()}".encode())
    f, xid = examination(s, evidence_ids=[eid])
    path = stored_path(s, f.tenant_id, eid)
    original = path.read_bytes()
    os.chmod(path, 0o600)
    path.write_bytes(original[:-1] + b"X")
    try:
        run = s.forensics.run(f, xid, correlation_id="t")
        assert obs_of(run, "SHA256_VERIFICATION")[0]["outcome"] == "INVALID"
        assert any(c["category"] == "FORENSIC_SHA256_VERIFICATION" for c in run["conflicts"])
        path.unlink()
        run2 = s.forensics.run(f, xid, correlation_id="t")
        assert run2["status"] == "PARTIAL" and obs_of(run2, "CONTENT_AVAILABILITY")[0]["outcome"] == "MISSING"
        rep = s.forensics.run(f, xid, correlation_id="t", reproduce_run_id=run["run_id"])
        assert rep["reproduction_outcome"] == "NOT_REPRODUCED"
    finally:
        path.write_bytes(original)
        os.chmod(path, 0o400)


def test_duplicate_content_is_observed_without_inferring_provenance(lab_env, services):
    s = services
    data = f"duplicate {uuid.uuid4()}".encode()
    e1, e2 = evidence(s, data=data), evidence(s, data=data)
    f, xid = examination(s, evidence_ids=[e1])
    run = s.forensics.run(f, xid, correlation_id="t")
    dup = obs_of(run, "DUPLICATE_CONTENT")[0]
    assert e2 in dup["value"]["identical_content_evidence_ids"]
    with s.db.tenant_tx(f.tenant_id) as t:
        n1, n2 = s.provenance.find_node(t, "EVIDENCE", e1), s.provenance.find_node(t, "EVIDENCE", e2)
        assert t.one("SELECT count(*) AS n FROM vt.prov_edge WHERE (source_node_id = $1 AND target_node_id = $2) OR "
                     "(source_node_id = $2 AND target_node_id = $1)", n1, n2)["n"] == 0


def test_findings_are_assertions_with_revisions(lab_env, services):
    s = services
    eid = evidence(s)
    f, xid = examination(s, evidence_ids=[eid])
    run = s.forensics.run(f, xid, correlation_id="t")
    o = run["observations"][1]["observation_id"]
    f1 = s.forensics.add_finding(f, xid, statement="The file was present at intake.", uncertainty="clock skew unknown",
                                 supporting_refs=[f"observation:{o}", f"evidence:{eid}"], correlation_id="t")
    assert f1["basis"] == "EXAMINER_ASSERTION" and f1["support_status"] == "DECLARED"
    assert f1["verification"].startswith("NOT_VERIFIED")
    f2 = s.forensics.add_finding(f, xid, statement="Revised statement.", uncertainty="same",
                                 supporting_refs=[f"evidence:{eid}"], supersedes=f1["finding_id"], correlation_id="t")
    assert (f2["lineage_id"], f2["revision"]) == (f1["lineage_id"], 2)
    with pytest.raises(Conflict):  # stale revision
        s.forensics.add_finding(f, xid, statement="x", uncertainty="y", supporting_refs=[f"evidence:{eid}"],
                                supersedes=f1["finding_id"], correlation_id="t")
    other = evidence(s)
    with pytest.raises(NotVisible):  # supporting reference outside the examination scope
        s.forensics.add_finding(f, xid, statement="x", uncertainty="y", supporting_refs=[f"evidence:{other}"],
                                correlation_id="t")
    with pytest.raises(BadRequest):
        s.forensics.add_finding(f, xid, statement="x", uncertainty="y", supporting_refs=["shell:rm -rf"],
                                correlation_id="t")
    with s.db.tenant_tx(f.tenant_id) as t:
        assert t.one("SELECT count(*) AS n FROM vt.forensic_finding WHERE lineage_id = $1", f1["lineage_id"])["n"] == 2


def test_timeline_orders_only_definite_intervals_and_keeps_disagreement(lab_env, services):
    s = services
    received = dt.datetime.now(UTC)
    eid = evidence(s, acquired_at=received + dt.timedelta(days=2))  # claimed after receipt: a contradiction
    f, xid = examination(s, evidence_ids=[eid])
    s.forensics.run(f, xid, correlation_id="t")
    base = int(received.timestamp() * 1000)
    a = s.forensics.add_finding(f, xid, statement="A", uncertainty="u", supporting_refs=[f"evidence:{eid}"],
                                interval_ms=[base - 10_000_000, base - 9_000_000], correlation_id="t")
    b = s.forensics.add_finding(f, xid, statement="B", uncertainty="u", supporting_refs=[f"evidence:{eid}"],
                                interval_ms=[base - 9_500_000, base - 8_000_000], correlation_id="t")
    tl = s.forensics.timeline(f, xid, publish=True, correlation_id="t")
    c = tl["content"]
    fa, fb = f"finding:{a['finding_id']}", f"finding:{b['finding_id']}"
    assert [fa, fb] in c["unresolved_pairs"] or [fb, fa] in c["unresolved_pairs"]  # overlapping: never ordered
    assert [fa, fb] not in c["definite_order"] and [fb, fa] not in c["definite_order"]
    assert any(x["category"] == "FORENSIC_CLAIMED_ACQUISITION_TIME" for x in c["conflicts"])
    tl2 = s.forensics.timeline(f, xid, publish=True, correlation_id="t")
    assert tl2["revision"] == tl["revision"] + 1 and tl2["content_sha256"] == tl["content_sha256"]


def test_lifecycle_review_closure_and_separation(lab_env, services):
    s = services
    eid = evidence(s)
    f, xid = examination(s, evidence_ids=[eid])
    with pytest.raises(StateNotReady):
        s.forensics.transition(f, xid, to_status="COMPLETED", expected_revision=2, reason=None, correlation_id="t")
    s.forensics.run(f, xid, correlation_id="t")
    with pytest.raises(Conflict):  # stale optimistic revision
        s.forensics.transition(f, xid, to_status="COMPLETED", expected_revision=1, reason=None, correlation_id="t")
    s.forensics.transition(f, xid, to_status="COMPLETED", expected_revision=2, reason=None, correlation_id="t")
    with pytest.raises(Forbidden):  # an examiner has no CAP-09-01 review grant
        s.forensics.transition(f, xid, to_status="REVIEWED", expected_revision=3, reason="self review attempt",
                               correlation_id="t")
    c = login(s, "t-alpha", "custodian")
    d = s.forensics.transition(c, xid, to_status="REVIEWED", expected_revision=3, reason="independent review complete",
                               correlation_id="t")
    assert d["status"] == "REVIEWED"
    assert [h["to_status"] for h in d["lifecycle_history"]] == ["PROPOSED", "RUNNING", "COMPLETED", "REVIEWED"]
    with pytest.raises(StateNotReady):
        s.forensics.add_evidence(f, xid, evidence_id=evidence(s), correlation_id="t")
    assert any(r["outcome"] == "DENIED" for r in audit_rows(s, f.tenant_id, "forensic.transition", xid))


def test_assignment_controls_access_and_is_revocable(lab_env, services):
    s = services
    eid = evidence(s)
    f, xid = examination(s, evidence_ids=[eid])
    f2 = login(s, "t-alpha", "forensic-2")
    with pytest.raises(NotVisible):
        s.forensics.detail(f2, xid)
    assert xid not in [x["examination_id"] for x in s.forensics.list(f2)]
    with pytest.raises(BadRequest):
        s.forensics.assign(f, xid, username="auditor", correlation_id="t")  # not an eligible examiner
    s.forensics.assign(f, xid, username="forensic-2", correlation_id="t")
    assert s.forensics.detail(f2, xid)["examination_id"] == xid
    s.forensics.run(f2, xid, correlation_id="t")
    s.forensics.revoke(f, xid, username="forensic-2", correlation_id="t")
    with pytest.raises(NotVisible):
        s.forensics.run(f2, xid, correlation_id="t")
    assert s.forensics.detail(login(s, "t-alpha", "auditor"), xid)["examination_id"] == xid  # independent audit read
    with pytest.raises(NotVisible):
        s.forensics.detail(login(s, "t-bravo", "forensic"), xid)


def test_registered_derived_artifact_lineage_and_digest_disagreement(lab_env, services):
    s = services
    eid = evidence(s, data=b"original-bytes-" + uuid.uuid4().bytes)
    f, xid = examination(s, evidence_ids=[eid])
    d = s.forensics.register_derived(f, xid, parents=[{"type": "EVIDENCE", "id": eid}], transformation="hex carve 0-16",
                                     tool_name="lab-carver", tool_version="0.1", purpose="carved header",
                                     media_type="application/octet-stream", data=b"carved", correlation_id="t")
    assert d["sha256"] == hashlib.sha256(b"carved").hexdigest() and d["provenance_node_id"]
    # a parent digest observed at derivation that differs from the original is kept as a dispute (Engine G)
    d2 = s.forensics.register_derived(f, xid, parents=[{"type": "EVIDENCE", "id": eid, "sha256": "00" * 32}],
                                      transformation="claims a different parent digest", tool_name="lab-carver",
                                      tool_version="0.1", purpose="disputed lineage", media_type="text/plain",
                                      data=b"x", correlation_id="t")
    with s.db.tenant_tx(f.tenant_id) as t:
        cats = [c["category"] for c in s.provenance.conflicts_for(t, [f"node:{d2['provenance_node_id']}"])]
    assert "LINEAGE_DIGEST_MISMATCH" in cats
    # derived of derived
    d3 = s.forensics.register_derived(f, xid, parents=[{"type": "DERIVED", "id": d["derived_id"]}],
                                      transformation="second stage", tool_name="t", tool_version="1", purpose="p",
                                      media_type="text/plain", data=b"y", correlation_id="t")
    pj = s.provenance.projection(f.tenant_id, d3["provenance_node_id"], edge_types=["derived_from"],
                                 direction="forward", budget=__import__("veritrace.provenance", fromlist=["b"]).budget_from({}))
    keys = {n["key"] for n in pj["nodes"]}
    assert {d3["derived_id"], d["derived_id"], eid} <= keys and pj["completeness"] == "COMPLETE"


def test_export_is_digest_bound_and_contains_no_original_bytes(lab_env, services):
    s = services
    data = b"export-test-" + uuid.uuid4().bytes
    eid = evidence(s, data=data)
    f, xid = examination(s, evidence_ids=[eid])
    s.forensics.run(f, xid, correlation_id="t")
    out = s.forensics.export(f, xid, correlation_id="t")
    from veritrace_math import jcs
    assert hashlib.sha256(jcs.canonicalize_value(out["export"])).hexdigest() == out["export_sha256"]
    assert data.hex() not in str(out) and out["export"]["contains_original_bytes"] is False
    assert audit_rows(s, f.tenant_id, "forensic.export", xid)[-1]["detail"]["export_sha256"] == out["export_sha256"]
    hist = s.forensics.history(f, xid)
    assert {"forensic.create", "forensic.run", "forensic.export"} <= {h["action"] for h in hist}


def test_idempotent_examination_creation(lab_env, services):
    s = services
    f = login(s, "t-alpha", "forensic")
    key = uuid.uuid4().hex
    a = s.forensics.create(f, title="T", purpose="P", idempotency_key=key, correlation_id="t")
    b = s.forensics.create(f, title="T", purpose="P", idempotency_key=key, correlation_id="t")
    assert a["examination_id"] == b["examination_id"] and b["replayed"] and not a["replayed"]
    with pytest.raises(Conflict):
        s.forensics.create(f, title="T2", purpose="P", idempotency_key=key, correlation_id="t")
