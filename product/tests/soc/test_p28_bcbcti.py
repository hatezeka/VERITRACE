"""P28: BCBCTI read-only adapter and submission intents, qualified against the recorded genuine laboratory
exchanges of P04.02.02. No test sends a write; the adapter has no write path."""

from __future__ import annotations

import http.server
import inspect
import json
import threading

import pytest
from soc_fixtures import REPO, TA, recorded_evidence

from veritrace.errors import Forbidden, NotVisible, StateNotReady
from veritrace_soc import bcbcti as BC
from veritrace_soc.bcbcti import (BcbctiProfile, HttpObservation, LoopbackHttpTransport, bind_items, classify_status,
                                  poll_status, read_manifest, verify_artifact)
from veritrace_soc.common import ValidationFailed
from veritrace_soc.replay import EvidenceIntegrityError, ReconstructedPagingReplay, RecordedGenuineReplay

EVD = REPO / "docs" / "evidence" / "P04.02.02"
COL = "1e9a75e0-0a6b-412f-a445-fb050f3523b7"
E684 = "indicator--e684614a-d6a7-4869-a56b-55ab31aecd98"
X7D41 = "indicator--7d4170e1-1dfe-5ef4-979d-3f484658517b"
PROFILE = BcbctiProfile("http://127.0.0.1:18080", "RECORDED_GENUINE_REPLAY", (COL,), max_polls=12, page_limit=None)


def replay(**kw):
    return RecordedGenuineReplay(EVD / "HTTP_EVIDENCE.jsonl", **kw)


def nosleep(_):
    return None


class TestStatusFromGenuineRecording:
    def test_pending_then_success_awaits_manifest(self):
        r = poll_status(replay(), PROFILE, "e3d5f002-9b81-4654-bf15-e5097087c566",
                        [(E684, "2026-12-02T12:00:01.000Z")], sleep=nosleep)
        assert [x["aggregate"] for x in r["rounds"]][0] == "STATUS_PENDING"
        assert r["final"]["aggregate"] == "MANIFEST_PENDING" and r["final"]["terminal"]
        assert r["final"]["items"][f"{E684}|2026-12-02T12:00:01.000Z"]["receipt_id"]
        assert r["resend_performed"] is False

    def test_duplicate_is_classified_not_success(self):
        r = poll_status(replay(), PROFILE, "c17469b0-04ea-47fd-b69f-54e53ad3cc5f",
                        [(E684, "2026-12-02T12:00:00.000Z")], sleep=nosleep)
        item = r["final"]["items"][f"{E684}|2026-12-02T12:00:00.000Z"]
        assert r["final"]["aggregate"] == "REJECTED" and item["reason"] == "DUPLICATE_OBJECT_UPSTREAM"

    def test_mixed_envelope_is_partial_per_item(self):
        r = poll_status(replay(), PROFILE, "3490da21-09d0-4276-a86c-551ff65d2e28",
                        [(X7D41, "2026-12-02T12:00:00.000Z"), (E684, "2026-12-02T12:00:02.000Z")], sleep=nosleep)
        items = r["final"]["items"]
        assert r["rounds"][0]["aggregate"] == "PARTIAL"
        assert items[f"{E684}|2026-12-02T12:00:02.000Z"]["state"] == "REJECTED"
        assert r["final"]["aggregate"] == "PARTIAL" and r["polls"] >= 2

    def test_genuine_error_wire_behaviour(self):
        r = poll_status(replay(), PROFILE, "not-a-guid", [], sleep=nosleep)
        assert (r["final"]["aggregate"], r["final"]["reason"]) == ("UNAVAILABLE", "NOT_FOUND_EMPTY_BODY")
        r = poll_status(replay(), PROFILE, "2507f630-43b6-5f03-8763-4e9c9c3ce415", [(E684, "v")], sleep=nosleep)
        assert (r["final"]["aggregate"], r["final"]["reason"]) == ("INDETERMINATE", "UPSTREAM_INTERNAL_ERROR")
        assert r["polls"] == 1  # an indeterminate read stops polling; no resend, no guess

    def test_bounded_exhaustion(self):
        prof = BcbctiProfile(PROFILE.base_url, PROFILE.kind, (COL,), max_polls=1)
        r = poll_status(replay(), prof, "e3d5f002-9b81-4654-bf15-e5097087c566", [(E684, "2026-12-02T12:00:01.000Z")],
                        sleep=nosleep)
        assert r["polls"] == 1 and r["bounded_exhaustion"] is True

    @pytest.mark.parametrize("doc,reason", [
        ({"id": "x", "status": "complete", "total_count": 2, "success_count": 1, "failure_count": 0,
          "pending_count": 0, "successes": [{"id": "a"}]}, "STATUS_TOTAL_MISMATCH"),
        ({"id": "x", "status": "complete", "total_count": 1, "success_count": 1, "failure_count": 0,
          "pending_count": 0}, "STATUS_LIST_COUNT_MISMATCH"),
        ({"id": "x", "status": "done", "total_count": 0, "success_count": 0, "failure_count": 0,
          "pending_count": 0}, "STATUS_FIELDS"),
        ({"id": "x", "status": "complete", "total_count": 1, "success_count": 0, "failure_count": 0,
          "pending_count": 1, "pendings": [{"id": "a"}]}, "COMPLETE_WITH_PENDING")])
    def test_malformed_status_is_ambiguous(self, doc, reason):
        obs = HttpObservation("GET", "u", 200, {"content-type": BC.TAXII_MEDIA}, json.dumps(doc).encode(), "", "")
        c = classify_status(obs, [("a", "v")])
        assert c["aggregate"] == "AMBIGUOUS" and reason in c["reason"]

    def test_http_200_with_wrong_media_type_is_not_trusted(self):
        obs = HttpObservation("GET", "u", 200, {"content-type": "text/html"}, b"{}", "", "")
        assert classify_status(obs, [("a", "v")])["aggregate"] == "AMBIGUOUS"


class TestManifestAndBinding:
    def test_binding_exact_version_never_latest(self):
        m = read_manifest(replay(sequential=False), PROFILE, COL)
        assert m["completeness"] == "COMPLETE" and len(m["entries"]) >= 10
        items = [{"stix_id": "indicator--4a626fc7-a27d-4b63-a944-d67724caa964", "version": "2026-12-02T12:00:00.000Z",
                  "receipt_id": "e8a76773-bb87-4834-b494-a5ea13efb201"},
                 {"stix_id": E684, "version": "2026-12-02T12:00:09.000Z"},
                 {"stix_id": "indicator--4a626fc7-a27d-4b63-a944-d67724caa964", "version": "2026-12-02T12:00:00.000Z",
                  "receipt_id": "00000000-0000-4000-8000-000000000000"}]
        b = bind_items(m, items)
        assert b[0]["binding"] == "INDETERMINATE" and b[0]["reason"].startswith("OBSERVED_PENDING_M12")
        assert b[0]["tar_id"].startswith("urn:tar:eip155.31337:")
        assert b[1]["binding"] == "MISSING" and b[1]["reason"] == "EXACT_VERSION_ABSENT"
        assert b[1]["other_versions"] and b[1]["substituted_latest"] is False
        assert b[2]["binding"] == "BLOCKED" and b[2]["reason"] == "RECEIPT_MISMATCH"

    def test_recorded_paging_defect_detected(self):
        t = ReconstructedPagingReplay(EVD / "TAXII_READ_CONTRACT.json")
        prof = BcbctiProfile(PROFILE.base_url, PROFILE.kind, (COL,), page_limit=2)
        m = read_manifest(t, prof, COL)
        assert m["completeness"] == "INDETERMINATE" and m["reason"] == "PAGINATION_DEFECT_NO_PROGRESS"
        assert len(t.calls) == 2 and "added_after=" in t.calls[1]
        b = bind_items(m, [{"stix_id": "indicator--ffffffff-ffff-4fff-bfff-ffffffffffff", "version": "v"}])
        assert b[0]["binding"] == "INDETERMINATE"  # incomplete manifest never yields a clean MISSING

    def test_unverified_collection_blocked_and_unknown_collection_404(self):
        assert read_manifest(replay(), PROFILE, "e49e15a6-b93c-58ac-a569-0f45f6558e0f")["completeness"] == "BLOCKED"
        prof = BcbctiProfile(PROFILE.base_url, PROFILE.kind, (COL, "e49e15a6-b93c-58ac-a569-0f45f6558e0f"),
                             page_limit=None)
        m = read_manifest(replay(), prof, "e49e15a6-b93c-58ac-a569-0f45f6558e0f")
        assert (m["completeness"], m["reason"]) == ("UNAVAILABLE", "NOT_FOUND")

    def test_genuine_artifacts_verify_by_content_address(self):
        rows, _ = recorded_evidence()
        tokens = sorted({r["url"].rsplit("/", 1)[1][:-5] for r in rows if "/objects/" in r["url"]
                         and r["url"].split("/")[3] == "objects" and r["status"] == 200})
        assert len(tokens) == 12
        t = replay()
        for tok in tokens:
            res = verify_artifact(t, PROFILE, tok)
            assert res["result"] == "VALID" and res["reason"] == "CONTENT_ADDRESS_MATCH", tok
        assert verify_artifact(t, PROFILE, "invalid-digest")["result"] == "INVALID"
        res = verify_artifact(t, PROFILE, "A" * 43)
        assert res["result"] == "UNAVAILABLE"

    def test_tampered_recording_refused(self, tmp_path):
        rows, _ = recorded_evidence()
        r = next(x for x in rows if "/api/status/c17469b0" in x["url"])
        r["responseUtf8"] = r["responseUtf8"].replace("duplicate object", "accepted")
        p = tmp_path / "e.jsonl"
        p.write_text(json.dumps(r) + "\n")
        with pytest.raises(EvidenceIntegrityError):
            RecordedGenuineReplay(p).get(r["url"], accept=BC.TAXII_MEDIA, timeout_s=1)


class TestWriteBoundary:
    def test_no_write_path_exists(self):
        src = inspect.getsource(BC)
        assert 'method="POST"' not in src and "urlopen" not in src.replace("opener.open", "")
        for cls in (LoopbackHttpTransport, RecordedGenuineReplay, ReconstructedPagingReplay):
            assert not any(hasattr(cls, m) for m in ("post", "put", "delete", "patch"))

    @pytest.mark.parametrize("url", ["http://192.0.2.10:18080/api", "https://127.0.0.1/api",
                                     "http://example.invalid/api", "file:///etc/passwd"])
    def test_non_loopback_refused(self, url):
        with pytest.raises(ValidationFailed):
            LoopbackHttpTransport().get(url, accept=BC.TAXII_MEDIA, timeout_s=1)

    def test_live_loopback_get_only_no_redirect(self):
        status = next(r for r in recorded_evidence()[0] if "/api/status/c17469b0" in r["url"])
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen.append(("GET", self.path))
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "http://192.0.2.10/")
                    self.end_headers()
                    return
                body = status["responseUtf8"].encode()
                self.send_response(200)
                self.send_header("Content-Type", BC.TAXII_MEDIA)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                seen.append(("POST", self.path))
                self.send_response(500)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            prof = BcbctiProfile(f"http://127.0.0.1:{srv.server_port}", "GENUINE_LAB", (COL,), max_polls=2)
            r = poll_status(LoopbackHttpTransport(), prof, "c17469b0-04ea-47fd-b69f-54e53ad3cc5f",
                            [(E684, "2026-12-02T12:00:00.000Z")], sleep=nosleep)
            assert r["final"]["aggregate"] == "REJECTED"
            obs = LoopbackHttpTransport().get(f"http://127.0.0.1:{srv.server_port}/redirect", accept="x", timeout_s=2)
            assert obs.status == 302  # not followed
        finally:
            srv.shutdown()
        assert all(m == "GET" for m, _ in seen)


class TestIntents:
    @pytest.fixture
    def sh(self, plat, A):
        plat.cti.create_collection(A["cti"], collection_id="col-1", name="P", classification="TLP:AMBER",
                                   correlation_id="c")
        for col in ("col-2", "col-3"):
            plat.cti.create_collection(A["cti"], collection_id=col, name=col, classification="TLP:AMBER",
                                       correlation_id="c")
        for col in ("col-1", "col-2", "col-3"):
            g = plat.shares.request_audience(A["cti"], collection_id=col, audience_id="org-partner",
                                             correlation_id="c")
            plat.shares.decide_audience(A["adm"], g["grant_id"], to="ACTIVE", reason="agreement",
                                        expected_revision=g["revision"], correlation_id="c")
        return plat

    def _bodies(self):
        rows, _ = recorded_evidence()
        return {r["label"].replace("-submit", ""): r["bodyUtf8"].encode() for r in rows if r["method"] == "POST"}

    def _take(self, p, a, body, col="col-1"):
        out = p.cti.receive(a["cti"], collection_id=col, envelope=body, source_id="lab-fixture",
                            assertion_kind="REPORTED_INDICATOR", correlation_id="c")
        keys = []
        for it in out["items"]:
            if it["outcome"] == "ACCEPTED":
                rec = p.repo.read(TA, "cti_object", it["key"])
                p.cti.activate(a["cus"], it["key"], policy_ref="lab", reason="lab", expected_revision=rec["revision"],
                               correlation_id="c")
            if "key" in it:
                keys.append(it["key"])
        return out, keys

    def _intent(self, p, a, keys, target=COL):
        return p.shares.prepare_intent(a["cti"], keys=keys, target_collection=target, audience=["org-partner"],
                                       profile=PROFILE, correlation_id="c")

    def test_genuine_p04_02_02_cases_classified_locally(self, sh, A):
        b = self._bodies()
        _, k = self._take(sh, A, b["A-exact"])
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["ADMISSIBLE"]
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["DUPLICATE"]          # A
        out, k = self._take(sh, A, b["B-reordered"])
        assert out["items"][0]["outcome"] == "DUPLICATE"                                              # B
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["DUPLICATE"]
        for label in ("E-newer-v2", "E-newer-v3"):
            _, k = self._take(sh, A, b[label])
            assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["ADMISSIBLE"]       # E
        _, k = self._take(sh, A, b["G-completed-repeat"])
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["DUPLICATE"]          # G
        _, k = self._take(sh, A, b["F-distinct-mixed"])
        assert sorted(i["local_class"] for i in self._intent(sh, A, k)["items"]) == ["ADMISSIBLE", "DUPLICATE"]
        _, k = self._take(sh, A, b["F-newer-control"])
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["ADMISSIBLE"]
        out, _ = self._take(sh, A, b["C-same-version-conflict"])
        assert out["items"][0]["outcome"] == "CONFLICT_QUARANTINED"                                   # C (local)
        _, k = self._take(sh, A, b["C-same-version-conflict"], col="col-2")
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["CONFLICT"]           # C (target)
        d_out = sh.cti.receive(A["cti"], collection_id="col-1", envelope=b["D-older-version"], source_id="lab",
                               assertion_kind="REPORTED_INDICATOR", correlation_id="c")["items"][0]
        rec = sh.repo.read(TA, "cti_object", d_out["key"])
        with pytest.raises(StateNotReady):
            sh.cti.activate(A["cus"], d_out["key"], policy_ref="lab", reason="lab", expected_revision=rec["revision"],
                            correlation_id="c")                                                      # D (local)
        _, k = self._take(sh, A, b["D-older-version"], col="col-3")
        assert [i["local_class"] for i in self._intent(sh, A, k)["items"]] == ["OLDER_VERSION"]       # D (target)
        _, k = self._take(sh, A, b["N09-absent-collection"])
        s = self._intent(sh, A, k, target="e49e15a6-b93c-58ac-a569-0f45f6558e0f")
        assert s["state"] == "BLOCKED" and s["items"][0]["reason"] == "COLLECTION_NOT_IN_VERIFIED_PROFILE"
        for neg in ("N04-required-pattern", "N05-invalid-id", "N07-type-mismatch", "N08-unknown-type"):
            out, k = self._take(sh, A, b[neg])
            assert out["items"][0]["outcome"] == "QUARANTINED" and k == []

    def test_upstream_same_version_unknown_digest_blocked(self, sh, A):
        _, k = self._take(sh, A, self._bodies()["A-exact"])
        m = {"entries": [{"id": E684, "version": "2026-12-02T12:00:00.000Z"}]}
        s = sh.shares.prepare_intent(A["cti"], keys=k, target_collection=COL, audience=["org-partner"],
                                     profile=PROFILE, upstream_manifest=m, correlation_id="c")
        assert s["items"][0]["reason"] == "SAME_VERSION_OBSERVED_UPSTREAM_DIGEST_UNVERIFIED"

    def test_approval_ends_blocked_and_dispatch_refused(self, sh, A):
        _, k = self._take(sh, A, self._bodies()["E-newer-v2"])
        s = self._intent(sh, A, k)
        assert s["state"] == "PREPARED" and s["external_writes"] == 0
        with pytest.raises(NotVisible):  # ACT-CTI holds no CAP-17-01 approve (uniform resource-scoped 404)
            sh.shares.approve_intent(A["cti"], s["intent_id"], reason="self", expected_revision=s["revision"],
                                     correlation_id="c")
        from veritrace_soc.model import Actor
        dual = Actor("t-alpha:dual", TA, ("ACT-CTI", "ACT-CUSTODIAN"))
        s2 = sh.shares.prepare_intent(dual, keys=k, target_collection=COL, audience=["org-partner"], profile=PROFILE,
                                      correlation_id="c")
        assert s2["items"][0]["local_class"] == "DUPLICATE"  # the first intent already holds this exact version
        s = sh.shares.approve_intent(A["cus"], s["intent_id"], reason="disclosure reviewed",
                                     expected_revision=s["revision"], correlation_id="c")
        assert (s["state"], s["reason"], s["dispatch"]) == ("BLOCKED", "GENUINE_WRITE_NOT_AUTHORIZED", "NOT_PERFORMED")
        with pytest.raises(BC.WriteNotAuthorized):
            sh.shares.dispatch(A["int"], s["intent_id"])
        assert [w.kind for w in sh.repo.work(TA) if w.kind.startswith("BCBCTI")] == []

    def test_requester_cannot_approve_own_intent(self, sh, A):
        from veritrace_soc.model import Actor
        dual = Actor("t-alpha:dual", TA, ("ACT-CTI", "ACT-CUSTODIAN"))
        _, k = self._take(sh, A, self._bodies()["E-newer-v3"])
        s = sh.shares.prepare_intent(dual, keys=k, target_collection=COL, audience=["org-partner"], profile=PROFILE,
                                     correlation_id="c")
        assert s["state"] == "PREPARED"
        with pytest.raises(Forbidden):
            sh.shares.approve_intent(dual, s["intent_id"], reason="self", expected_revision=s["revision"],
                                     correlation_id="c")

    def test_audience_must_be_granted_and_revocation_applies(self, sh, A):
        _, k = self._take(sh, A, self._bodies()["E-newer-v2"])
        s = sh.shares.prepare_intent(A["cti"], keys=k, target_collection=COL, audience=["org-unknown"],
                                     profile=PROFILE, correlation_id="c")
        assert s["items"][0]["reason"] == "AUDIENCE_NOT_GRANTED"
        g = [x for x in sh.repo.scan(TA, "cti_audience") if x["collection_id"] == "col-1"][0]
        sh.shares.decide_audience(A["adm"], g["grant_id"], to="REVOKED", reason="ended",
                                  expected_revision=g["revision"], correlation_id="c")
        s = self._intent(sh, A, k)
        assert s["items"][0]["reason"] == "AUDIENCE_NOT_GRANTED"

    def test_track_recorded_genuine_submission(self, plat, A):
        t = plat.shares.track_status(A["int"], replay(), PROFILE, status_id="4e7254d0-9307-4659-b4e3-02a568d9f4c9",
                                     expected=[("indicator--4a626fc7-a27d-4b63-a944-d67724caa964",
                                                "2026-12-02T12:00:00.000Z")], sleep=nosleep, correlation_id="c")
        assert t["aggregate"] == "MANIFEST_PENDING" and t["upstream_kind"] == "RECORDED_GENUINE_REPLAY"
        with pytest.raises(ValidationFailed):
            plat.shares.track_status(A["int"], replay(), BcbctiProfile("http://127.0.0.1:18080", "GENUINE_LAB",
                                                                      (COL,)), status_id="x", expected=[],
                                     correlation_id="c")
