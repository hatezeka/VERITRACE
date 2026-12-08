"""P27: STIX admission, private versioned CTI (SM-10), quality factors and event-to-intelligence matching."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest
from soc_fixtures import T0, TA, TB, payload, raw, recorded_evidence

from veritrace.errors import Forbidden, NotVisible, StateNotReady
from veritrace_soc.stix import admit_envelope, admit_object, parse_pattern, pattern_observables

IND = {"type": "indicator", "spec_version": "2.1", "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
       "created": "2026-11-30T00:00:00.000Z", "modified": "2026-11-30T00:00:00.000Z", "name": "Synthetic",
       "pattern": "[ipv4-addr:value = '192.0.2.7']", "pattern_type": "stix",
       "valid_from": "2026-11-30T00:00:00.000Z", "valid_until": "2026-12-31T00:00:00.000Z", "confidence": 70,
       "indicator_types": ["malicious-activity"], "created_by_ref": "identity--f431f809-377b-45e0-aa1c-6a4751cae5ff"}


def env(*objs) -> bytes:
    return json.dumps({"objects": list(objs)}).encode()


def v(obj, modified, **kw):
    o = copy.deepcopy(obj)
    o["modified"] = modified
    o.update(kw)
    return o


class TestStixAdmission:
    def test_valid_indicator_and_observables(self):
        a = admit_object(IND)
        assert a.ok and a.version == IND["modified"] and a.digest.startswith("sha256:")
        assert a.observables[0]["type"] == "ipv4-addr" and a.observables[0]["value"] == "192.0.2.7"
        assert a.observables[0]["sco_id"].startswith("ipv4-addr--")

    @pytest.mark.parametrize("mut,issue", [
        ({"pattern": "  "}, "INVALID_PATTERN"), ({"id": "indicator--not-a-uuid"}, "INVALID_IDENTIFIER"),
        ({"id": "report--3d4bb335-94e9-55f1-a2b0-b00a466f6f86"}, "IDENTIFIER_TYPE_MISMATCH"),
        ({"type": "veritrace-unsupported", "id": "veritrace-unsupported--7c3a46b9-fb14-52ad-8bd9-5a892a416a6c"},
         "UNSUPPORTED_TYPE"), ({"modified": "invalid-timestamp"}, "INVALID_MODIFIED"),
        ({"modified": "2026-11-29T00:00:00.000Z"}, "MODIFIED_BEFORE_CREATED"), ({"spec_version": "2.0"},
                                                                                 "SPEC_VERSION_NOT_2_1"),
        ({"confidence": 101}, "INVALID_CONFIDENCE"), ({"confidence": True}, "INVALID_CONFIDENCE"),
        ({"valid_until": "2026-11-01T00:00:00.000Z"}, "VALID_UNTIL_NOT_AFTER_VALID_FROM"),
        ({"pattern": "ipv4-addr:value = '1'"}, "INVALID_STIX_PATTERN"), ({"evil": 1}, "UNKNOWN_PROPERTY"),
        ({"created_by_ref": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f"}, "CREATED_BY_REF_NOT_IDENTITY"),
        ({"labels": [1]}, "INVALID_LABELS")])
    def test_invalid_objects_rejected(self, mut, issue):
        o = {k: val for k, val in {**IND, **mut}.items() if val is not None}
        a = admit_object(o)
        assert not a.ok and any(i.startswith(issue) for i in a.issues), a.issues

    def test_missing_pattern(self):
        o = dict(IND)
        del o["pattern"]
        assert "MISSING_REQUIRED_PATTERN" in admit_object(o).issues

    def test_key_order_does_not_change_digest(self):
        rev = dict(reversed(list(IND.items())))
        assert admit_object(rev).digest == admit_object(IND).digest

    def test_custom_properties_allowed(self):
        assert admit_object({**IND, "x_veritrace_note": "lab"}).ok

    def test_pattern_subset(self):
        obs, notes = pattern_observables("[domain-name:value = 'Example.INVALID'] OR [ipv4-addr:value = '192.0.2.9']")
        assert {(o["type"], o["value"]) for o in obs} == {("domain-name", "example.invalid"),
                                                          ("ipv4-addr", "192.0.2.9")}
        obs, notes = pattern_observables("[file:hashes.'SHA-256' = '" + "AB" * 32 + "' AND file:name = 'x']")
        assert obs[0]["conjunctive"] and "CONJUNCTIVE_PATTERN_SINGLE_TERM_MATCH_IS_PARTIAL" in notes
        obs, notes = pattern_observables("[network-traffic:dst_port > 443]")
        assert obs == [] and notes[0].startswith("PATTERN_OUTSIDE_MATCHING_SUBSET")
        assert parse_pattern("[url:value = 'http://a.invalid/x\\'y']")["observations"][0]["comparisons"][0][
            "value"] == "http://a.invalid/x'y"

    @pytest.mark.parametrize("body,issue", [(b'{"objects":[', "MALFORMED_JSON"), (b'{"objects":{"type":"x"}}',
                                                                                  "INVALID_ENVELOPE"),
                                            (b'{"objects":[]}', "ENVELOPE_OBJECT_COUNT"),
                                            (b'{"objects":[{}],"objects":[{}]}', "MALFORMED_JSON"),
                                            (b'{"objects":[{}],"x":1}', "UNKNOWN_ENVELOPE_PROPERTY")])
    def test_envelope_negatives(self, body, issue):
        e = admit_envelope(body)
        assert not e.ok and issue in e.issues

    def test_genuine_lab_negative_fixtures_refused_locally(self):
        """N04/N05/N07/N08 were *accepted* by the genuine BCBCTI lab (P04.02.02); local admission refuses them."""
        rows, _ = recorded_evidence()
        bodies = {r["label"].replace("-submit", ""): r["bodyUtf8"] for r in rows if r["method"] == "POST"}
        expect = {"N01-malformed-json": "MALFORMED_JSON", "N02-invalid-envelope": "INVALID_ENVELOPE",
                  "N04-required-pattern": "MISSING_REQUIRED_PATTERN", "N05-invalid-id": "INVALID_IDENTIFIER",
                  "N06-invalid-timestamp": "INVALID_MODIFIED", "N07-type-mismatch": "IDENTIFIER_TYPE_MISMATCH",
                  "N08-unknown-type": "UNSUPPORTED_TYPE"}
        for label, issue in expect.items():
            e = admit_envelope(bodies[label].encode())
            found = e.issues + [i for it in e.items for i in it.issues]
            assert not e.ok and issue in found, (label, found)
        for label in ("A-exact", "B-reordered", "E-newer-v2", "N03-media", "N09-absent-collection"):
            assert admit_envelope(bodies[label].encode()).ok, label
        a, b = (admit_envelope(bodies[x].encode()).items[0].digest for x in ("A-exact", "B-reordered"))
        assert a == b  # reordered resubmission is the same object (RFC 8785)


@pytest.fixture
def cti(plat, A, B):
    for a in (A, B):
        plat.cti.create_collection(a["cti"], collection_id="col-1", name="Private", classification="TLP:AMBER",
                                   correlation_id="c")
    return plat


def receive(p, a, *objs, kind="REPORTED_INDICATOR", source="src-feed-1", col="col-1"):
    return p.cti.receive(a["cti"], collection_id=col, envelope=env(*objs), source_id=source, assertion_kind=kind,
                         correlation_id="c")


def activate(p, a, key):
    rec = p.repo.read(a["cti"].tenant_id, "cti_object", key)
    return p.cti.activate(a["cus"], key, policy_ref="policy-cti-1", reason="reviewed",
                          expected_revision=rec["revision"], correlation_id="c")


class TestCtiLifecycle:
    def test_accept_duplicate_conflict_older(self, cti, A):
        r = receive(cti, A, IND)["items"][0]
        assert r["outcome"] == "ACCEPTED"
        assert receive(cti, A, dict(reversed(list(IND.items()))))["items"][0]["outcome"] == "DUPLICATE"
        c = receive(cti, A, {**IND, "name": "different content same version"})["items"][0]
        assert c["outcome"] == "CONFLICT_QUARANTINED"
        assert cti.cti.get(A["cti"], r["key"])["object"]["name"] == "Synthetic"  # original untouched
        v2 = receive(cti, A, v(IND, "2026-12-01T00:00:00.000Z"))["items"][0]
        older = receive(cti, A, v(IND, "2026-11-30T12:00:00.000Z"))["items"][0]
        assert older["older_than_latest"] is True
        activate(cti, A, v2["key"])
        with pytest.raises(StateNotReady):  # an older version never becomes current
            activate(cti, A, older["key"])
        with pytest.raises(StateNotReady):
            activate(cti, A, r["key"])

    def test_activation_supersedes_and_requires_distinct_reviewer(self, cti, A):
        k1 = receive(cti, A, IND)["items"][0]["key"]
        with pytest.raises(NotVisible):  # ACT-CTI has no CAP-16-01 review (uniform resource-scoped 404)
            cti.cti.activate(A["cti"], k1, policy_ref="p", reason="r", expected_revision=1, correlation_id="c")
        from veritrace_soc.model import Actor
        both = Actor("t-alpha:both", TA, ("ACT-CTI", "ACT-CUSTODIAN"))
        k_self = cti.cti.receive(both, collection_id="col-1", envelope=env(v(IND, "2026-12-02T00:00:00.000Z")),
                                 source_id="s", assertion_kind="REPORTED_INDICATOR", correlation_id="c")["items"][0]["key"]
        with pytest.raises(Forbidden):
            cti.cti.activate(both, k_self, policy_ref="p", reason="r", expected_revision=1, correlation_id="c")
        a1 = activate(cti, A, k1)
        assert a1["state"] == "ACTIVE" and a1["policy_ref"] == "policy-cti-1"
        k2 = receive(cti, A, v(IND, "2026-12-01T00:00:00.000Z"))["items"][0]["key"]
        activate(cti, A, k2)
        hist = cti.cti.versions(A["an"], "col-1", IND["id"])
        assert [x["state"] for x in hist] == ["SUPERSEDED", "ACTIVE", "ACCEPTED"]
        assert [w.kind for w in cti.repo.work(TA)].count("CTI_CORRELATE") == 2

    def test_source_revocation_and_local_revocation(self, cti, A):
        k1 = receive(cti, A, IND)["items"][0]["key"]
        activate(cti, A, k1)
        k2 = receive(cti, A, v(IND, "2026-12-01T00:00:00.000Z", revoked=True))["items"][0]["key"]
        out = activate(cti, A, k2)
        assert out["state"] == "REVOKED" and cti.cti.get(A["an"], k1)["state"] == "REVOKED"
        k3 = receive(cti, A, {**IND, "id": "indicator--5d6a4cbb-0f44-4b0b-8c47-1f2ac9f0f6d7"})["items"][0]["key"]
        a3 = activate(cti, A, k3)
        r = cti.cti.revoke(A["cti"], k3, reason="false positive feed", expected_revision=a3["revision"],
                           correlation_id="c")
        assert r["state"] == "REVOKED" and r["history"][-1]["reason"] == "false positive feed"
        with pytest.raises(StateNotReady):
            cti.cti.revoke(A["cti"], k3, reason="again", expected_revision=r["revision"], correlation_id="c")

    def test_staleness(self, cti, A):
        k = receive(cti, A, IND)["items"][0]["key"]
        activate(cti, A, k)
        assert cti.cti.refresh_staleness(A["wk"], dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc),
                                         correlation_id="c") == []
        assert cti.cti.refresh_staleness(A["wk"], dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc),
                                         correlation_id="c") == [k]
        assert cti.cti.get(A["an"], k)["state"] == "STALE"

    def test_quarantine_and_kind_mismatch(self, cti, A):
        out = receive(cti, A, {**IND, "id": "indicator--not-a-uuid"})["items"][0]
        assert out["outcome"] == "QUARANTINED" and cti.repo.scan(TA, "cti_object") == []
        rel = {"type": "relationship", "spec_version": "2.1", "id": "relationship--0b2c2f39-3c1f-4c55-9df8-0aa3d0b1c6e1",
               "created": "2026-11-30T00:00:00.000Z", "modified": "2026-11-30T00:00:00.000Z",
               "relationship_type": "indicates", "source_ref": IND["id"],
               "target_ref": "malware--a5f2d8f1-6a2d-4d6f-8c1e-6b6e1f4e7b10"}
        assert receive(cti, A, rel, kind="REPORTED_INDICATOR")["items"][0]["reasons"] == ["ASSERTION_KIND_TYPE_MISMATCH"]
        assert receive(cti, A, rel, kind="INFERRED_RELATIONSHIP")["items"][0]["outcome"] == "ACCEPTED"

    def test_quality_factors_are_separate_and_copies_do_not_compound(self, cti, A):
        k = receive(cti, A, IND)["items"][0]["key"]
        other_origin = {**IND, "id": "indicator--0c7b5e1e-9a59-4c47-8a4e-0e5b8f8f3f61",
                        "created_by_ref": "identity--3a1c7c43-6f6e-4b8e-8c55-1d2f2e7a9b11", "confidence": 20,
                        "indicator_types": ["benign"]}
        copy_ = {**IND, "id": "indicator--6b2d2a3b-7f0a-4d6c-9c55-2a1c9d3e4f50"}  # same producer: dependent
        receive(cti, A, other_origin, source="src-feed-2")
        receive(cti, A, copy_, source="src-feed-3")
        cti.cti.register_source(A["cti"], source_id="src-feed-1", name="Feed 1", reliability="B",
                                basis="12 months adjudicated", correlation_id="c")
        a = cti.cti.assess(A["cti"], k, now=T0, tenant_asset_observables=[("ipv4-addr", "192.0.2.7")],
                           correlation_id="c")
        f = a["factors"]
        assert a["aggregate_score"] is None and set(f) == {"PROVENANCE_INTEGRITY", "FRESHNESS", "CORROBORATION",
                                                           "RELEVANCE", "RELIABILITY_CONFIDENCE"}
        assert f["CORROBORATION"]["independent_origins"] == 1 and f["CORROBORATION"]["dependent_copies_excluded"] == 1
        assert f["CORROBORATION"]["state"] == "CONFLICT"  # malicious vs benign claims both preserved
        assert f["RELIABILITY_CONFIDENCE"]["producer_confidence"] == 70
        assert f["RELIABILITY_CONFIDENCE"]["source_reliability"] == "B"
        assert f["FRESHNESS"]["status"] == "WITHIN_VALIDITY" and f["RELEVANCE"]["asset_observable_matches"] == 1
        assert cti.cti.assess(A["cti"], k, now=T0, correlation_id="c")["version"] == 2


class TestMatching:
    @pytest.fixture
    def m(self, ready, A, B):
        for a in (A, B):
            ready.cti.create_collection(a["cti"], collection_id="col-1", name="P", classification="TLP:AMBER",
                                        correlation_id="c")
        return ready

    def test_relevant_match_is_distinct_entity_with_context_detection(self, m, A):
        k = receive(m, A, IND)["items"][0]["key"]
        activate(m, A, k)
        r = m.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        ms = m.repo.scan(TA, "intel_match")
        assert len(ms) == 1 and ms[0]["classification"] == "RELEVANT_ACTIVE" and ms[0]["not_proof_of_compromise"]
        assert ms[0]["event"]["ref_id"] == r.event["event_id"] and ms[0]["cti"]["version"] == IND["modified"]
        dets = {d["rule_id"] for d in m.repo.scan(TA, "detection")}
        assert "builtin.context.cti-match" in dets
        ctx = [a for a in m.repo.scan(TA, "alert") if a["rule"]["family"] == "CONTEXT"][0]
        assert "CTI_SOURCE_CLAIM" in ctx["uncertainty"]["reasons"] and m.repo.scan(TA, "incident") == []

    def test_out_of_validity_stale_revoked(self, m, A, clock):
        k = receive(m, A, {**IND, "valid_from": "2026-12-05T00:00:00.000Z"})["items"][0]["key"]
        activate(m, A, k)
        m.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert [x["classification"] for x in m.repo.scan(TA, "intel_match")] == ["OUT_OF_VALIDITY_WINDOW"]
        assert not any(d["rule_id"] == "builtin.context.cti-match" for d in m.repo.scan(TA, "detection"))
        rec = m.cti.get(A["an"], k)
        m.cti.revoke(A["cti"], k, reason="r", expected_revision=rec["revision"], correlation_id="c")
        m.events.ingest(A["wk"], raw(TA, "o-2", T0, payload(T0, 1)), correlation_id="c")
        assert sorted(x["classification"] for x in m.repo.scan(TA, "intel_match")) == [
            "OUT_OF_VALIDITY_WINDOW", "REVOKED_EXCLUDED"]

    def test_foreign_tenant_indicator_never_matches_or_discloses(self, m, A, B):
        k = receive(m, B, IND)["items"][0]["key"]
        activate(m, B, k)
        m.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        assert m.repo.scan(TA, "intel_match") == []
        with pytest.raises(NotVisible):
            m.cti.get(A["an"], k)

    def test_partial_pattern_term_and_retrospective(self, m, A):
        conj = {**IND, "pattern": "[ipv4-addr:value = '192.0.2.7' AND domain-name:value = 'example.invalid']"}
        m.events.ingest(A["wk"], raw(TA, "o-1", T0, payload(T0, 0)), correlation_id="c")
        k = receive(m, A, conj)["items"][0]["key"]
        activate(m, A, k)
        out = m.matches.correlate_indicator(A["wk"], k, start=T0, end=T0 + dt.timedelta(minutes=1))
        assert {x["classification"] for x in out} == {"PARTIAL_PATTERN_TERM"}
