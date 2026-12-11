"""TAR Profiles: VERITRACE records point to a profile TAR that describes their type.

Official basis: Getting Started Guide v1.1, p.1, "Good to know": "TAR Profiles: any JSON is accepted, but in the
Compellio model a record points to a profile that describes its type." DCAP.Web's README shows the mechanism: a
profile is a TAR holding a JSON-LD document, and a record names it by its TAR URN in ``@context`` with its kind in
``@type``.

Reproduced on the submission tag c4bc920 (Cloud web, 2026-12-11): manifest TARs carry no ``@context``; there is no
way to register a profile; the verifier has no profile check.

TEST DOUBLE notice: every Registry and chain observation here comes from lab/registry_double.py. Expected
outcomes are derived from the profile definition and the MEC04 verification rules, not from the code under test.
"""

from __future__ import annotations

import json
import uuid

import pytest

from conftest import drain
from test_test_double_boundary import run_verifier
from test_workflow_services import commit, intent_state, login

MANIFEST = "veritrace.evidence-manifest"


@pytest.fixture()
def tenant(lab_env):
    """A fresh tenant per test: profile registrations persist in the session database, so no test may leave a
    registered profile in the shared tenants that other test modules commit evidence in."""
    from veritrace import cli

    slug = f"t-prof-{uuid.uuid4().hex[:8]}"
    owner = lab_env["owner"]
    tid = cli.create_tenant(owner, slug, slug)
    cli.provision_lab_keys(owner, lab_env["data"], tid)
    lab_env["creds"][slug] = {"tenant_id": tid}
    for user, _d, roles, kind in cli.DEMO_PRINCIPALS:
        lab_env["creds"][slug][user] = cli.create_principal(owner, tid, user, user, roles,
                                                            f"pw-{slug}-{user}-0123456789", kind)
    return slug


def register(services, tenant, name=MANIFEST, role="custodian"):
    p = login(services, tenant, role)
    it = services.gateway.request_profile_registration(p, name, correlation_id="test")
    drain(services)
    return p, intent_state(services, p, it["intent_id"])


def payload_of(services, p, iid):
    with services.db.tenant_tx(p.tenant_id) as t:
        return json.loads(t.one("SELECT payload FROM vt.reg_intent WHERE intent_id = $1", iid)["payload"])


# ------------------------------------------------------------------ definitions
def test_profile_documents_are_canonical_distinct_and_typed():
    from veritrace_verify import tar_profiles as tp

    assert set(tp.PROFILE_NAMES) == {MANIFEST, "veritrace.merkle-evidence-batch"}
    ids = {tp.document(n)["@id"] for n in tp.PROFILE_NAMES}
    types = {tp.record_type(n) for n in tp.PROFILE_NAMES}
    assert len(ids) == len(types) == 2
    for n in tp.PROFILE_NAMES:
        d = tp.document(n)
        assert isinstance(d["@context"], dict) and d["@type"] == "veritrace:TarProfile"
        assert tp.document_matches(n, {**d, "veritrace_intent": "x"}) and tp.profile_named_by(d) == n
        assert not tp.document_matches(n, {**d, "schema:title": "altered"})
        assert len(tp.document_sha256(n)) == 64


# ------------------------------------------------------------------ registration
def test_profile_registration_creates_a_verified_tar_holding_the_canonical_document(lab_env, services, double,
                                                                                    tenant):
    from veritrace_verify import tar_profiles as tp

    p, d = register(services, tenant)
    assert (d["subject_type"], d["state"], d["profile"]) == ("TAR_PROFILE", "VERIFIED", MANIFEST)
    stored = payload_of(services, p, d["intent_id"])
    assert tp.document_matches(MANIFEST, stored) and stored["veritrace_intent"] == d["intent_id"]
    on_registry = [v[-1]["data"] for v in double.state.tars.values()
                   if v[-1]["data"].get("veritrace_intent") == d["intent_id"]]
    assert len(on_registry) == 1 and tp.document_matches(MANIFEST, on_registry[0])


def test_profile_registration_is_idempotent_per_tenant(lab_env, services, double, tenant):
    p, d1 = register(services, tenant)
    again = services.gateway.request_profile_registration(p, MANIFEST, correlation_id="test")
    assert again["intent_id"] == d1["intent_id"]
    assert sum(v[-1]["data"].get("veritrace_intent") == d1["intent_id"] for v in double.state.tars.values()) == 1


def test_unknown_profile_is_refused(lab_env, services, double, tenant):
    from veritrace.errors import BadRequest

    with pytest.raises(BadRequest):
        services.gateway.request_profile_registration(login(services, tenant, "custodian"), "veritrace.other",
                                                      correlation_id="test")


def test_profile_registration_requires_registry_request(lab_env, services, double, tenant):
    from veritrace.errors import Forbidden

    with pytest.raises(Forbidden):
        services.gateway.request_profile_registration(login(services, tenant, "auditor"), MANIFEST,
                                                      correlation_id="test")


# ------------------------------------------------------------------ records point to the profile
def test_manifest_record_points_to_the_verified_profile(lab_env, services, double, tenant):
    from veritrace_verify import tar_profiles as tp

    _, prof = register(services, tenant)
    c, _eid, iid = commit(services, tenant=tenant)
    body = payload_of(services, c, iid)
    assert body["@context"] == prof["tar_id"] and body["@type"] == tp.record_type(MANIFEST)
    assert intent_state(services, c, iid)["state"] == "VERIFIED"


def test_manifest_record_without_a_registered_profile_carries_no_context(lab_env, services, double, tenant):
    c, _eid, iid = commit(services, tenant=tenant)
    body = payload_of(services, c, iid)
    assert "@context" not in body and "@type" not in body


def test_profile_of_another_tenant_is_never_referenced(lab_env, services, double, tenant):
    register(services, tenant)
    c, _eid, iid = commit(services, tenant="t-bravo")
    assert "@context" not in payload_of(services, c, iid)


# ------------------------------------------------------------------ independent verifier
def _package(services, tenant):
    c, eid, _ = commit(services, tenant=tenant)
    drain(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, tenant, "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    return data


def _verify(lab_env, double, data, tmp_path, tenant):
    from conftest import trust_doc
    from veritrace.keys import Keyring

    trust = trust_doc(lab_env, double)
    tid = str(lab_env["creds"][tenant]["tenant_id"])
    trust["signing_keys"] = [dict(k, tenant_scope=[tid], key_state="ACTIVE")
                             for k in Keyring(lab_env["data"], tid).public_trust_entries()]
    path = tmp_path / f"p{len(list(tmp_path.glob('p*.zip')))}.zip"
    path.write_bytes(data)
    code, rep = run_verifier(path, trust, tmp_path, "--profile", "simulated-anchor")
    return code, rep, {c["id"]: (c["outcome"], c["reason"]) for c in rep["checks"]}


def test_verifier_checks_the_profile_reference(lab_env, services, double, tmp_path, tenant):
    register(services, tenant)
    code, rep, ck = _verify(lab_env, double, _package(services, tenant), tmp_path, tenant)
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED")
    assert ck["commitment_1_evidence_manifest_profile_reference"] == ("VALID", "MATCH")
    assert ck["commitment_2_tar_profile_payload_binding"] == ("VALID", "MATCH")
    for stage in ("network_identity", "event_binding", "receipt", "confirmation", "registry_crosscheck"):
        assert ck[f"commitment_2_tar_profile_{stage}"] == ("VALID", "MATCH"), stage


def test_verifier_without_profile_reports_not_applicable(lab_env, services, double, tmp_path, tenant):
    code, rep, ck = _verify(lab_env, double, _package(services, tenant), tmp_path, tenant)
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED")
    assert ck["commitment_1_evidence_manifest_profile_reference"][0] == "NOT_APPLICABLE"


def test_verifier_refuses_a_profile_whose_content_is_not_canonical(lab_env, services, double, tmp_path,
                                                                    monkeypatch, tenant):
    from veritrace_verify import tar_profiles as tp

    real = tp.document

    def altered(name):  # a producer that registered a different document under the VERITRACE profile @id
        d = real(name)
        d["veritrace:verification"] = "trust the producer"
        return d
    monkeypatch.setattr("veritrace.registry.gateway.tar_profiles.document", altered)
    register(services, tenant)
    monkeypatch.undo()
    code, rep, ck = _verify(lab_env, double, _package(services, tenant), tmp_path, tenant)
    assert ck["commitment_2_tar_profile_payload_binding"] == ("INVALID", "CONTENT_MISMATCH")
    assert ck["commitment_1_evidence_manifest_profile_reference"] == ("INVALID", "PROFILE_NOT_BOUND")
    assert rep["disposition"] != "VERIFIED_SIMULATED" and code != 4


def test_verifier_refuses_a_record_whose_profile_is_missing_from_the_package(lab_env, services, double, tmp_path,
                                                                             monkeypatch, tenant):
    register(services, tenant)
    monkeypatch.setattr("veritrace.packages.PackageService._profile_subjects", staticmethod(lambda t, payload: []))
    code, rep, ck = _verify(lab_env, double, _package(services, tenant), tmp_path, tenant)
    assert ck["commitment_1_evidence_manifest_profile_reference"] == ("MISSING", "MISSING_EVIDENCE")
    assert rep["disposition"] != "VERIFIED_SIMULATED" and code != 4


def test_tar_profile_subject_type_is_accepted_by_the_schema(lab_env, services):
    with services.db.tx() as t:
        row = t.one("SELECT pg_get_constraintdef(oid) AS d FROM pg_constraint "
                    "WHERE conname = 'reg_intent_subject_type_check'")
    assert "TAR_PROFILE" in row["d"]
