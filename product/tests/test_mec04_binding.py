"""MEC04: receipt, event, genesis, Registry cross-check and confirmation binding (gateway and verifier).

TEST DOUBLE notice: every chain and Registry observation here is simulated by lab/registry_double.py.
Expected outcomes are derived from the qualified contract rules in MEC04_VERIFICATION_CONTRACT.md,
not from the implementation under test.
"""

from __future__ import annotations

import json
import time

import pytest

from conftest import drain, make_settings
from test_test_double_boundary import run_verifier
from test_workflow_services import commit, intent_state, login

INVALID_STATES = ("INVALID",)
NEVER_VERIFIED = ("AMBIGUOUS", "MANUAL_REVIEW", "SUBMITTED", "INVALID", "BLOCKED")


def faulted(services, double, mode, **kw):
    double.set_fault(mode)
    try:
        c, eid, iid = commit(services)
    finally:
        double.set_fault("normal")
    return c, eid, intent_state(services, c, iid)


def settle(services, c, iid, rounds=4):
    for _ in range(rounds):
        time.sleep(2.1)
        drain(services)
    return intent_state(services, c, iid)


# ------------------------------------------------------------------ gateway: success
def test_successful_qualified_receipt_binds_everything(lab_env, services, double):
    c, eid, d = faulted(services, double, "normal")
    assert d["state"] == "VERIFIED" and d["evidence_profile"] == "MEC04_V1"
    b = d["bindings"][0]
    assert b["receipt_status"] == "SUCCESS" and b["tx_hash"].startswith("0x") and len(b["tx_hash"]) == 66
    assert b["chain_index"] == 0 and b["log_index"] == 0 and b["genesis_hash"] == double.genesis_hash
    assert b["confirmation_status"] == "CONFIRMED_LAB_POLICY" and b["confirmations"] >= 1
    assert b["registry_receipt_id"] and b["evidence_profile"] == "MEC04_V1"
    tx = double.state.txs[b["tx_hash"]]
    assert tx["to"] is None and tx["blockHash"] == b["block_hash"]  # independent fixture expectation


# ------------------------------------------------------------------ gateway: invalid effects
@pytest.mark.parametrize("mode,reason", [
    ("receipt_reverted", "TRANSACTION_REVERTED"),
    ("receipt_wrong_tx", "WRONG_TRANSACTION"),
    ("receipt_wrong_contract", "WRONG_TRANSACTION"),
    ("event_wrong_topic", "WRONG_EVENT"),
    ("event_wrong_index", "WRONG_VERSION"),
    ("creation_checksum_mismatch", "WRONG_TRANSACTION"),
    ("wrong_owner", "WRONG_TRANSACTION"),
    ("wrong_registry_version", "REGISTRY_MISMATCH"),
    ("receipt_route_contradiction", "REGISTRY_MISMATCH"),
    ("receipt_route_missing", "REGISTRY_MISMATCH"),
])
def test_contradictory_or_failed_evidence_is_invalid(lab_env, services, double, mode, reason):
    _, _, d = faulted(services, double, mode)
    assert (d["state"], d["reason"]) == ("INVALID", reason), (mode, d["state"], d["reason"])
    assert not d["genuine_anchor"]


@pytest.mark.parametrize("mode", ["ack_without_commit", "event_wrong_checksum"])
def test_missing_commitment_event_is_never_verified(lab_env, services, double, mode):
    c, _, d = faulted(services, double, mode)
    assert d["state"] == "AMBIGUOUS" and d["reason"] == "REGISTRY_ACK_WITHOUT_CHAIN_COMMITMENT"
    assert settle(services, c, d["intent_id"])["state"] == "MANUAL_REVIEW"


@pytest.mark.parametrize("mode,reason", [("receipt_missing", "RECEIPT_UNAVAILABLE"),
                                         ("receipt_block_mismatch", "REORGANIZED_OR_CONTRADICTORY"),
                                         ("noncanonical_block", "REORGANIZED_OR_CONTRADICTORY")])
def test_unavailable_or_contradictory_chain_evidence_never_times_out_into_success(lab_env, services, double, mode,
                                                                                    reason):
    c, _, d = faulted(services, double, mode)
    assert d["state"] in ("SUBMITTED", "MANUAL_REVIEW") and d["reason"] == reason, (d["state"], d["reason"])
    final = settle(services, c, d["intent_id"])
    assert final["state"] == "MANUAL_REVIEW" and final["reason"] == reason  # budget exhausted, still not VERIFIED


def test_repeated_checksum_is_ambiguous(lab_env, services, double):
    _, _, d = faulted(services, double, "repeated_checksum")
    assert d["state"] == "MANUAL_REVIEW" and d["reason"] == "INDETERMINATE:NON_UNIQUE"


# ------------------------------------------------------------------ gateway: trusted identity
def _with(lab_env, double, **over):
    from veritrace.api import Services
    return Services(make_settings(lab_env, double, **over))


@pytest.mark.parametrize("over,state,reason", [
    ({"genesis_hash": "0x" + "11" * 32}, "INVALID", "WRONG_GENESIS"),
    ({"expected_tar_code_sha256": "22" * 32}, "INVALID", "WRONG_CONTRACT"),
    ({"expected_creation_code_sha256": "33" * 32}, "INVALID", "WRONG_CONTRACT"),
    ({"genesis_hash": None}, "MANUAL_REVIEW", "INDETERMINATE:UNPINNED"),
    ({"expected_creation_code_sha256": None, "creation_code_length": None}, "MANUAL_REVIEW", "INDETERMINATE:UNPINNED"),
])
def test_trusted_network_identity(lab_env, double, over, state, reason):
    s = _with(lab_env, double, **over)
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert (d["state"], d["reason"]) == (state, reason)
    finally:
        s.db.close()


def test_wrong_chain_id_from_rpc(lab_env, double):
    from registry_double import RegistryDouble
    other = RegistryDouble(chain_id=31338).start()  # RPC reports a different chain than the TAR identifier
    s = _with(lab_env, double, rpc_url=other.rpc_url)
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert (d["state"], d["reason"]) == ("INVALID", "WRONG_CHAIN")
    finally:
        s.db.close()
        other.stop()


def test_lab_confirmation_policy_only_on_lab_chain(lab_env, double):
    with pytest.raises(ValueError, match="LAB_ANVIL_INCLUSION"):
        make_settings(lab_env, double, chain_id=1)


def test_insufficient_confirmations_then_confirmed(lab_env, double):
    s = _with(lab_env, double, min_confirmations=3)
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert (d["state"], d["reason"]) == ("SUBMITTED", "CONFIRMATION_PENDING")
        assert d["bindings"][0]["confirmation_status"] == "INSUFFICIENT"
        double.advance(2)
        time.sleep(2.1)
        drain(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "VERIFIED" and d["bindings"][0]["confirmations"] >= 3
    finally:
        s.db.close()


def test_missing_registry_reference_withholds_success(lab_env, services, double):
    c, _, iid = commit(services)
    with services.db.tenant_tx(c.tenant_id) as t:
        it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", iid)
    obs = services.gateway.observe(it["tar_id"], it["registry_version"], it["payload"], None, envelope=None)
    assert obs["classification"] == "REGISTRY_UNAVAILABLE"
    assert any(p["kind"] == "MISSING_REFERENCE" for p in obs["registry"]["problems"])


# ------------------------------------------------------------------ recovery
def test_ambiguous_write_reconciled_with_full_binding_and_no_duplicate(lab_env, services, double):
    double.set_fault("timeout_after_commit", sleep=2.0)
    try:
        c, _, iid = commit(services)
    finally:
        double.set_fault("normal")
    d = settle(services, c, iid, rounds=2)
    assert d["state"] == "VERIFIED" and d["evidence_profile"] == "MEC04_V1"
    assert d["bindings"][0]["registry_receipt_id"]  # taken from the reconciled Registry record
    # Exactly one external record carries this intent's marker (batch anchors are separate subjects).
    assert sum(v[0]["data"].get("veritrace_intent") == iid for v in double.state.tars.values()) == 1
    assert sum(a["kind"] == "DISPATCH" for a in d["attempts"]) == 1


# ------------------------------------------------------------------ independent verifier
@pytest.fixture()
def v1_package(lab_env, services, tmp_path):
    from test_test_double_boundary import double_package  # noqa: F401 (fixture reuse documented)
    c, eid, _ = commit(services)
    drain(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    path = tmp_path / "v1.zip"
    path.write_bytes(data)
    return path


def checks(rep):
    return {c["id"]: (c["outcome"], c["reason"]) for c in rep["checks"]}


def test_verifier_full_binding_simulated_profile(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    code, rep = run_verifier(v1_package, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert (code, rep["disposition"], rep["package_schema"]) == (4, "VERIFIED_SIMULATED",
                                                                 "veritrace-lab.verification-package/v1")
    ck = checks(rep)
    for stage in ("network_identity", "event_binding", "receipt", "confirmation", "producer_reference",
                  "registry_crosscheck"):
        assert ck[f"commitment_1_evidence_manifest_{stage}"] == ("VALID", "MATCH"), stage


@pytest.mark.parametrize("sig_hex,reason", [
    ("zz" * 64, "MALFORMED_INPUT"),
    ("0" * 129, "MALFORMED_INPUT"),
    ("00" * 64, "INVALID_SIGNATURE"),
])
def test_verifier_distinguishes_bad_manifest_signature_encodings(lab_env, services, double, v1_package, tmp_path,
                                                                 sig_hex, reason):
    import hashlib
    import zipfile

    from conftest import trust_doc
    from veritrace.keys import PACKAGE_DOMAIN, Keyring
    from veritrace_math import jcs

    with zipfile.ZipFile(v1_package) as original:
        files = {name: original.read(name) for name in original.namelist()}
    name = "manifest/manifest.sig.json"
    files[name] = json.dumps(dict(json.loads(files[name]), signature_hex=sig_hex)).encode()
    inventory_name = "veritrace-package.json"
    inventory = json.loads(files[inventory_name])
    component = next(c for c in inventory["components"] if c["path"] == name)
    component.update(size=len(files[name]), sha256=hashlib.sha256(files[name]).hexdigest())
    files[inventory_name] = jcs.canonicalize_value(inventory)
    tenant_id = inventory["subject"]["tenant_id"]
    with services.db.tenant_tx(tenant_id) as t:
        key_id, sig = Keyring(lab_env["data"], tenant_id).sign_domain(t, "PACKAGE", PACKAGE_DOMAIN, files[inventory_name])
    files["veritrace-package.sig.json"] = json.dumps({
        "algorithm": "Ed25519", "key_id": key_id, "signature_hex": sig.hex(),
    }).encode()
    package = tmp_path / "bad-signature.zip"
    with zipfile.ZipFile(package, "w") as archive:
        for entry, data in files.items():
            archive.writestr(entry, data)
    code, report = run_verifier(package, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert (code, report.get("disposition")) == (1, "FAILED")
    assert checks(report)["inventory_signature"] == ("VALID", "MATCH")
    assert checks(report)["component_inventory"] == ("VALID", "MATCH")
    assert checks(report)["manifest_signature"] == ("INVALID", reason)


def test_verifier_reports_malformed_trusted_public_key_as_configuration_error(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc

    trust = trust_doc(lab_env, double)
    trust["signing_keys"][0]["public_key_hex"] = "zz" * 32
    code, report = run_verifier(v1_package, trust, tmp_path, "--profile", "simulated-anchor")
    assert (code, report) == (3, {})


@pytest.mark.parametrize("net_over,outcome,reason,code", [
    ({"genesis_hash": "0x" + "44" * 32}, "INVALID", "WRONG_GENESIS", 1),
    ({"expected_code_sha256": "55" * 32}, "INVALID", "WRONG_CONTRACT", 1),
    ({"expected_creation_code_sha256": "66" * 32}, "INVALID", "WRONG_CREATION_CODE", 1),
    ({"genesis_hash": None}, "INDETERMINATE", "UNPINNED_TRUST_REFERENCE", 2),
    ({"min_confirmations": 1000}, "INDETERMINATE", "INSUFFICIENT_CONFIRMATIONS", 2),
    # The laboratory rule must be declared explicitly; it is never implied or applied to another policy.
    ({"confirmation_policy": None}, "INDETERMINATE", "CONFIRMATION_POLICY_NOT_APPROVED", 2),
    ({"confirmation_policy": "PRODUCTION_FINALITY"}, "INDETERMINATE", "CONFIRMATION_POLICY_NOT_APPROVED", 2),
])
def test_verifier_network_identity_and_confirmation(lab_env, double, v1_package, tmp_path, net_over, outcome, reason,
                                                    code):
    from conftest import trust_doc
    c_, rep = run_verifier(v1_package, trust_doc(lab_env, double, **net_over), tmp_path, "--profile",
                           "simulated-anchor")
    assert c_ == code and (outcome, reason) in checks(rep).values(), checks(rep)


def test_verifier_requires_registry_crosscheck(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    code, rep = run_verifier(v1_package, trust_doc(lab_env, double, registry_base_url=None), tmp_path,
                             "--profile", "simulated-anchor")
    assert code == 2 and checks(rep)["commitment_1_evidence_manifest_registry_crosscheck"][1] == \
        "REGISTRY_ACCESS_NOT_CONFIGURED"


def test_verifier_does_not_trust_package_supplied_references(lab_env, services, double, tmp_path):
    """The producer attests a wrong transaction; the verifier must derive the real one and reject the package."""
    c, eid, iid = commit(services)
    drain(services)
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (c.tenant_id,))
    owner.execute("UPDATE vt.ext_bind SET tx_hash = $2 WHERE intent_id = $1", (iid, "0x" + "77" * 32))
    owner.execute("COMMIT")
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    p = tmp_path / "lying.zip"
    p.write_bytes(data)
    from conftest import trust_doc
    code, rep = run_verifier(p, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert code == 1 and checks(rep)["commitment_1_evidence_manifest_producer_reference"] == \
        ("INVALID", "CONTRADICTORY_PRODUCER_REFERENCE")


def test_verifier_rejects_reverted_receipt_even_if_gateway_were_fooled(lab_env, double, tmp_path, services):
    """Independent of the producer's status: break the receipt after the package was produced."""
    c, eid, iid = commit(services)
    drain(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    p = tmp_path / "pkg.zip"
    p.write_bytes(data)
    tx = intent_state(services, c, iid)["bindings"][0]["tx_hash"]
    double.state.receipts[tx] = dict(double.state.receipts[tx], status="0x0")
    from conftest import trust_doc
    code, rep = run_verifier(p, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert code == 1 and ("INVALID", "TRANSACTION_REVERTED") in checks(rep).values()


def test_legacy_package_cannot_satisfy_mec04_profile(lab_env, services, double, tmp_path, monkeypatch):
    """A MEC03-format (v0) package from a legacy-bound record: INCONCLUSIVE under MEC04, legacy scope only."""
    import veritrace.packages as P
    c, eid, iid = commit(services)
    drain(services)
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (c.tenant_id,))
    owner.execute("UPDATE vt.reg_intent SET evidence_profile = 'MEC03_V0' WHERE subject_id IN "
                  "(SELECT manifest_id FROM vt.manifest WHERE evidence_id = $1) OR intent_id = $2", (eid, iid))
    owner.execute("UPDATE vt.ext_bind SET evidence_profile = 'MEC03_V0' WHERE intent_id IN "
                  "(SELECT intent_id FROM vt.reg_intent WHERE evidence_profile = 'MEC03_V0')")
    owner.execute("COMMIT")
    # A TEST DOUBLE row stays SIMULATED (PUB-01 takes precedence); the legacy-genuine case is asserted in
    # test_upgrade_from_published_mec03_schema. Either way it is never CONFIRMED_COMMITMENT.
    assert services.evidence.detail(c.tenant_id, eid)["registry_status"] == "SIMULATED_COMMITMENT_TEST_DOUBLE"
    monkeypatch.setattr(P, "PACKAGE_SCHEMA", "veritrace-lab.verification-package/v0")
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    p = tmp_path / "v0.zip"
    p.write_bytes(data)
    from conftest import trust_doc
    for profile in ("anchored", "simulated-anchor"):
        code, rep = run_verifier(p, trust_doc(lab_env, double), tmp_path, "--profile", profile)
        assert code == 2 and checks(rep)["package_format"] == ("INDETERMINATE",
                                                               "LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE"), profile
    code, rep = run_verifier(p, trust_doc(lab_env, double), tmp_path, "--profile", "legacy-v0")
    assert (code, rep["disposition"], rep["genuine_anchoring"]) == (5, "VERIFIED_LEGACY_SCOPE", False)


# ------------------------------------------------------------------ migrations
def test_mec03_migrations_preserved_byte_for_byte():
    import hashlib
    from conftest import ROOT
    published = {"0001_foundation.sql": "8e0491185d3b9e0c58c6ae5c9cc61225e2653950af22f7c58da988919550c75c",
                 "0002_upstream_kind.sql": "0e4e89b82c628ec59595e832e09298cd130ba673d0a050d6577bad331f6c5ac9",
                 # MEC04.01: the published MEC04 migration is preserved as well.
                 "0003_chain_binding.sql": "d4a56ee52833cc2855adee17545ddad9816e38a716da31e1d11e7b2656b160ba"}
    for name, digest in published.items():
        assert hashlib.sha256((ROOT / "src/veritrace/migrations" / name).read_bytes()).hexdigest() == digest


def test_upgrade_from_published_mec03_schema(lab_env):
    """Apply 0001+0002 only (published MEC03 schema), add a legacy VERIFIED row, upgrade, check preservation."""
    import uuid as _uuid
    from conftest import _psql
    from veritrace.db import migrate, pgwire
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)",
          "CREATE DATABASE veritrace_upgrade OWNER veritrace_owner TEMPLATE template0",
          "GRANT CONNECT ON DATABASE veritrace_upgrade TO veritrace_app")
    conn = pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database="veritrace_upgrade",
                          password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"])
    real = migrate.discover
    try:
        migrate.discover = lambda: [m for m in real() if m.version <= 2]
        assert migrate.upgrade(conn) == [1, 2]
    finally:
        migrate.discover = real
    tid, pid, iid = str(_uuid.uuid4()), str(_uuid.uuid4()), str(_uuid.uuid4())
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    conn.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,'legacy','legacy')", (tid,))
    conn.execute("INSERT INTO vt.reg_intent (intent_id, tenant_id, subject_type, subject_id, operation, profile, "
                 "payload, payload_sha256, writer_scope, state, requested_by, upstream_kind) VALUES "
                 "($1,$2,'EVIDENCE_MANIFEST',$3,'CREATE','p','{}'::bytea,$4,'w','VERIFIED',$3,'GENUINE_LAB')",
                 (iid, tid, pid, bytes(32)))
    conn.execute("COMMIT")
    # MEC04.01: this test pins the MEC03 -> 0003 step; the later 0004 step is covered by
    # test_security_db.test_upgrade_from_published_mec04_applies_0004_only.
    try:
        migrate.discover = lambda: [m for m in real() if m.version <= 3]
        assert migrate.upgrade(conn) == [3]
        assert migrate.upgrade(conn) == []  # reapplication is a no-op
        assert migrate.status(conn)["current"]
    finally:
        migrate.discover = real
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    row = conn.execute("SELECT state, upstream_kind, evidence_profile FROM vt.reg_intent WHERE intent_id = $1",
                       (iid,)).one()
    conn.execute("COMMIT")
    from veritrace.evidence import registry_status
    assert row == {"state": "VERIFIED", "upstream_kind": "GENUINE_LAB", "evidence_profile": "MEC03_V0"}
    assert registry_status(row["state"], row["upstream_kind"], row["evidence_profile"]) == \
        "LEGACY_UNBOUND_NOT_CONFIRMED"
    conn.execute("UPDATE vt_meta.schema_migration SET sha256 = 'tampered' WHERE version = 3")
    with pytest.raises(migrate.MigrationError, match="drift"):
        migrate.upgrade(conn)
    conn.close()


# ------------------------------------------------------------------ console/API truthfulness (assurance dimensions)
def dims(d):
    return {x["dimension"]: x["status"] for x in d["assurance"]}


def test_assurance_dimensions_are_separate_and_simulated_on_double(lab_env, services, double):
    _, _, d = faulted(services, double, "normal")
    a = dims(d)
    assert list(a) == ["local_evidence_integrity", "signature_validity", "registry_submission", "registry_receipt",
                       "event_binding", "network_identity", "confirmation", "final_disposition"]
    assert a["local_evidence_integrity"] == "VALID" and a["signature_validity"] == "VALID"
    # Every external dimension observed only on the labelled double is SIMULATED, never VALID (no green).
    assert all(a[k] == "SIMULATED" for k in ("registry_submission", "registry_receipt", "event_binding",
                                              "network_identity", "confirmation", "final_disposition"))


@pytest.mark.parametrize("mode,dimension,status", [
    ("receipt_reverted", "registry_receipt", "INVALID"),
    ("receipt_missing", "registry_receipt", "PENDING"),
    ("event_wrong_index", "event_binding", "INVALID"),
    ("receipt_route_contradiction", "registry_receipt", "INVALID"),
    ("ack_without_commit", "event_binding", "INVALID"),
])
def test_assurance_dimension_reports_the_failing_stage(lab_env, services, double, mode, dimension, status):
    _, _, d = faulted(services, double, mode)
    a = dims(d)
    assert a[dimension] == status, (mode, a)
    assert a["final_disposition"] in ("INVALID", "PENDING") and a["final_disposition"] != "VALID"
    # A Registry acknowledgement is reported as a submission only; it never upgrades another dimension.
    assert a["registry_submission"] in ("SIMULATED", "PENDING")


def test_assurance_pending_confirmation_is_not_positive(lab_env, double):
    s = _with(lab_env, double, min_confirmations=3)
    try:
        c, _, iid = commit(s)
        a = dims(intent_state(s, c, iid))
        assert a["confirmation"] == "PENDING" and a["final_disposition"] == "PENDING"
    finally:
        s.db.close()


def test_assurance_unpinned_genesis_is_missing_not_valid(lab_env, double):
    s = _with(lab_env, double, genesis_hash=None)
    try:
        c, _, iid = commit(s)
        a = dims(intent_state(s, c, iid))
        assert a["network_identity"] == "MISSING" and a["final_disposition"] == "PENDING"
    finally:
        s.db.close()


def test_final_disposition_valid_only_for_genuine_mec04():
    from veritrace.registry import assurance as A
    base = {"state": "VERIFIED", "reason": None}
    assert A.final_dimension({**base, "upstream_kind": "GENUINE_LAB", "evidence_profile": "MEC04_V1"})["status"] == \
        "VALID"
    assert A.final_dimension({**base, "upstream_kind": "TEST_DOUBLE", "evidence_profile": "MEC04_V1"})["status"] == \
        "SIMULATED"
    assert A.final_dimension({**base, "upstream_kind": "GENUINE_LAB", "evidence_profile": "MEC03_V0"})["status"] == \
        "LEGACY_SCOPE"
    for st in ("SUBMITTED", "AMBIGUOUS", "MANUAL_REVIEW", "RETRY_WAIT"):
        assert A.final_dimension({"state": st, "upstream_kind": "GENUINE_LAB",
                                  "evidence_profile": "MEC04_V1"})["status"] == "PENDING"


# ------------------------------------------------------------------ operator observation commands (read-only)
def _cli_env(monkeypatch, lab_env, double):
    s = make_settings(lab_env, double)
    for f in ("db_port", "db_name", "data_dir", "registry_base_url", "rpc_url", "chain_id", "upstream_kind",
              "genesis_hash", "expected_tar_code_sha256", "expected_creation_code_sha256", "creation_code_length"):
        v = getattr(s, f)
        if v is not None:
            monkeypatch.setenv("VERITRACE_" + f.upper(), str(v))
    for f in ("db_app_password", "db_owner_password"):
        monkeypatch.setenv("VERITRACE_" + f.upper(), getattr(s, f).get_secret_value())


def test_observe_network_compares_but_never_adopts(lab_env, double, monkeypatch, capsys):
    from veritrace import cli
    _cli_env(monkeypatch, lab_env, double)
    monkeypatch.setenv("VERITRACE_GENESIS_HASH", "0x" + "ab" * 32)  # a provisioned value that differs
    assert cli.main(["registry", "observe-network"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["genesis_hash"] == double.genesis_hash and out["matches_configured"] is False
    assert out["configured_genesis_hash"] == "0x" + "ab" * 32  # configuration untouched


def test_observe_creation_decomposes_creation_input(lab_env, services, double, monkeypatch, capsys):
    from veritrace import cli
    c, _, iid = commit(services)
    tar = intent_state(services, c, iid)["tar_id"]
    _cli_env(monkeypatch, lab_env, double)
    assert cli.main(["registry", "observe-creation", "--tar-id", tar,
                     "--creation-code-length", str(double.creation_code_length)]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["creation_code_sha256"] == double.creation_code_sha256 and out["decomposition_consistent"] is True
    assert cli.main(["registry", "observe-creation", "--tar-id", tar,
                     "--creation-code-length", str(double.creation_code_length + 1)]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["decomposition_consistent"] is False  # a wrong length cannot masquerade as consistent


def test_batch_anchoring_can_be_disabled_for_fixed_tar_authorizations(lab_env, double):
    """With batch_anchoring=false the batch is sealed locally but no batch TAR is written."""
    s = _with(lab_env, double, batch_anchoring=False)
    try:
        assert s.worker.auto_anchor is False
        c, eid, iid = commit(s)
        with s.db.tenant_tx(c.tenant_id) as t:
            before = t.one("SELECT count(*) AS n FROM vt.reg_intent WHERE subject_type = 'MERKLE_BATCH'")["n"]
        for _ in range(4):
            time.sleep(2.1)
            drain(s)
        with s.db.tenant_tx(c.tenant_id) as t:
            after = t.one("SELECT count(*) AS n FROM vt.reg_intent WHERE subject_type = 'MERKLE_BATCH'")["n"]
            sealed = t.one("SELECT count(*) AS n FROM vt.batch_member bm JOIN vt.manifest m "
                           "ON m.manifest_id = bm.manifest_id WHERE m.evidence_id = $1", eid)["n"]
        assert after == before and sealed == 1
        assert intent_state(s, c, iid)["state"] == "VERIFIED"
    finally:
        s.db.close()


def test_calibration_intent_verifies_after_pinning_without_a_second_write(lab_env, double):
    """The Codex Local calibration path: UNPINNED first, then pins provisioned, then read-only re-observation."""
    s1 = _with(lab_env, double, expected_tar_code_sha256=None, expected_creation_code_sha256=None,
               creation_code_length=None)
    s2 = _with(lab_env, double)
    try:
        c, _, iid = commit(s1)
        d = intent_state(s1, c, iid)
        assert (d["state"], d["reason"]) == ("MANUAL_REVIEW", "INDETERMINATE:UNPINNED")
        tars_before = len(double.state.tars)
        dispatches = sum(a["kind"] == "DISPATCH" for a in d["attempts"])
        s2.gateway.reconcile(c.tenant_id, iid, correlation_id="calibration")
        d = intent_state(s2, c, iid)
        assert d["state"] == "VERIFIED" and d["evidence_profile"] == "MEC04_V1"
        assert sum(a["kind"] == "DISPATCH" for a in d["attempts"]) == dispatches == 1
        assert len(double.state.tars) == tars_before  # no new TAR was created by re-observation
    finally:
        s1.db.close()
        s2.db.close()


# ------------------------------------------------------------------ MEC04.PUBLICATION: tenant-scoped key trust
def test_trust_scoped_to_another_tenant_cannot_authorize_the_signer(lab_env, double, v1_package, tmp_path):
    """Cross-tenant signer authorization is refused: t-bravo's trust cannot vouch for a t-alpha package."""
    from conftest import trust_doc
    code, rep = run_verifier(v1_package, trust_doc(lab_env, double, tenant="t-bravo"), tmp_path,
                             "--profile", "simulated-anchor")
    ck = checks(rep)
    assert code == 1 and rep["disposition"] == "FAILED"
    assert ck["manifest_signer_trust"] == ("UNTRUSTED", "KEY_OUT_OF_SCOPE")
    assert ck["inventory_signature"] == ("UNTRUSTED", "KEY_OUT_OF_SCOPE")
    assert ck["chain_checkpoint_signature"] == ("UNTRUSTED", "KEY_OUT_OF_SCOPE")


def test_unscoped_v1_trust_cannot_authorize_any_tenant(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    for profile in ("simulated-anchor", "local-integrity"):
        code, rep = run_verifier(v1_package, trust_doc(lab_env, double, tenant=None), tmp_path, "--profile", profile)
        assert code == 2 and checks(rep)["manifest_signer_trust"] == ("INDETERMINATE", "KEY_SCOPE_NOT_DECLARED"), \
            profile


def test_v0_trust_is_unscoped_and_accepted_only_in_legacy_scope(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    legacy = dict(trust_doc(lab_env, double, tenant=None), schema="veritrace.verifier-trust/v0")
    code, rep = run_verifier(v1_package, legacy, tmp_path, "--profile", "local-integrity")
    assert code == 2 and checks(rep)["manifest_signer_trust"][1] == "KEY_SCOPE_NOT_DECLARED"
    code, rep = run_verifier(v1_package, legacy, tmp_path, "--profile", "legacy-v0")
    assert checks(rep)["manifest_signer_trust"] == ("VALID", "MATCH") and rep["genuine_anchoring"] is False


def test_malformed_tenant_scope_is_a_trust_configuration_error(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    t = trust_doc(lab_env, double)
    t["signing_keys"][0]["tenant_scope"] = []
    code, _ = run_verifier(v1_package, t, tmp_path, "--profile", "simulated-anchor")
    assert code == 3


def test_export_trust_scopes_every_key_to_exactly_one_tenant(lab_env, double, monkeypatch, tmp_path):
    from veritrace import cli
    _cli_env(monkeypatch, lab_env, double)
    out = tmp_path / "trust.json"
    alpha = str(lab_env["creds"]["t-alpha"]["tenant_id"])
    assert cli.main(["verifier", "export-trust", "--tenant-id", alpha, "--out", str(out)]) == 0
    t = json.loads(out.read_text())
    assert t["tenant_scope"]["tenant_slug"] == "t-alpha"
    assert t["signing_keys"] and all(k["tenant_scope"] == [alpha] for k in t["signing_keys"])
    assert t["tenant_scope"]["tenant_id"] == alpha


def test_export_trust_refuses_unknown_tenant(lab_env, double, monkeypatch, tmp_path):
    import uuid as _uuid
    from veritrace import cli
    _cli_env(monkeypatch, lab_env, double)
    with pytest.raises(SystemExit):
        cli.main(["verifier", "export-trust", "--tenant-id", str(_uuid.uuid4()), "--out", str(tmp_path / "t.json")])
    assert not (tmp_path / "t.json").exists()


# ------------------------------------------------------------------ MEC04.PUBLICATION: creation-only scope
def test_later_version_updates_do_not_disturb_the_creation_binding(lab_env, double, v1_package, tmp_path, services):
    """Historical versions: an update pushed after creation leaves the version-1/index-0 binding intact."""
    from conftest import trust_doc
    import zipfile as _zf
    with _zf.ZipFile(v1_package) as z:
        address = json.loads(z.read("registry/01-evidence-manifest/binding.json"))["contract_address"]
    double.push_update(address, "cd" * 32)
    code, rep = run_verifier(v1_package, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED")


def test_existing_record_update_commitments_are_unsupported_and_fail_closed(lab_env, double, services):
    """An update's commitment (Updated(n>0, c)) is never accepted as a CREATE binding, in gateway or verifier."""
    from veritrace_verify import chainbind
    from veritrace_verify.core import rpc_call
    from conftest import trust_doc
    c, _, iid = commit(services)
    tar = intent_state(services, c, iid)["tar_id"]
    address = tar.split(":")[-1]
    update_checksum = "ef" * 32
    double.push_update(address, update_checksum)
    net = trust_doc(lab_env, double)["networks"][0]
    outcome, reason, _ = chainbind.derive(lambda m, p: rpc_call(net["rpc_url"], m, p), net, address, update_checksum)
    assert (outcome, reason) == ("INVALID", "WRONG_VERSION")
    payload = b'{"update":"not-a-create"}'
    obs = services.gateway.observe(tar, 2, payload, update_checksum, envelope={"id": tar, "version": 2})
    assert obs["classification"] == "REGISTRY_MISMATCH"  # Registry version 2 is outside the creation-only scope


# ------------------------------------------------------------------ MEC04.01: key lifecycle and metadata (fail closed)
def _mutate_manifest_key(t, **changes):
    for k in t["signing_keys"]:
        if k["purpose"] == "MANIFEST":
            for f, v in changes.items():
                if v is None:
                    k.pop(f, None)
                else:
                    k[f] = v
    return t


@pytest.mark.parametrize("change,outcome,reason,code", [
    ({"key_state": "REVOKED"}, "UNTRUSTED", "KEY_NOT_ACTIVE", 1),                    # revoked key
    ({"key_state": "RETIRED"}, "UNTRUSTED", "KEY_NOT_ACTIVE", 1),
    ({"valid_until": "2026-01-01T00:00:00Z"}, "INDETERMINATE", "TRUSTED_TIME_UNAVAILABLE", 2),  # expired?
    ({"valid_from": "2999-01-01T00:00:00Z"}, "INDETERMINATE", "TRUSTED_TIME_UNAVAILABLE", 2),   # not yet valid?
    ({"revoked_at": "2026-12-01T00:00:00Z"}, "INDETERMINATE", "TRUSTED_TIME_UNAVAILABLE", 2),
    # A window that any package-claimed time would satisfy is still not VALID: package time is not trusted.
    ({"valid_from": "2000-01-01T00:00:00Z", "valid_until": "2999-01-01T00:00:00Z"}, "INDETERMINATE",
     "TRUSTED_TIME_UNAVAILABLE", 2),
    ({"key_state": None}, "INDETERMINATE", "KEY_STATE_NOT_DECLARED", 2),             # missing lifecycle metadata
    ({"purpose": "PACKAGE"}, "UNTRUSTED", "KEY_PURPOSE_MISMATCH", 1),                # wrong signing purpose
])
def test_signer_key_lifecycle_and_purpose_fail_closed(lab_env, double, v1_package, tmp_path, change, outcome,
                                                      reason, code):
    from conftest import trust_doc
    t = _mutate_manifest_key(trust_doc(lab_env, double), **change)
    c, rep = run_verifier(v1_package, t, tmp_path, "--profile", "simulated-anchor")
    assert c == code and checks(rep)["manifest_signer_trust"] == (outcome, reason), checks(rep)
    assert rep["disposition"] != "VERIFIED_SIMULATED"


def test_contradictory_key_metadata_is_indeterminate(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    t = trust_doc(lab_env, double)
    dup = dict(next(k for k in t["signing_keys"] if k["purpose"] == "MANIFEST"), public_key_hex="11" * 32)
    t["signing_keys"].append(dup)
    c, rep = run_verifier(v1_package, t, tmp_path, "--profile", "simulated-anchor")
    assert c == 2 and checks(rep)["manifest_signer_trust"] == ("INDETERMINATE", "CONFLICTING_KEY_METADATA")


def test_unknown_key_and_package_supplied_key_are_not_trusted(lab_env, double, v1_package, tmp_path):
    """Removing the trusted key leaves only the package's own key hint, which never establishes trust."""
    from conftest import trust_doc
    t = trust_doc(lab_env, double)
    t["signing_keys"] = [k for k in t["signing_keys"] if k["purpose"] != "MANIFEST"]
    c, rep = run_verifier(v1_package, t, tmp_path, "--profile", "simulated-anchor")
    assert c == 1 and checks(rep)["manifest_signer_trust"] == ("UNTRUSTED", "UNTRUSTED_KEY")
    sig = next(x for x in rep["checks"] if x["id"] == "manifest_signature")
    assert sig["observed"]["key_source"] == "package hint (untrusted)"


def test_invalid_key_state_is_a_trust_configuration_error(lab_env, double, v1_package, tmp_path):
    from conftest import trust_doc
    c, _ = run_verifier(v1_package, _mutate_manifest_key(trust_doc(lab_env, double), key_state="SUSPENDED"),
                        tmp_path, "--profile", "simulated-anchor")
    assert c == 3


def test_export_trust_takes_key_state_from_the_key_registry(lab_env, double, monkeypatch, tmp_path):
    from veritrace import cli
    from veritrace.keys import Keyring, init_keys
    _cli_env(monkeypatch, lab_env, double)
    alpha = str(lab_env["creds"]["t-alpha"]["tenant_id"])
    out = tmp_path / "trust.json"
    assert cli.main(["verifier", "export-trust", "--tenant-id", alpha, "--out", str(out)]) == 0
    assert {k["key_state"] for k in json.loads(out.read_text())["signing_keys"]} == {"ACTIVE"}
    other = tmp_path / "other-keys"
    init_keys(Keyring(other, alpha).data_dir)
    monkeypatch.setenv("VERITRACE_DATA_DIR", str(other))
    with pytest.raises(SystemExit, match="not registered consistently"):
        cli.main(["verifier", "export-trust", "--tenant-id", alpha, "--out", str(tmp_path / "t2.json")])


def _reseal(lab_env, services, v1_package, tmp_path, mutate_manifest, label):
    """Replace manifest/manifest.json, re-seal the inventory and re-sign it with the tenant package key."""
    import hashlib
    import zipfile

    from veritrace.keys import PACKAGE_DOMAIN, Keyring
    from veritrace_math import jcs

    with zipfile.ZipFile(v1_package) as original:
        files = {name: original.read(name) for name in original.namelist()}
    name = "manifest/manifest.json"
    files[name] = mutate_manifest(json.loads(files[name]))
    inventory = json.loads(files["veritrace-package.json"])
    component = next(c for c in inventory["components"] if c["path"] == name)
    component.update(size=len(files[name]), sha256=hashlib.sha256(files[name]).hexdigest())
    files["veritrace-package.json"] = jcs.canonicalize_value(inventory)
    tenant_id = inventory["subject"]["tenant_id"]
    with services.db.tenant_tx(tenant_id) as t:
        key_id, sig = Keyring(lab_env["data"], tenant_id).sign_domain(t, "PACKAGE", PACKAGE_DOMAIN,
                                                                       files["veritrace-package.json"])
    files["veritrace-package.sig.json"] = json.dumps({"algorithm": "Ed25519", "key_id": key_id,
                                                      "signature_hex": sig.hex()}).encode()
    package = tmp_path / f"{label}.zip"
    with zipfile.ZipFile(package, "w") as archive:
        for entry, data in files.items():
            archive.writestr(entry, data)
    return package


@pytest.mark.parametrize("label,render", [
    ("reordered-indented", lambda m: json.dumps(dict(reversed(list(m.items()))), indent=2).encode()),
    ("ascii-escaped", lambda m: json.dumps(m, ensure_ascii=True, sort_keys=True).encode()),
    ("crlf-whitespace", lambda m: json.dumps(m, sort_keys=True, indent=1).replace("\n", "\r\n").encode()),
])
def test_bb03_equivalent_manifest_rendering_stays_valid(lab_env, services, double, v1_package, tmp_path, label, render):
    """CR-07 option (a): H_M = SHA-256(JCS(M)); an equivalent rendering of the same value verifies (BB-03)."""
    from conftest import trust_doc
    package = _reseal(lab_env, services, v1_package, tmp_path, render, label)
    code, rep = run_verifier(package, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED")
    ck = checks(rep)
    assert ck["manifest_integrity"] == ("VALID", "MATCH")
    assert ck["manifest_signature"][0] == "VALID"


@pytest.mark.parametrize("label,render", [
    ("changed-member", lambda m: json.dumps(dict(m, evidence_version=(m.get("evidence_version") or 0) + 1)).encode()),
    ("added-member", lambda m: json.dumps(dict(m, x_note="added")).encode()),
    ("duplicate-member", lambda m: (json.dumps(m)[:-1] + ', "schema": "veritrace.evidence-manifest/v1"}').encode()),
    ("nfd-normalized", lambda m: json.dumps(dict(m, x_note="café")).encode()),
])
def test_bb03_changed_or_ambiguous_manifest_still_fails(lab_env, services, double, v1_package, tmp_path, label, render):
    """Re-canonicalization never hides a change of value, and strict parsing still rejects duplicate members."""
    from conftest import trust_doc
    package = _reseal(lab_env, services, v1_package, tmp_path, render, label)
    code, rep = run_verifier(package, trust_doc(lab_env, double), tmp_path, "--profile", "simulated-anchor")
    assert (code, rep["disposition"]) == (1, "FAILED")
    ck = checks(rep)
    if label == "duplicate-member":
        assert ck["manifest_integrity"] == ("INVALID", "MALFORMED_INPUT")
    else:
        assert ck["manifest_signature"][0] == "INVALID"
