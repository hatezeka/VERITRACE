"""SC-05 RLS static assessor, SC-14 container static assessor and SC-20 regression oracle."""
from veritrace_d03 import container_static, regression, rls_static


def _claim(**kw):
    names = ["tenant-context-established", "missing-tenant-context-denied", "cross-tenant-read-denied",
             "cross-tenant-write-denied", "connection-reuse-context-reset", "app-role-no-bypass", "fk-scope-consistency"]
    c = {"engine": "postgresql", "engineVersion": "17", "schemaDigest": "0" * 64, "appRole": "app",
         "evidenceClass": "GENUINE_INTEGRATED_PRODUCT", "cases": [{"name": n, "result": "PASS"} for n in names]}
    c.update(kw)
    return c


def test_rls_evidence_claim_classification():
    assert rls_static.assess_evidence_claim(_claim()) == "PASS_ELIGIBLE"
    for eng in ("sqlite", "in-memory", "duckdb"):
        assert rls_static.assess_evidence_claim(_claim(engine=eng)) == "NOT_ACCEPTABLE_ENGINE"
    assert rls_static.assess_evidence_claim(_claim(evidenceClass="CONTROLLED_SYNTHETIC_TARGET")) == "NOT_FORMAL_EVIDENCE"
    assert rls_static.assess_evidence_claim(_claim(cases=_claim()["cases"][:-1])) == "INCOMPLETE_CASES"
    bad = _claim()
    bad["cases"][0]["result"] = "FAIL"
    assert rls_static.assess_evidence_claim(bad) == "CASE_FAILED"
    assert rls_static.assess_evidence_claim({"engine": "postgresql"}) == "INVALID_EVIDENCE"


def test_container_static_flags_literal_secret_not_secret_file():
    doc = {"services": {"a": {"image": "x@sha256:" + "0" * 64, "environment": {"DB_PASSWORD": "hunter2literal"}}}}
    assert any("SECRET" in c for c in container_static.codes(container_static.assess_compose(doc)))
    doc2 = {"services": {"a": {"image": "x@sha256:" + "0" * 64, "environment": {"DB_PASSWORD_FILE": "/run/secrets/db"}}}}
    assert not any("SECRET" in c for c in container_static.codes(container_static.assess_compose(doc2)))


def test_regression_gate_oracle():
    H = regression.H
    assert regression.gate([{"check": "a", "status": "PASS", "evidenceClass": "X"}], ["a"])["gate"] == "PASS"
    assert regression.gate([{"check": "a", "status": "PASS", "evidenceClass": H}], ["a"])["gate"] == "INCOMPLETE"
    assert regression.gate([{"check": "a", "status": "PASS", "evidenceClass": "X"},
                            {"check": "a", "status": "FAIL", "evidenceClass": "X"}], ["a"])["gate"] == "FAIL"
    assert regression.gate([], ["a"])["missing"] == ["a"]
    # a later passing re-run must not erase an earlier failure (added after mutant RG-2 survived)
    assert regression.gate([{"check": "a", "status": "FAIL", "evidenceClass": "X"},
                            {"check": "a", "status": "PASS", "evidenceClass": "X"}], ["a"])["gate"] == "FAIL"


def test_historical_inventory_not_summed():
    inv = regression.inventory()
    assert inv and all(e["reExecutedByD03"] is False and e["evidenceClass"] == regression.H for e in inv)
