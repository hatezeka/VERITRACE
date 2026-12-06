"""SC-05 PostgreSQL Row-Level Security — readiness only (static DDL and evidence-claim assessment).

No PostgreSQL server is available to D03 and the developer's databases are out of
scope. In-memory or SQLite evidence is never accepted as RLS proof. Formal SC-05
remains BLOCKED.
"""
from __future__ import annotations

from ..framework import Case, ControlHarness, check
from ..rls_static import assess_ddl, assess_evidence_claim, REQUIRED_PG_CASES
from ..vocab import EvidenceClass

TABLES = ["evidence", "custody"]


class Harness(ControlHarness):
    control_id = "SC-05"
    target_module = "veritrace_d03.targets.rls_policy"
    evidence_class = EvidenceClass.CONTROLLED_SYNTHETIC_TARGET
    faulty_variants = {
        "missing_force": "Table owner bypass possible (FORCE ROW LEVEL SECURITY missing)",
        "missing_with_check": "Policy lacks WITH CHECK, allowing cross-tenant writes",
        "bypass_role": "Application role has BYPASSRLS",
        "missing_ok_tenant_setting": "Missing tenant context silently tolerated (missing_ok=true)",
        "fk_without_tenant": "Foreign key not tenant-scoped",
        "rls_not_enabled": "RLS not enabled on a tenant table",
    }
    product_prerequisites = [
        "Genuine PostgreSQL instance (project-scoped, evaluator-owned) running the approved P11 schema",
        "Approved tenant-context establishment mechanism and application role",
        f"Execution of the {len(REQUIRED_PG_CASES)} prepared PostgreSQL cases: " + ", ".join(REQUIRED_PG_CASES),
    ]
    future_adapter = {"interface": "PostgreSQL connection under the application role (schema P11, not approved)",
                      "status": "PREPARED_CASES_ONLY", "cases": REQUIRED_PG_CASES}
    notes = ["Static DDL assessment of a D03 proposed fixture; it does not prove PostgreSQL RLS.",
             "No PostgreSQL server was started or accessed."]

    def cases(self, ctx):
        return [Case("ddl", "ddl", {}, "positive")]

    def expected(self, case, ctx):
        return {"findings": []}

    def conforms(self, case, expected, observed):
        f = assess_ddl(observed["ddl"], TABLES, "veritrace_app")
        return (f == expected["findings"]), ",".join(f)

    def oracle_selfcheck(self, ctx):
        bad = "CREATE ROLE veritrace_app BYPASSRLS; CREATE TABLE evidence (id uuid);"
        f = assess_ddl(bad, ["evidence"], "veritrace_app")
        return [check("detects-bypass-and-missing-rls", {"APP_ROLE_BYPASSRLS", "RLS_NOT_ENABLED:evidence",
                                                          "NO_POLICY:evidence", "NO_TENANT_COLUMN:evidence"} <= set(f), str(f))]

    def extra_checks(self, ctx):
        full = [{"name": n, "result": "PASS"} for n in REQUIRED_PG_CASES]
        base = {"engine": "postgresql", "engineVersion": "17", "schemaDigest": "0" * 64, "appRole": "veritrace_app",
                "cases": full, "evidenceClass": "GENUINE_INTEGRATED_PRODUCT"}
        return [
            check("sqlite-evidence-not-accepted", assess_evidence_claim({**base, "engine": "sqlite"}) == "NOT_ACCEPTABLE_ENGINE"),
            check("in-memory-evidence-not-accepted", assess_evidence_claim({**base, "engine": "in-memory"}) == "NOT_ACCEPTABLE_ENGINE"),
            check("fixture-class-not-formal", assess_evidence_claim({**base, "evidenceClass": "CONTROLLED_SYNTHETIC_TARGET"}) == "NOT_FORMAL_EVIDENCE"),
            check("missing-rls-evidence-not-success", assess_evidence_claim({**base, "cases": full[:3]}) == "INCOMPLETE_CASES"),
            check("missing-fields-invalid", assess_evidence_claim({"engine": "postgresql"}) == "INVALID_EVIDENCE"),
            check("failed-case-detected", assess_evidence_claim({**base, "cases": [*full[:-1], {"name": full[-1]["name"], "result": "FAIL"}]}) == "CASE_FAILED"),
            check("synthetic-complete-claim-eligible", assess_evidence_claim(base) == "PASS_ELIGIBLE"),
        ]
