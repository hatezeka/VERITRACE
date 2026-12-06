"""SC-05 readiness: static assessment of proposed PostgreSQL RLS DDL and of RLS evidence claims.

Static DDL assessment is NOT PostgreSQL RLS verification. Formal SC-05 requires a
genuine PostgreSQL instance running the product schema under its application role.
"""
from __future__ import annotations

import re

SETTING_RE = re.compile(r"current_setting\('([a-z_.]+)',\s*(true|false)\)")


def assess_ddl(ddl: str, tenant_tables: list[str], app_role: str) -> list[str]:
    """Return a sorted list of finding codes (empty = no static finding)."""
    findings = []
    norm = " ".join(ddl.split())
    role = re.search(rf"CREATE ROLE {app_role}\b([^;]*);", norm)
    if not role:
        findings.append("APP_ROLE_UNDEFINED")
    else:
        attrs = role.group(1).upper().split()
        if "BYPASSRLS" in attrs or "NOBYPASSRLS" not in attrs:
            findings.append("APP_ROLE_BYPASSRLS")
        if "SUPERUSER" in attrs or "NOSUPERUSER" not in attrs:
            findings.append("APP_ROLE_SUPERUSER")
    for t in tenant_tables:
        if f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;" not in norm:
            findings.append(f"RLS_NOT_ENABLED:{t}")
        if f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY;" not in norm:
            findings.append(f"RLS_NOT_FORCED:{t}")
        pols = re.findall(rf"CREATE POLICY \w+ ON {t} TO {app_role} (.*?);", norm)
        if not pols:
            findings.append(f"NO_POLICY:{t}")
        for p in pols:
            if "USING (" not in p:
                findings.append(f"POLICY_NO_USING:{t}")
            if "WITH CHECK (" not in p:
                findings.append(f"POLICY_NO_WITH_CHECK:{t}")
            for _name, missing_ok in SETTING_RE.findall(p):
                if missing_ok == "true":
                    findings.append(f"TENANT_CONTEXT_MISSING_OK:{t}")
        tbl = re.search(rf"CREATE TABLE {t} \((.*?)\);", norm)
        if tbl and "tenant_id" not in tbl.group(1):
            findings.append(f"NO_TENANT_COLUMN:{t}")
        for fk in re.findall(r"FOREIGN KEY \(([^)]*)\) REFERENCES \w+ \(([^)]*)\)", tbl.group(1) if tbl else ""):
            if "tenant_id" not in fk[0] or "tenant_id" not in fk[1]:
                findings.append(f"FK_NOT_TENANT_SCOPED:{t}")
    return sorted(set(findings))


ACCEPTABLE_ENGINE = "postgresql"


def assess_evidence_claim(claim: dict) -> str:
    """Classify an SC-05 evidence claim. Only genuine PostgreSQL product evidence can be PASS-eligible."""
    required = ("engine", "engineVersion", "schemaDigest", "appRole", "cases", "evidenceClass")
    if any(k not in claim for k in required):
        return "INVALID_EVIDENCE"
    if str(claim["engine"]).lower() != ACCEPTABLE_ENGINE:
        return "NOT_ACCEPTABLE_ENGINE"
    if claim["evidenceClass"] not in ("GENUINE_INTEGRATED_PRODUCT", "INDEPENDENT_EVALUATOR"):
        return "NOT_FORMAL_EVIDENCE"
    names = {c.get("name") for c in claim["cases"]}
    needed = {"tenant-context-established", "missing-tenant-context-denied", "cross-tenant-read-denied",
              "cross-tenant-write-denied", "connection-reuse-context-reset", "app-role-no-bypass",
              "fk-scope-consistency"}
    if not needed <= names:
        return "INCOMPLETE_CASES"
    if not all(c.get("result") == "PASS" for c in claim["cases"]):
        return "CASE_FAILED"
    return "PASS_ELIGIBLE"


REQUIRED_PG_CASES = [
    "tenant-context-established", "missing-tenant-context-denied", "cross-tenant-read-denied",
    "cross-tenant-write-denied", "connection-reuse-context-reset", "app-role-no-bypass",
    "fk-scope-consistency",
]
