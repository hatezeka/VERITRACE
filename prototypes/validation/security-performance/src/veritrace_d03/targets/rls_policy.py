"""SC-05 fixture: emits a proposed PostgreSQL RLS DDL text (reference or faulty)."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"

BASE = """CREATE ROLE veritrace_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE TABLE evidence (tenant_id uuid NOT NULL, id uuid NOT NULL, body bytea NOT NULL, PRIMARY KEY (tenant_id, id));
CREATE TABLE custody (tenant_id uuid NOT NULL, id uuid NOT NULL, evidence_id uuid NOT NULL, PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES evidence (tenant_id, id));
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence FORCE ROW LEVEL SECURITY;
ALTER TABLE custody ENABLE ROW LEVEL SECURITY;
ALTER TABLE custody FORCE ROW LEVEL SECURITY;
CREATE POLICY evidence_tenant ON evidence TO veritrace_app
  USING (tenant_id = current_setting('veritrace.tenant_id', false)::uuid)
  WITH CHECK (tenant_id = current_setting('veritrace.tenant_id', false)::uuid);
CREATE POLICY custody_tenant ON custody TO veritrace_app
  USING (tenant_id = current_setting('veritrace.tenant_id', false)::uuid)
  WITH CHECK (tenant_id = current_setting('veritrace.tenant_id', false)::uuid);
GRANT SELECT, INSERT ON evidence, custody TO veritrace_app;
"""

FAULTS = {
    "missing_force": lambda s: s.replace("ALTER TABLE custody FORCE ROW LEVEL SECURITY;\n", ""),
    "missing_with_check": lambda s: s.replace(
        "  WITH CHECK (tenant_id = current_setting('veritrace.tenant_id', false)::uuid);\nGRANT",
        ";\nGRANT").replace("::uuid)\n;", "::uuid);"),
    "bypass_role": lambda s: s.replace("NOBYPASSRLS", "BYPASSRLS"),
    "missing_ok_tenant_setting": lambda s: s.replace("'veritrace.tenant_id', false", "'veritrace.tenant_id', true"),
    "fk_without_tenant": lambda s: s.replace("FOREIGN KEY (tenant_id, evidence_id) REFERENCES evidence (tenant_id, id)",
                                             "FOREIGN KEY (evidence_id) REFERENCES evidence (id)"),
    "rls_not_enabled": lambda s: s.replace("ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;\n", ""),
}


class Emitter:
    def __init__(self, variant):
        self.v = variant

    def handle(self, op, args):
        if op != "ddl":
            raise ValueError(op)
        return {"ddl": BASE if self.v == "reference" else FAULTS[self.v](BASE)}


def make(variant, fixture):
    return Emitter(variant)
