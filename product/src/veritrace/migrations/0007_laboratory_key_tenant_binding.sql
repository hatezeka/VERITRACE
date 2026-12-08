-- Bind new laboratory signatures to one tenant. Existing key references and signed records are retained.
CREATE TABLE vt.key_tenant_binding (
  key_id text PRIMARY KEY REFERENCES vt.keyref,
  tenant_id uuid NOT NULL REFERENCES vt.tenant
);
CREATE INDEX key_tenant_binding_tenant ON vt.key_tenant_binding (tenant_id);
ALTER TABLE vt.key_tenant_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.key_tenant_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY key_tenant_read ON vt.key_tenant_binding FOR SELECT USING (tenant_id = vt.current_tenant());
CREATE POLICY key_tenant_register ON vt.key_tenant_binding FOR INSERT TO veritrace_owner
  WITH CHECK (tenant_id = vt.current_tenant());
GRANT SELECT ON vt.key_tenant_binding TO veritrace_app;
CREATE TRIGGER key_tenant_append_only BEFORE UPDATE OR DELETE ON vt.key_tenant_binding
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

CREATE FUNCTION vt.require_tenant_signer() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, vt AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM vt.keyref AS k JOIN vt.key_tenant_binding AS b USING (key_id)
    WHERE k.key_id = NEW.key_id AND b.tenant_id = NEW.tenant_id
      AND k.state = 'ACTIVE' AND k.purpose = TG_ARGV[0]
  ) THEN
    RAISE EXCEPTION 'An active signing key for this tenant and purpose is required' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.require_tenant_signer() FROM PUBLIC;

CREATE TRIGGER manifest_tenant_signer BEFORE INSERT ON vt.manifest
  FOR EACH ROW EXECUTE FUNCTION vt.require_tenant_signer('MANIFEST');
CREATE TRIGGER checkpoint_tenant_signer BEFORE INSERT ON vt.chain_entry
  FOR EACH ROW EXECUTE FUNCTION vt.require_tenant_signer('CHECKPOINT');
