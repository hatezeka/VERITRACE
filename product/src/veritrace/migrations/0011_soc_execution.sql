-- Preserve the exact normalization inputs and bind a revision to its existing SM-14 work item.
ALTER TABLE vt.soc_event
  ADD COLUMN raw_size bigint CHECK (raw_size >= 0),
  ADD COLUMN stream_epoch text,
  ADD COLUMN work_subject_id uuid;
CREATE UNIQUE INDEX soc_event_work_subject ON vt.soc_event (tenant_id, work_subject_id)
  WHERE work_subject_id IS NOT NULL;
ALTER TABLE vt.soc_gap ADD COLUMN superseded_by text[] NOT NULL DEFAULT '{}';
GRANT UPDATE (superseded_by) ON vt.soc_gap TO veritrace_app;
ALTER TABLE vt.soc_rule ADD COLUMN prepared_at timestamptz;
ALTER TABLE vt.soc_detection
  ADD COLUMN reason text,
  ADD COLUMN event_time timestamptz,
  ADD COLUMN dedup_values jsonb;
ALTER TABLE vt.soc_incident_evidence ADD COLUMN note text;
CREATE TABLE vt.soc_incident_alert (
    tenant_id   uuid NOT NULL,
    incident_id uuid NOT NULL,
    alert_id    uuid NOT NULL,
    PRIMARY KEY (tenant_id, incident_id, alert_id),
    FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id),
    FOREIGN KEY (tenant_id, alert_id) REFERENCES vt.soc_alert (tenant_id, alert_id)
);
ALTER TABLE vt.soc_incident_alert ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.soc_incident_alert FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vt.soc_incident_alert USING (tenant_id = vt.current_tenant())
  WITH CHECK (tenant_id = vt.current_tenant());
CREATE TRIGGER soc_incident_alert_append_only BEFORE UPDATE OR DELETE ON vt.soc_incident_alert
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();
GRANT SELECT, INSERT ON vt.soc_incident_alert TO veritrace_app;
ALTER TABLE vt.cti_object
  ADD COLUMN envelope_digest text CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
  ADD COLUMN warnings text[],
  ADD COLUMN evidence jsonb;
ALTER TABLE vt.cti_quarantine ADD COLUMN source_id text, ADD COLUMN original_digest text;
ALTER TABLE vt.cti_source ADD COLUMN recorded_at timestamptz;

-- Engine H is reconstructed through its published public operations. The existing
-- SOC stream, epoch, observation, heartbeat and gap tables receive the projections.
CREATE TABLE vt.soc_gap_input (
    tenant_id       uuid NOT NULL REFERENCES vt.tenant,
    position        bigint NOT NULL CHECK (position >= 1),
    principal_id    uuid NOT NULL,
    roles           text[] NOT NULL,
    capacity        integer NOT NULL CHECK (capacity >= 1),
    operation       text NOT NULL CHECK (operation IN (
      'configure_stream','register_epoch','observe','heartbeat','record_delay_sample',
      'evaluate','close_scope','revise_basis')),
    parameters      jsonb NOT NULL,
    correlation_id  text NOT NULL,
    output_sha256   bytea NOT NULL CHECK (octet_length(output_sha256) = 32),
    PRIMARY KEY (tenant_id, position)
);
ALTER TABLE vt.soc_gap_input ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.soc_gap_input FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vt.soc_gap_input USING (tenant_id = vt.current_tenant())
  WITH CHECK (tenant_id = vt.current_tenant());
CREATE TRIGGER soc_gap_input_append_only BEFORE UPDATE OR DELETE ON vt.soc_gap_input
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();
GRANT SELECT, INSERT ON vt.soc_gap_input TO veritrace_app;
