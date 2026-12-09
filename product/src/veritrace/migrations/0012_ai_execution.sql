-- F02.01 ML availability uses the F04.01 admission queue. Model execution,
-- promotion and review require their own qualified operations.
CREATE TABLE vt.ai_model (
    tenant_id           uuid NOT NULL REFERENCES vt.tenant,
    model_id            text NOT NULL CHECK (model_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    version             text NOT NULL CHECK (version ~ '^[A-Za-z0-9._:-]{1,128}$'),
    kind                text NOT NULL CHECK (kind IN ('ML','NLP','LLM')),
    algorithm           text NOT NULL,
    manifest_sha256     bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    artifact_sha256     bytea NOT NULL CHECK (octet_length(artifact_sha256) = 32),
    policy_sha256       bytea NOT NULL CHECK (octet_length(policy_sha256) = 32),
    training_data_class text NOT NULL CHECK (training_data_class IN (
      'SYNTHETIC','LICENSED_PUBLIC','TENANT_DATA','NOT_APPLICABLE','UNKNOWN')),
    state               text NOT NULL CHECK (state IN ('CANDIDATE','VALIDATED','APPROVED','RETIRED','DISABLED')),
    submitted_by        uuid NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, model_id, version),
    FOREIGN KEY (tenant_id, submitted_by) REFERENCES vt.principal (tenant_id, principal_id)
);

CREATE TABLE vt.analysis_job (
    tenant_id        uuid NOT NULL REFERENCES vt.tenant,
    job_id           uuid NOT NULL,
    admission_id     uuid NOT NULL UNIQUE,
    discipline       text NOT NULL CHECK (discipline = 'ML'),
    operation        text NOT NULL CHECK (operation = 'ai.ml.infer'),
    capability       text NOT NULL CHECK (capability = 'CAP-18-02'),
    requested_by     uuid NOT NULL,
    grant_version    integer NOT NULL CHECK (grant_version >= 1),
    policy_version   text NOT NULL,
    model_id         text NOT NULL,
    model_version    text NOT NULL,
    model_manifest_sha256 bytea NOT NULL CHECK (octet_length(model_manifest_sha256) = 32),
    model_artifact_sha256 bytea NOT NULL CHECK (octet_length(model_artifact_sha256) = 32),
    training_data_class text NOT NULL CHECK (training_data_class IN (
      'SYNTHETIC','LICENSED_PUBLIC','TENANT_DATA','NOT_APPLICABLE','UNKNOWN')),
    evidence_id      uuid NOT NULL,
    evidence_version integer NOT NULL CHECK (evidence_version >= 1),
    evidence_sha256  bytea NOT NULL CHECK (octet_length(evidence_sha256) = 32),
    unit_sha256      bytea NOT NULL CHECK (octet_length(unit_sha256) = 32),
    input_digest     bytea NOT NULL CHECK (octet_length(input_digest) = 32),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id),
    FOREIGN KEY (tenant_id, requested_by) REFERENCES vt.principal (tenant_id, principal_id),
    FOREIGN KEY (tenant_id, model_id, model_version) REFERENCES vt.ai_model (tenant_id, model_id, version),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id)
);

CREATE TABLE vt.analysis_job_event (
    tenant_id uuid NOT NULL,
    job_id    uuid NOT NULL,
    position  integer NOT NULL CHECK (position >= 1),
    state     text NOT NULL CHECK (state IN ('REQUESTED','QUEUED','RUNNING','UNAVAILABLE','CANCELLED')),
    reason    text,
    at        timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, job_id, position),
    FOREIGN KEY (tenant_id, job_id) REFERENCES vt.analysis_job (tenant_id, job_id)
);

CREATE TABLE vt.ml_result (
    tenant_id     uuid NOT NULL,
    job_id        uuid NOT NULL,
    result_version integer NOT NULL CHECK (result_version = 1),
    state         text NOT NULL CHECK (state = 'MODEL_UNAVAILABLE'),
    result_digest bytea NOT NULL CHECK (octet_length(result_digest) = 32),
    native_digest bytea NOT NULL CHECK (octet_length(native_digest) = 32),
    input_digest  bytea NOT NULL CHECK (octet_length(input_digest) = 32),
    envelope      jsonb NOT NULL,
    PRIMARY KEY (tenant_id, job_id, result_version),
    FOREIGN KEY (tenant_id, job_id) REFERENCES vt.analysis_job (tenant_id, job_id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ai_model','analysis_job','analysis_job_event','ml_result'] LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
    IF t <> 'ai_model' THEN
      EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON vt.%I FOR EACH ROW '
                     'EXECUTE FUNCTION vt.soc_append_only()', t || '_append_only', t);
    END IF;
  END LOOP;
END $$;
GRANT SELECT ON vt.ai_model TO veritrace_app;
GRANT SELECT, INSERT ON vt.analysis_job, vt.analysis_job_event, vt.ml_result TO veritrace_app;
