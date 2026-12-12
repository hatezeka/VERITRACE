-- v6 (laboratory): product execution of NLP extraction (CAP-19-01) and ML inference (CAP-18-02) on the SM-12
-- repository and the shared admission queue, plus the ENT-MODEL lifecycle for ML models.
-- Nothing here changes an earlier row: jobs, events and results stay append-only; a model row may change its
-- state only along the ENT-MODEL lifecycle, and every change has its own append-only event.

-- SM-12 terminal and result states that a worker now reaches.
ALTER TABLE vt.analysis_job_event
    DROP CONSTRAINT analysis_job_event_state_check,
    ADD CONSTRAINT analysis_job_event_state_check CHECK (state IN (
        'REQUESTED','QUEUED','RUNNING','RESULT_READY','ABSTAINED','FAILED','UNAVAILABLE','CANCELLED'));

-- ML results: the engine's native states (B01 vocabulary) and an evidence-binding refusal.
ALTER TABLE vt.ml_result
    DROP CONSTRAINT ml_result_state_check,
    ADD CONSTRAINT ml_result_state_check CHECK (state IN (
        'MODEL_UNAVAILABLE','NORMAL','ANOMALOUS','UNCERTAIN','UNSUPPORTED','INVALID','BINDING_REFUSED'));

CREATE TABLE vt.nlp_result (
    tenant_id      uuid NOT NULL,
    job_id         uuid NOT NULL,
    result_version integer NOT NULL CHECK (result_version = 1),
    state          text NOT NULL CHECK (state IN ('RESULT_READY','ABSTAINED','FAILED','CANCELLED')),
    result_digest  bytea NOT NULL CHECK (octet_length(result_digest) = 32),
    input_digest   bytea NOT NULL CHECK (octet_length(input_digest) = 32),
    envelope       jsonb NOT NULL,
    PRIMARY KEY (tenant_id, job_id, result_version),
    FOREIGN KEY (tenant_id, job_id) REFERENCES vt.analysis_job (tenant_id, job_id)
);

-- ENT-MODEL lifecycle history. The model row keeps its identity; only its state moves.
CREATE TABLE vt.ai_model_event (
    tenant_id    uuid NOT NULL,
    model_id     text NOT NULL,
    version      text NOT NULL,
    position     integer NOT NULL CHECK (position >= 1),
    state        text NOT NULL CHECK (state IN ('CANDIDATE','VALIDATED','APPROVED','RETIRED','DISABLED')),
    actor        uuid NOT NULL,
    evidence_ref text CHECK (evidence_ref IS NULL OR length(evidence_ref) BETWEEN 1 AND 512),
    at           timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, model_id, version, position),
    FOREIGN KEY (tenant_id, model_id, version) REFERENCES vt.ai_model (tenant_id, model_id, version),
    FOREIGN KEY (tenant_id, actor) REFERENCES vt.principal (tenant_id, principal_id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['nlp_result','ai_model_event'] LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON vt.%I FOR EACH ROW '
                   'EXECUTE FUNCTION vt.soc_append_only()', t || '_append_only', t);
  END LOOP;
END $$;

-- A model row: identity immutable, state only along CANDIDATE -> VALIDATED -> APPROVED -> RETIRED (any -> DISABLED),
-- and a state change must be preceded, in the same transaction, by its lifecycle event with that state.
CREATE FUNCTION vt.ai_model_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_state text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'ai_model rows are never deleted' USING ERRCODE = '42501';
  END IF;
  IF (NEW.tenant_id, NEW.model_id, NEW.version, NEW.kind, NEW.algorithm, NEW.manifest_sha256, NEW.artifact_sha256,
      NEW.policy_sha256, NEW.training_data_class, NEW.submitted_by, NEW.created_at)
     IS DISTINCT FROM
     (OLD.tenant_id, OLD.model_id, OLD.version, OLD.kind, OLD.algorithm, OLD.manifest_sha256, OLD.artifact_sha256,
      OLD.policy_sha256, OLD.training_data_class, OLD.submitted_by, OLD.created_at) THEN
    RAISE EXCEPTION 'ai_model identity is immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state THEN
    IF NOT ((OLD.state = 'CANDIDATE' AND NEW.state IN ('VALIDATED','DISABLED'))
         OR (OLD.state = 'VALIDATED' AND NEW.state IN ('APPROVED','DISABLED'))
         OR (OLD.state = 'APPROVED'  AND NEW.state IN ('RETIRED','DISABLED'))) THEN
      RAISE EXCEPTION 'ai_model % -> % is not an ENT-MODEL transition', OLD.state, NEW.state USING ERRCODE = '23514';
    END IF;
    SELECT e.state INTO last_state FROM vt.ai_model_event e
     WHERE (e.tenant_id, e.model_id, e.version) = (NEW.tenant_id, NEW.model_id, NEW.version)
     ORDER BY e.position DESC LIMIT 1;
    IF last_state IS DISTINCT FROM NEW.state THEN
      RAISE EXCEPTION 'ai_model state change without its lifecycle event' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ai_model_guard BEFORE UPDATE OR DELETE ON vt.ai_model FOR EACH ROW EXECUTE FUNCTION vt.ai_model_guard();
REVOKE ALL ON FUNCTION vt.ai_model_guard() FROM PUBLIC;

GRANT SELECT, INSERT ON vt.nlp_result, vt.ai_model_event TO veritrace_app;
GRANT UPDATE (state) ON vt.ai_model TO veritrace_app;
