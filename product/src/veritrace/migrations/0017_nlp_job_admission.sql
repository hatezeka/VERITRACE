-- Extend the existing SM-12 repository with evidence-bound NLP requests.
-- Existing ML analysis jobs keep all of their model and input constraints.
ALTER TABLE vt.analysis_job
    DROP CONSTRAINT analysis_job_discipline_check,
    DROP CONSTRAINT analysis_job_operation_check,
    DROP CONSTRAINT analysis_job_capability_check,
    ALTER COLUMN model_id DROP NOT NULL,
    ALTER COLUMN model_version DROP NOT NULL,
    ALTER COLUMN model_manifest_sha256 DROP NOT NULL,
    ALTER COLUMN model_artifact_sha256 DROP NOT NULL,
    ALTER COLUMN training_data_class DROP NOT NULL,
    ALTER COLUMN unit_sha256 DROP NOT NULL,
    ADD COLUMN purpose text,
    ADD COLUMN case_id text,
    ADD CONSTRAINT analysis_job_discipline_binding CHECK (
        (discipline = 'ML' AND operation = 'ai.ml.infer' AND capability = 'CAP-18-02'
         AND model_id IS NOT NULL AND model_version IS NOT NULL AND model_manifest_sha256 IS NOT NULL
         AND model_artifact_sha256 IS NOT NULL AND training_data_class IS NOT NULL AND unit_sha256 IS NOT NULL
         AND purpose IS NULL AND case_id IS NULL)
        OR
        (discipline = 'NLP' AND operation = 'ai.nlp.extract' AND capability = 'CAP-19-01'
         AND model_id IS NULL AND model_version IS NULL AND model_manifest_sha256 IS NULL
         AND model_artifact_sha256 IS NULL AND training_data_class IS NULL AND unit_sha256 IS NULL
         AND purpose IS NOT NULL AND length(purpose) BETWEEN 1 AND 256
         AND case_id IS NOT NULL AND length(case_id) BETWEEN 1 AND 128)
    );
