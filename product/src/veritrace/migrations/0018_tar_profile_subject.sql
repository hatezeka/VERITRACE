-- TAR Profiles (Getting Started Guide v1.1, p.1, "Good to know"): a VERITRACE profile is registered as its own
-- TAR through the same durable, single-writer intent path as every other commitment. Forward-only: widens the
-- subject vocabulary of ENT-REG_INTENT; existing rows and constraints are otherwise unchanged.
ALTER TABLE vt.reg_intent DROP CONSTRAINT reg_intent_subject_type_check;
ALTER TABLE vt.reg_intent ADD CONSTRAINT reg_intent_subject_type_check
  CHECK (subject_type IN ('EVIDENCE_MANIFEST', 'MERKLE_BATCH', 'TAR_PROFILE'));
