-- VERITRACE migration 0002 (MEC03.PUBLICATION, finding PUB-01): record which upstream an external
-- commitment was observed against, so a TEST DOUBLE result can never be presented or accepted as a
-- genuine Compellio/blockchain commitment. Forward-only; same single sequence as 0001.
-- Rows created before this migration are 'UNDECLARED' and are never presented as confirmed.

ALTER TABLE vt.reg_intent
  ADD COLUMN upstream_kind text NOT NULL DEFAULT 'UNDECLARED'
  CHECK (upstream_kind IN ('UNDECLARED', 'GENUINE_LAB', 'TEST_DOUBLE'));

ALTER TABLE vt.ext_bind
  ADD COLUMN upstream_kind text NOT NULL DEFAULT 'UNDECLARED'
  CHECK (upstream_kind IN ('UNDECLARED', 'GENUINE_LAB', 'TEST_DOUBLE'));

ALTER TABLE vt.verify_run DROP CONSTRAINT verify_run_disposition_check;
ALTER TABLE vt.verify_run ADD CONSTRAINT verify_run_disposition_check
  CHECK (disposition IN ('VERIFIED', 'VERIFIED_SIMULATED', 'FAILED', 'INCONCLUSIVE'));

GRANT UPDATE (upstream_kind) ON vt.reg_intent TO veritrace_app;
GRANT UPDATE (upstream_kind) ON vt.ext_bind TO veritrace_app;
