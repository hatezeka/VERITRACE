-- VERITRACE migration 0003 (MEC04): transaction-receipt, event, genesis, Registry-reference and
-- confirmation evidence for external commitments. Forward-only; 0001 and 0002 are unchanged.
-- Rows created before this migration keep evidence_profile 'MEC03_V0' and are never presented as
-- confirmed commitments under the MEC04 contract.

ALTER TABLE vt.reg_intent
  ADD COLUMN evidence_profile text NOT NULL DEFAULT 'MEC03_V0'
  CHECK (evidence_profile IN ('MEC03_V0', 'MEC04_V1'));

ALTER TABLE vt.ext_bind
  ADD COLUMN evidence_profile text NOT NULL DEFAULT 'MEC03_V0' CHECK (evidence_profile IN ('MEC03_V0', 'MEC04_V1')),
  ADD COLUMN tx_hash text CHECK (tx_hash IS NULL OR tx_hash ~ '^0x[0-9a-f]{64}$'),
  ADD COLUMN receipt_status text CHECK (receipt_status IS NULL OR receipt_status IN ('SUCCESS', 'REVERTED', 'UNAVAILABLE')),
  ADD COLUMN log_index integer,
  ADD COLUMN genesis_hash text CHECK (genesis_hash IS NULL OR genesis_hash ~ '^0x[0-9a-f]{64}$'),
  ADD COLUMN confirmations integer,
  ADD COLUMN confirmation_status text CHECK (confirmation_status IS NULL OR confirmation_status IN
      ('PENDING', 'MINED', 'INSUFFICIENT', 'CONFIRMED_LAB_POLICY', 'REORGANIZED_OR_CONTRADICTORY', 'UNAVAILABLE')),
  ADD COLUMN registry_receipt_id text;

ALTER TABLE vt.verify_run DROP CONSTRAINT verify_run_disposition_check;
ALTER TABLE vt.verify_run ADD CONSTRAINT verify_run_disposition_check
  CHECK (disposition IN ('VERIFIED', 'VERIFIED_SIMULATED', 'VERIFIED_LEGACY_SCOPE', 'FAILED', 'INCONCLUSIVE'));

GRANT UPDATE (evidence_profile) ON vt.reg_intent TO veritrace_app;
GRANT UPDATE (evidence_profile, tx_hash, receipt_status, log_index, genesis_hash, confirmations, confirmation_status,
              registry_receipt_id) ON vt.ext_bind TO veritrace_app;
