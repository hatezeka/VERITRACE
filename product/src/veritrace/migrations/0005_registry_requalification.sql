-- VERITRACE migration 0005 (MEC04.02): read-only requalification records for terminal Registry intents.
-- Forward-only; 0001-0004 unchanged.
--
-- A requalification re-runs every mandatory independent check against an already dispatched CREATE,
-- without any write, and records the result as a new, linked verification observation. It never changes
-- the intent's state, its attempts or its bindings: the original INVALID verdict and its observation remain
-- the historical record. A disposition change needs a separate, approved state transition (none exists).
CREATE TABLE vt.reg_requalification (
  requalification_id     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL REFERENCES vt.tenant,
  intent_id              uuid NOT NULL,
  requested_by           uuid NOT NULL,
  correlation_id         text NOT NULL,
  reason                 text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 2000),
  status                 text NOT NULL DEFAULT 'RUNNING' CHECK (status IN ('RUNNING','COMPLETED','ABORTED')),
  -- the preserved original references (copied, never recomputed)
  original_state         text NOT NULL,
  original_reason        text,
  original_attempt_id    uuid,
  ref_tar_id             text NOT NULL,
  ref_registry_version   integer NOT NULL CHECK (ref_registry_version >= 1),
  ref_payload_sha256     text NOT NULL CHECK (ref_payload_sha256 ~ '^[0-9a-f]{64}$'),
  ref_receipt_id         text,
  ref_tx_hash            text CHECK (ref_tx_hash IS NULL OR ref_tx_hash ~ '^0x[0-9a-f]{64}$'),
  ref_genesis_hash       text,
  dispatches_before      integer NOT NULL CHECK (dispatches_before >= 0),
  -- the new observation
  dispatches_after       integer,
  classification         text,
  outcome                text CHECK (outcome IN ('REQUALIFIED_BOUND','REQUALIFIED_SIMULATED','STILL_INVALID',
                                                 'UNRESOLVED','REFERENCE_CONFLICT')),
  observations           jsonb,
  started_at             timestamptz NOT NULL DEFAULT now(),
  completed_at           timestamptz,
  FOREIGN KEY (tenant_id, intent_id) REFERENCES vt.reg_intent (tenant_id, intent_id),
  CHECK ((status = 'RUNNING') = (completed_at IS NULL)),
  CHECK (status <> 'COMPLETED' OR (outcome IS NOT NULL AND dispatches_after IS NOT NULL))
);
-- At most one requalification of an intent at a time (concurrent requests conflict).
CREATE UNIQUE INDEX reg_requalification_one_running ON vt.reg_requalification (intent_id) WHERE status = 'RUNNING';
CREATE INDEX reg_requalification_intent ON vt.reg_requalification (intent_id, started_at);

ALTER TABLE vt.reg_requalification ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.reg_requalification FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vt.reg_requalification USING (tenant_id = vt.current_tenant())
  WITH CHECK (tenant_id = vt.current_tenant());

-- A record is mutable only while RUNNING, and only in its result columns; it is never deleted.
CREATE FUNCTION vt.requalification_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.status <> 'RUNNING' THEN
    RAISE EXCEPTION 'requalification records are immutable once completed' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.requalification_guard() FROM PUBLIC;
CREATE TRIGGER reg_requalification_immutable BEFORE UPDATE OR DELETE ON vt.reg_requalification
  FOR EACH ROW EXECUTE FUNCTION vt.requalification_guard();

GRANT SELECT, INSERT ON vt.reg_requalification TO veritrace_app;
GRANT UPDATE (status, dispatches_after, classification, outcome, observations, completed_at)
  ON vt.reg_requalification TO veritrace_app;
