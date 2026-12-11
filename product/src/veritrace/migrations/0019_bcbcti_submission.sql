-- CAP-17-01 BCBCTI product submission (Cloud optional completion, 2026-12-11).
--
-- 0009 forbade every external write on vt.cti_share ("lifted only with a recorded authorization ... separate
-- migration, separate review"). This migration lifts it only as far as that sentence allows:
--   * a write needs a recorded authorization, a distinct approver and a frozen envelope;
--   * at most ONE write per intent: external_writes goes 0 -> 1 once and never changes again, so a resend is
--     impossible even for a caller that bypasses the application;
--   * the authorization text and the upstream status ID are immutable once recorded;
--   * VERIFIED stays forbidden: a BCBCTI status success is never a verified TAR binding (M12).

ALTER TABLE vt.cti_share
  ADD COLUMN write_authorization      text CHECK (write_authorization IS NULL OR length(write_authorization) BETWEEN 1 AND 500),
  ADD COLUMN status_id                text CHECK (status_id IS NULL OR length(status_id) BETWEEN 1 AND 200),
  ADD COLUMN dispatched_at            timestamptz,
  ADD COLUMN dispatch_http_status     integer,
  ADD COLUMN dispatch_response_sha256 text CHECK (dispatch_response_sha256 IS NULL OR dispatch_response_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN dispatch_reason          text;

DO $$
DECLARE c text;
BEGIN
  SELECT conname INTO c FROM pg_constraint
   WHERE conrelid = 'vt.cti_share'::regclass AND contype = 'c'
     AND pg_get_constraintdef(oid) LIKE '%external_writes = 0%';
  IF c IS NULL THEN
    RAISE EXCEPTION 'the 0009 write boundary constraint on vt.cti_share was not found';
  END IF;
  EXECUTE format('ALTER TABLE vt.cti_share DROP CONSTRAINT %I', c);
END $$;

ALTER TABLE vt.cti_share ADD CONSTRAINT cti_share_write_boundary CHECK (
  external_writes IN (0, 1)
  AND state <> 'VERIFIED'
  AND (state <> 'QUEUED' OR (write_authorization IS NOT NULL AND approved_by IS NOT NULL AND envelope IS NOT NULL))
  AND (state NOT IN ('STATUS_PENDING','MANIFEST_PENDING','PARTIAL') OR external_writes = 1)
  AND (external_writes = 0 OR (write_authorization IS NOT NULL AND approved_by IS NOT NULL AND envelope IS NOT NULL
                               AND dispatched_at IS NOT NULL))
  AND (status_id IS NULL OR external_writes = 1)
);

CREATE FUNCTION vt.cti_share_write_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.external_writes < OLD.external_writes OR NEW.external_writes > OLD.external_writes + 1 THEN
    RAISE EXCEPTION 'cti_share.external_writes only moves from 0 to 1 once (no resend)';
  END IF;
  IF OLD.write_authorization IS NOT NULL AND NEW.write_authorization IS DISTINCT FROM OLD.write_authorization THEN
    RAISE EXCEPTION 'cti_share.write_authorization is immutable once recorded';
  END IF;
  IF OLD.status_id IS NOT NULL AND NEW.status_id IS DISTINCT FROM OLD.status_id THEN
    RAISE EXCEPTION 'cti_share.status_id is immutable once recorded';
  END IF;
  IF OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at THEN
    RAISE EXCEPTION 'cti_share.dispatched_at is immutable once recorded';
  END IF;
  RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION vt.cti_share_write_once() FROM PUBLIC;

CREATE TRIGGER cti_share_write_once BEFORE UPDATE ON vt.cti_share
  FOR EACH ROW EXECUTE FUNCTION vt.cti_share_write_once();

GRANT UPDATE (external_writes, write_authorization, status_id, dispatched_at, dispatch_http_status,
              dispatch_response_sha256, dispatch_reason) ON vt.cti_share TO veritrace_app;
