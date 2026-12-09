-- 0013: laboratory encryption at rest for vault objects (F05 SC-06, CR-09).
-- Forward-only. Widens the ENT-VAULT encryption_status vocabulary so that objects written with the
-- laboratory vault key (vt_mec06.vault_crypt, policy LAB_ONLY_NOT_PD04) are recorded as such. Existing rows
-- keep NOT_APPLIED_PD04_OPEN; no row is rewritten. PD-04 key custody remains open.
ALTER TABLE vt.vault_object DROP CONSTRAINT vault_object_encryption_status_check;
ALTER TABLE vt.vault_object ADD CONSTRAINT vault_object_encryption_status_check
  CHECK (encryption_status IN ('NOT_APPLIED_PD04_OPEN', 'LAB_AES256GCM_NOT_PD04'));
