-- VERITRACE migration 0008. MEC06 collector, asset and vault records.
-- Published SQL SHA-256 fa08605e605e9992da121e599dbe7be55bc56f316cb7f6fafdde1c9cc039e4d0.
-- VERITRACE MEC06 candidate schema C01: secure collectors (P14, M05), source-sequence admission (P15, M06),
-- asset context (M04 on the M02 tenant boundary) and vault object/retention-request records (P18, M08).
--
-- CANDIDATE, NOT A PRODUCT MIGRATION. It is applied after product migrations 0001-0006 (MEC05 published
-- ce489385) and does not touch them. Master Engineering assigns the product migration number at integration
-- (the next free number in the single linear sequence; do not assume 0007 is free, see the MEC06 handoff).
--
-- Conventions follow 0001/0006: tenant-owned tables, FORCE RLS on vt.current_tenant(), runtime role
-- veritrace_app with SELECT/INSERT and column-scoped UPDATE only, append-only triggers on evidence-bearing
-- facts, transition guards on lifecycle state, separation of duties enforced in the database.
-- Reuses vt.append_only_guard() from 0006 (MEC05) and vt.current_tenant() from 0001.

-- ------------------------------------------------------------------ ENT-SOURCE
CREATE TABLE vt.collector_source (
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  source_id       text NOT NULL CHECK (source_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  display_label   text NOT NULL CHECK (char_length(display_label) BETWEEN 1 AND 200),
  acquisition_mode text NOT NULL CHECK (acquisition_mode IN ('SYNTHETIC_FIXTURE')),
  state           text NOT NULL CHECK (state IN ('REGISTERED','ACTIVE','UNAVAILABLE','RETIRED')),
  created_by      uuid NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES vt.principal (tenant_id, principal_id)
);

-- ------------------------------------------------------------------ ENT-STREAM (immutable profile versions)
CREATE TABLE vt.collector_stream_profile (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  source_id        text NOT NULL,
  stream_id        text NOT NULL CHECK (stream_id ~ '^[A-Za-z0-9._:-]{1,64}$'),
  profile_version  integer NOT NULL CHECK (profile_version >= 1),
  profile_jcs      bytea NOT NULL CHECK (octet_length(profile_jcs) <= 8192),
  profile_sha256   bytea NOT NULL CHECK (octet_length(profile_sha256) = 32),
  sequence_semantics text NOT NULL CHECK (sequence_semantics IN ('CONTIGUOUS','MONOTONIC','UNSUPPORTED')),
  heartbeat_mode   text NOT NULL CHECK (heartbeat_mode IN ('NONE','DECLARED_INTERVAL')),
  transport        text NOT NULL CHECK (transport IN ('LAB_SIGNED_ENVELOPE_V1')),
  max_payload_bytes bigint NOT NULL CHECK (max_payload_bytes BETWEEN 0 AND 67108864),
  state            text NOT NULL CHECK (state IN ('DRAFT','ACTIVE','SUPERSEDED')),
  policy_status    text NOT NULL DEFAULT 'PD-03_OPEN_LAB_FIXTURE' CHECK (policy_status = 'PD-03_OPEN_LAB_FIXTURE'),
  created_by       uuid NOT NULL,
  approved_by      uuid,
  approved_at      timestamptz,
  superseded_at    timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id, stream_id, profile_version),
  FOREIGN KEY (tenant_id, source_id) REFERENCES vt.collector_source (tenant_id, source_id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES vt.principal (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES vt.principal (tenant_id, principal_id),
  CHECK (approved_by IS NULL OR approved_by <> created_by)
);
CREATE UNIQUE INDEX collector_stream_profile_one_active ON vt.collector_stream_profile (tenant_id, source_id, stream_id)
  WHERE state = 'ACTIVE';

-- ------------------------------------------------------------------ ENT-COLLECTOR (versioned enrollment)
CREATE TABLE vt.collector_enrollment (
  tenant_id          uuid NOT NULL REFERENCES vt.tenant,
  collector_id       uuid NOT NULL,
  enrollment_version integer NOT NULL CHECK (enrollment_version >= 1),
  principal_id       uuid NOT NULL,                       -- product SERVICE principal (ACT-COLLECTOR)
  source_id          text NOT NULL,
  stream_id          text NOT NULL,
  profile_version    integer NOT NULL,
  public_key         bytea NOT NULL CHECK (octet_length(public_key) = 32),
  key_fingerprint    text NOT NULL CHECK (key_fingerprint ~ '^[0-9a-f]{64}$'),
  state              text NOT NULL CHECK (state IN ('REQUESTED','ACTIVE','SUSPENDED','REVOKED','REJECTED','SUPERSEDED')),
  requested_by       uuid NOT NULL,
  approved_by        uuid,
  approved_at        timestamptz,
  revoked_by         uuid,
  revoked_at         timestamptz,
  revoked_reason     text CHECK (revoked_reason IS NULL OR char_length(revoked_reason) BETWEEN 3 AND 500),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, collector_id, enrollment_version),
  FOREIGN KEY (tenant_id, source_id, stream_id, profile_version)
    REFERENCES vt.collector_stream_profile (tenant_id, source_id, stream_id, profile_version),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES vt.principal (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, requested_by) REFERENCES vt.principal (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES vt.principal (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, revoked_by) REFERENCES vt.principal (tenant_id, principal_id),
  CHECK (approved_by IS NULL OR (approved_by <> requested_by AND approved_by <> principal_id))
);
-- A credential is never reused: not across versions, collectors or tenants (index sees all rows).
CREATE UNIQUE INDEX collector_enrollment_key_once ON vt.collector_enrollment (key_fingerprint);
-- Rotation: at most one in-force version and one pending version per collector.
CREATE UNIQUE INDEX collector_enrollment_one_in_force_per_collector ON vt.collector_enrollment (tenant_id, collector_id)
  WHERE state IN ('ACTIVE','SUSPENDED');
CREATE UNIQUE INDEX collector_enrollment_one_pending_per_collector ON vt.collector_enrollment (tenant_id, collector_id)
  WHERE state = 'REQUESTED';
CREATE UNIQUE INDEX collector_enrollment_one_active_per_stream ON vt.collector_enrollment (tenant_id, source_id, stream_id)
  WHERE state = 'ACTIVE';

CREATE FUNCTION vt.collector_enrollment_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'enrollment records are retained' USING ERRCODE = '42501'; END IF;
  IF (NEW.tenant_id, NEW.collector_id, NEW.enrollment_version, NEW.principal_id, NEW.source_id, NEW.stream_id,
      NEW.profile_version, NEW.public_key, NEW.key_fingerprint, NEW.requested_by, NEW.created_at)
     IS DISTINCT FROM
     (OLD.tenant_id, OLD.collector_id, OLD.enrollment_version, OLD.principal_id, OLD.source_id, OLD.stream_id,
      OLD.profile_version, OLD.public_key, OLD.key_fingerprint, OLD.requested_by, OLD.created_at) THEN
    RAISE EXCEPTION 'enrollment identity is immutable' USING ERRCODE = '42501';
  END IF;
  IF NOT ((OLD.state = 'REQUESTED' AND NEW.state IN ('ACTIVE','REJECTED'))
       OR (OLD.state = 'ACTIVE' AND NEW.state IN ('SUSPENDED','REVOKED','SUPERSEDED'))
       OR (OLD.state = 'SUSPENDED' AND NEW.state IN ('ACTIVE','REVOKED','SUPERSEDED'))) THEN
    RAISE EXCEPTION 'invalid enrollment transition % -> %', OLD.state, NEW.state USING ERRCODE = '23514';
  END IF;
  IF OLD.approved_by IS NOT NULL AND NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    RAISE EXCEPTION 'approval is immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.state = 'ACTIVE' AND NEW.approved_by IS NULL THEN
    RAISE EXCEPTION 'activation requires a separate approver' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER collector_enrollment_guard BEFORE UPDATE OR DELETE ON vt.collector_enrollment
  FOR EACH ROW EXECUTE FUNCTION vt.collector_enrollment_guard();

CREATE FUNCTION vt.collector_profile_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'profile versions are retained' USING ERRCODE = '42501'; END IF;
  IF (NEW.profile_jcs, NEW.profile_sha256, NEW.sequence_semantics, NEW.heartbeat_mode, NEW.transport,
      NEW.max_payload_bytes, NEW.created_by) IS DISTINCT FROM
     (OLD.profile_jcs, OLD.profile_sha256, OLD.sequence_semantics, OLD.heartbeat_mode, OLD.transport,
      OLD.max_payload_bytes, OLD.created_by) THEN
    RAISE EXCEPTION 'profile versions are immutable' USING ERRCODE = '42501';
  END IF;
  IF NOT ((OLD.state = 'DRAFT' AND NEW.state = 'ACTIVE') OR (OLD.state = 'ACTIVE' AND NEW.state = 'SUPERSEDED')) THEN
    RAISE EXCEPTION 'invalid profile transition % -> %', OLD.state, NEW.state USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER collector_profile_guard BEFORE UPDATE OR DELETE ON vt.collector_stream_profile
  FOR EACH ROW EXECUTE FUNCTION vt.collector_profile_guard();

-- ------------------------------------------------------------------ ENT-EPOCH
CREATE TABLE vt.collector_epoch (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  source_id        text NOT NULL,
  stream_id        text NOT NULL,
  epoch_no         integer NOT NULL CHECK (epoch_no >= 1),
  epoch_id         uuid NOT NULL UNIQUE,
  state            text NOT NULL CHECK (state IN ('PENDING_AUTHORIZATION','ACTIVE','ENDED','DISPUTED','REJECTED')),
  start_sequence   bigint CHECK (start_sequence IS NULL OR start_sequence >= 0),
  prior_epoch_no   integer,
  prior_last_sequence_claimed bigint,
  basis            text NOT NULL CHECK (basis IN ('ENROLLMENT_APPROVAL','AUTHENTICATED_RESTART')),
  restart_envelope bytea CHECK (restart_envelope IS NULL OR octet_length(restart_envelope) <= 16384),
  restart_signature bytea CHECK (restart_signature IS NULL OR octet_length(restart_signature) = 64),
  restart_envelope_sha256 bytea CHECK (restart_envelope_sha256 IS NULL OR octet_length(restart_envelope_sha256) = 32),
  coverage_note    jsonb,
  proposed_by_collector uuid,
  proposed_enrollment_version integer,
  authorized_by    uuid,
  authorized_at    timestamptz,
  ended_at         timestamptz,
  decision_reason  text CHECK (decision_reason IS NULL OR char_length(decision_reason) BETWEEN 3 AND 500),
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id, stream_id, epoch_no),
  FOREIGN KEY (tenant_id, authorized_by) REFERENCES vt.principal (tenant_id, principal_id),
  CHECK (basis = 'ENROLLMENT_APPROVAL' OR (restart_envelope IS NOT NULL AND restart_signature IS NOT NULL))
);
CREATE UNIQUE INDEX collector_epoch_one_active ON vt.collector_epoch (tenant_id, source_id, stream_id)
  WHERE state = 'ACTIVE';
CREATE UNIQUE INDEX collector_epoch_one_pending ON vt.collector_epoch (tenant_id, source_id, stream_id)
  WHERE state = 'PENDING_AUTHORIZATION';

CREATE FUNCTION vt.collector_epoch_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'epochs are retained' USING ERRCODE = '42501'; END IF;
  IF (NEW.epoch_id, NEW.epoch_no, NEW.start_sequence, NEW.prior_epoch_no, NEW.prior_last_sequence_claimed, NEW.basis,
      NEW.restart_envelope, NEW.restart_signature, NEW.restart_envelope_sha256, NEW.coverage_note,
      NEW.proposed_by_collector, NEW.created_at) IS DISTINCT FROM
     (OLD.epoch_id, OLD.epoch_no, OLD.start_sequence, OLD.prior_epoch_no, OLD.prior_last_sequence_claimed, OLD.basis,
      OLD.restart_envelope, OLD.restart_signature, OLD.restart_envelope_sha256, OLD.coverage_note,
      OLD.proposed_by_collector, OLD.created_at) THEN
    RAISE EXCEPTION 'epoch context and restart evidence are immutable' USING ERRCODE = '42501';
  END IF;
  IF NOT ((OLD.state = 'PENDING_AUTHORIZATION' AND NEW.state IN ('ACTIVE','REJECTED'))
       OR (OLD.state = 'ACTIVE' AND NEW.state IN ('ENDED','DISPUTED'))) THEN
    RAISE EXCEPTION 'invalid epoch transition % -> %', OLD.state, NEW.state USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER collector_epoch_guard BEFORE UPDATE OR DELETE ON vt.collector_epoch
  FOR EACH ROW EXECUTE FUNCTION vt.collector_epoch_guard();

-- ------------------------------------------------------------------ ENT-OBSERVATION (append-only attempts)
CREATE TABLE vt.collector_observation (
  observation_id   uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  source_id        text NOT NULL,
  stream_id        text NOT NULL,
  epoch_no         integer NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('DATA','HEARTBEAT','RESTART')),
  sequence         bigint CHECK (sequence IS NULL OR sequence >= 0),
  acquisition_id   text NOT NULL CHECK (acquisition_id ~ '^[A-Za-z0-9._:-]{8,64}$'),
  payload_sha256   bytea CHECK (payload_sha256 IS NULL OR octet_length(payload_sha256) = 32),
  payload_size     bigint,
  outcome          text NOT NULL CHECK (outcome IN ('ADMIT','DUPLICATE','CONFLICT','HOLD','REJECT')),
  classification   text NOT NULL CHECK (char_length(classification) <= 64),
  reason           text CHECK (reason IS NULL OR char_length(reason) <= 128),
  gap_from         bigint,
  gap_to           bigint,
  policy_decision  text CHECK (policy_decision IS NULL OR policy_decision IN ('PD-02','PD-03','PD-04')),
  collector_id     uuid NOT NULL,
  enrollment_version integer NOT NULL,
  key_fingerprint  text NOT NULL,
  profile_version  integer NOT NULL,
  envelope_sha256  bytea NOT NULL CHECK (octet_length(envelope_sha256) = 32),
  acquired_at_claimed timestamptz,
  emitted_at_claimed  timestamptz,
  received_at      timestamptz NOT NULL DEFAULT now(),
  intake_id        uuid,
  evidence_id      uuid,
  replay_key       text CHECK (replay_key IS NULL OR replay_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  correlation_id   text NOT NULL,
  CHECK ((gap_from IS NULL) = (gap_to IS NULL) AND (gap_from IS NULL OR gap_from <= gap_to)),
  FOREIGN KEY (tenant_id, source_id, stream_id, epoch_no)
    REFERENCES vt.collector_epoch (tenant_id, source_id, stream_id, epoch_no),
  FOREIGN KEY (tenant_id, collector_id, enrollment_version)
    REFERENCES vt.collector_enrollment (tenant_id, collector_id, enrollment_version)
);
-- One admitted digest per replay identity (sequence, or acquisition id when the profile has no sequence).
CREATE UNIQUE INDEX collector_observation_admitted_seq ON vt.collector_observation
  (tenant_id, source_id, stream_id, epoch_no, kind, sequence) WHERE outcome = 'ADMIT' AND sequence IS NOT NULL;
CREATE UNIQUE INDEX collector_observation_admitted_acq ON vt.collector_observation
  (tenant_id, source_id, stream_id, epoch_no, acquisition_id) WHERE outcome = 'ADMIT';
CREATE INDEX collector_observation_evidence ON vt.collector_observation (tenant_id, evidence_id);
CREATE TRIGGER collector_observation_append_only BEFORE UPDATE OR DELETE ON vt.collector_observation
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ ENT-ASSET and alias history (M04)
CREATE TABLE vt.asset (
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  asset_id      uuid NOT NULL,
  version       integer NOT NULL CHECK (version >= 1),
  asset_type    text NOT NULL CHECK (asset_type IN ('HOST','NETWORK_DEVICE','CLOUD_RESOURCE','APPLICATION',
                                                    'IDENTITY_STORE','LOG_SOURCE','OTHER')),
  display_label text NOT NULL CHECK (char_length(display_label) BETWEEN 1 AND 200),
  owner_ref     text NOT NULL CHECK (char_length(owner_ref) BETWEEN 1 AND 200),
  state         text NOT NULL CHECK (state IN ('PROPOSED','ACTIVE','SUSPENDED','RETIRED')),
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  request_key   text NOT NULL CHECK (request_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  PRIMARY KEY (tenant_id, asset_id, version),
  UNIQUE (tenant_id, request_key),
  FOREIGN KEY (tenant_id, created_by) REFERENCES vt.principal (tenant_id, principal_id)
);
CREATE TRIGGER asset_append_only BEFORE UPDATE OR DELETE ON vt.asset
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

CREATE TABLE vt.asset_alias (
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  alias_id      uuid NOT NULL,
  revision      integer NOT NULL CHECK (revision >= 1),
  asset_id      uuid NOT NULL,
  asset_version integer NOT NULL,
  asset_type    text NOT NULL,
  alias_kind    text NOT NULL CHECK (alias_kind IN ('HOSTNAME','FQDN','IPV4','IPV6','MAC','SERIAL','CLOUD_ID','LABEL')),
  alias_value   text NOT NULL CHECK (char_length(alias_value) BETWEEN 1 AND 256),
  valid_from    timestamptz NOT NULL,
  valid_to      timestamptz,
  status        text NOT NULL CHECK (status IN ('ACTIVE','DISPUTED','RETIRED')),
  competing     jsonb,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  request_key   text NOT NULL CHECK (request_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  PRIMARY KEY (tenant_id, alias_id, revision),
  UNIQUE (tenant_id, request_key),
  CHECK (valid_to IS NULL OR valid_to > valid_from),
  FOREIGN KEY (tenant_id, asset_id, asset_version) REFERENCES vt.asset (tenant_id, asset_id, version),
  FOREIGN KEY (tenant_id, created_by) REFERENCES vt.principal (tenant_id, principal_id)
);
CREATE INDEX asset_alias_lookup ON vt.asset_alias (tenant_id, alias_kind, alias_value);
CREATE TRIGGER asset_alias_append_only BEFORE UPDATE OR DELETE ON vt.asset_alias
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Source-to-asset attribution: attributed context, not proof of origin.
CREATE TABLE vt.source_attribution (
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  attribution_id uuid PRIMARY KEY,
  source_id      text NOT NULL,
  asset_id       uuid NOT NULL,
  asset_version  integer NOT NULL,
  valid_from     timestamptz NOT NULL,
  valid_to       timestamptz,
  basis          text NOT NULL CHECK (basis IN ('DECLARED_BY_ADMIN','ALIAS_RESOLUTION')),
  basis_ref      jsonb,
  attributed_by  uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (valid_to IS NULL OR valid_to > valid_from),
  FOREIGN KEY (tenant_id, source_id) REFERENCES vt.collector_source (tenant_id, source_id),
  FOREIGN KEY (tenant_id, asset_id, asset_version) REFERENCES vt.asset (tenant_id, asset_id, version),
  FOREIGN KEY (tenant_id, attributed_by) REFERENCES vt.principal (tenant_id, principal_id)
);
CREATE TRIGGER source_attribution_append_only BEFORE UPDATE OR DELETE ON vt.source_attribution
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ ENT-VAULT / ENT-RETENTION (M08)
CREATE TABLE vt.vault_object (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  vault_object_id  uuid PRIMARY KEY,
  object_class     text NOT NULL CHECK (object_class IN ('ORIGINAL','DERIVED')),
  evidence_id      uuid,
  derived_id       uuid,
  sha256           bytea NOT NULL CHECK (octet_length(sha256) = 32),
  size_bytes       bigint NOT NULL CHECK (size_bytes >= 0),
  locator          text NOT NULL CHECK (char_length(locator) <= 200),
  encryption_status text NOT NULL CHECK (encryption_status = 'NOT_APPLIED_PD04_OPEN'),
  state            text NOT NULL CHECK (state IN ('DURABLE','ACTIVE','QUARANTINED','UNAVAILABLE')),
  verified_at      timestamptz NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  CHECK ((object_class = 'ORIGINAL') = (evidence_id IS NOT NULL AND derived_id IS NULL)),
  UNIQUE (tenant_id, object_class, sha256, evidence_id, derived_id)
);
CREATE UNIQUE INDEX vault_object_original ON vt.vault_object (tenant_id, evidence_id) WHERE object_class = 'ORIGINAL';
CREATE FUNCTION vt.vault_object_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'vault object records are retained' USING ERRCODE = '42501'; END IF;
  IF (NEW.object_class, NEW.evidence_id, NEW.derived_id, NEW.sha256, NEW.size_bytes, NEW.locator, NEW.created_at)
     IS DISTINCT FROM (OLD.object_class, OLD.evidence_id, OLD.derived_id, OLD.sha256, OLD.size_bytes, OLD.locator,
                       OLD.created_at) THEN
    RAISE EXCEPTION 'vault object identity is immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER vault_object_guard BEFORE UPDATE OR DELETE ON vt.vault_object
  FOR EACH ROW EXECUTE FUNCTION vt.vault_object_guard();

-- Every retention, hold or disposal request is recorded and HELD on PD-02. No row can carry an effect.
CREATE TABLE vt.vault_retention_request (
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  request_id      uuid PRIMARY KEY,
  vault_object_id uuid NOT NULL REFERENCES vt.vault_object,
  action          text NOT NULL CHECK (action IN ('HOLD','RELEASE_HOLD','DISPOSE','EXPIRE')),
  requested_by    uuid NOT NULL,
  reason          text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 1000),
  outcome         text NOT NULL CHECK (outcome = 'HELD_POLICY_DECISION_REQUIRED'),
  policy_decision text NOT NULL CHECK (policy_decision = 'PD-02'),
  created_at      timestamptz NOT NULL DEFAULT now(),
  correlation_id  text NOT NULL,
  FOREIGN KEY (tenant_id, requested_by) REFERENCES vt.principal (tenant_id, principal_id)
);
CREATE TRIGGER vault_retention_request_append_only BEFORE UPDATE OR DELETE ON vt.vault_retention_request
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ RLS and least-privilege grants
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['collector_source','collector_stream_profile','collector_enrollment','collector_epoch',
                           'collector_observation','asset','asset_alias','source_attribution','vault_object',
                           'vault_retention_request'] LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
    EXECUTE format('GRANT SELECT, INSERT ON vt.%I TO veritrace_app', t);
  END LOOP;
END $$;
GRANT UPDATE (state) ON vt.collector_source TO veritrace_app;
GRANT UPDATE (state, approved_by, approved_at, superseded_at) ON vt.collector_stream_profile TO veritrace_app;
GRANT UPDATE (state, approved_by, approved_at, revoked_by, revoked_at, revoked_reason)
  ON vt.collector_enrollment TO veritrace_app;
GRANT UPDATE (state, authorized_by, authorized_at, ended_at, decision_reason) ON vt.collector_epoch TO veritrace_app;
GRANT UPDATE (state, verified_at) ON vt.vault_object TO veritrace_app;
REVOKE ALL ON FUNCTION vt.collector_enrollment_guard(), vt.collector_profile_guard(), vt.collector_epoch_guard(),
                       vt.vault_object_guard() FROM PUBLIC;
