-- VERITRACE migration 0006 (MEC05): digital forensics (P19, M09), evidence provenance graph (P20, M10)
-- and chain of custody (P21, M11). Forward-only; 0001-0005 unchanged.
--
-- Canonical entities: ENT-FORENSIC (examination + versioned runs, observations, findings, timeline revisions),
-- ENT-DERIVED, ENT-PROV_NODE, ENT-PROV_EDGE, ENT-CONFLICT, ENT-CUSTODY (SM-07) and ENT-APPROVAL (custody
-- decisions only). Every table is tenant-owned, FORCE RLS, append-only except for explicitly guarded state
-- columns, and reachable by the runtime role through narrow grants only.

-- ------------------------------------------------------------------ guards shared by append-only tables
CREATE FUNCTION vt.append_only_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% records are append-only', TG_TABLE_NAME USING ERRCODE = '42501';
END $$;
REVOKE ALL ON FUNCTION vt.append_only_guard() FROM PUBLIC;

-- ------------------------------------------------------------------ ENT-FORENSIC: examination scope
-- Lifecycle (M09): PROPOSED, RUNNING, PAUSED, COMPLETED, FAILED, REVIEWED. Runs are versioned below.
CREATE TABLE vt.forensic_examination (
  examination_id   uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  title            text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  purpose          text NOT NULL CHECK (char_length(purpose) BETWEEN 1 AND 2000),
  created_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  status           text NOT NULL DEFAULT 'PROPOSED'
                   CHECK (status IN ('PROPOSED','RUNNING','PAUSED','COMPLETED','FAILED','REVIEWED')),
  revision         integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  idempotency_key  text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
  request_sha256   bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
  UNIQUE (tenant_id, examination_id),
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX forensic_examination_tenant ON vt.forensic_examination (tenant_id, created_at DESC);

CREATE FUNCTION vt.forensic_examination_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'examinations are never deleted' USING ERRCODE = '42501';
  END IF;
  IF (NEW.examination_id, NEW.tenant_id, NEW.title, NEW.purpose, NEW.created_by, NEW.created_at,
      NEW.idempotency_key, NEW.request_sha256)
     IS DISTINCT FROM (OLD.examination_id, OLD.tenant_id, OLD.title, OLD.purpose, OLD.created_by, OLD.created_at,
      OLD.idempotency_key, OLD.request_sha256) THEN
    RAISE EXCEPTION 'examination identity is immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.revision <> OLD.revision + 1 THEN
    RAISE EXCEPTION 'examination revision must advance by one' USING ERRCODE = '40001';
  END IF;
  IF OLD.status = 'REVIEWED' THEN
    RAISE EXCEPTION 'a reviewed examination is closed' USING ERRCODE = '42501';
  END IF;
  IF NOT ((OLD.status, NEW.status) IN (('PROPOSED','RUNNING'), ('RUNNING','PAUSED'), ('PAUSED','RUNNING'),
          ('RUNNING','COMPLETED'), ('RUNNING','FAILED'), ('PAUSED','FAILED'), ('COMPLETED','REVIEWED'),
          ('FAILED','REVIEWED'), ('COMPLETED','RUNNING'), ('FAILED','RUNNING'))) THEN
    RAISE EXCEPTION 'examination transition % -> % is not permitted', OLD.status, NEW.status USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.forensic_examination_guard() FROM PUBLIC;
CREATE TRIGGER forensic_examination_guarded BEFORE UPDATE OR DELETE ON vt.forensic_examination
  FOR EACH ROW EXECUTE FUNCTION vt.forensic_examination_guard();

-- Lifecycle history (append-only): every transition with actor, reason and revision.
CREATE TABLE vt.forensic_status_event (
  event_id         uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  examination_id   uuid NOT NULL,
  revision         integer NOT NULL,
  from_status      text,
  to_status        text NOT NULL,
  actor_id         uuid NOT NULL,
  reason           text CHECK (reason IS NULL OR char_length(reason) <= 2000),
  correlation_id   text NOT NULL,
  occurred_at      timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  UNIQUE (examination_id, revision)
);
CREATE TRIGGER forensic_status_event_append_only BEFORE UPDATE OR DELETE ON vt.forensic_status_event
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Assigned investigators (ENT-FORENSIC access boundary "assigned investigator"). Revocation is appended.
CREATE TABLE vt.forensic_assignment (
  assignment_id    uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  examination_id   uuid NOT NULL,
  principal_id     uuid NOT NULL,
  assigned_by      uuid NOT NULL,
  assigned_at      timestamptz NOT NULL DEFAULT now(),
  revoked_by       uuid,
  revoked_at       timestamptz,
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES vt.principal (tenant_id, principal_id),
  CHECK ((revoked_by IS NULL) = (revoked_at IS NULL))
);
CREATE UNIQUE INDEX forensic_assignment_active ON vt.forensic_assignment (examination_id, principal_id)
  WHERE revoked_at IS NULL;
CREATE FUNCTION vt.forensic_assignment_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
     OR (NEW.assignment_id, NEW.tenant_id, NEW.examination_id, NEW.principal_id, NEW.assigned_by, NEW.assigned_at)
        IS DISTINCT FROM (OLD.assignment_id, OLD.tenant_id, OLD.examination_id, OLD.principal_id, OLD.assigned_by,
        OLD.assigned_at) THEN
    RAISE EXCEPTION 'assignments are append-only; only a single revocation may be recorded' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.forensic_assignment_guard() FROM PUBLIC;
CREATE TRIGGER forensic_assignment_guarded BEFORE UPDATE OR DELETE ON vt.forensic_assignment
  FOR EACH ROW EXECUTE FUNCTION vt.forensic_assignment_guard();

-- Evidence-to-examination association with the exact input digest fixed at association time.
CREATE TABLE vt.forensic_scope_item (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  examination_id   uuid NOT NULL,
  evidence_id      uuid NOT NULL,
  evidence_version integer NOT NULL DEFAULT 1,
  evidence_sha256  bytea NOT NULL CHECK (octet_length(evidence_sha256) = 32),
  added_by         uuid NOT NULL,
  added_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (examination_id, evidence_id),
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id)
);
CREATE TRIGGER forensic_scope_item_append_only BEFORE UPDATE OR DELETE ON vt.forensic_scope_item
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Versioned, immutable examination runs (tool, recipe digest, exact inputs, output digest, reproduction link).
CREATE TABLE vt.forensic_run (
  run_id               uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES vt.tenant,
  examination_id       uuid NOT NULL,
  run_version          integer NOT NULL CHECK (run_version >= 1),
  tool_name            text NOT NULL,
  tool_version         text NOT NULL,
  recipe_id            text NOT NULL,
  recipe_sha256        bytea NOT NULL CHECK (octet_length(recipe_sha256) = 32),
  inputs               jsonb NOT NULL,
  status               text NOT NULL CHECK (status IN ('COMPLETED','PARTIAL','FAILED')),
  output_sha256        bytea CHECK (output_sha256 IS NULL OR octet_length(output_sha256) = 32),
  reproduction_of      uuid,
  reproduction_outcome text CHECK (reproduction_outcome IS NULL OR reproduction_outcome IN ('REPRODUCED','NOT_REPRODUCED')),
  started_by           uuid NOT NULL,
  started_at           timestamptz NOT NULL,
  completed_at         timestamptz NOT NULL,
  correlation_id       text NOT NULL,
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  UNIQUE (tenant_id, run_id),
  UNIQUE (examination_id, run_version),
  CHECK ((reproduction_of IS NULL) = (reproduction_outcome IS NULL))
);
CREATE TRIGGER forensic_run_append_only BEFORE UPDATE OR DELETE ON vt.forensic_run
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Tool observations (never analyst assertions). Outcome uses the canonical verification vocabulary.
CREATE TABLE vt.forensic_observation (
  observation_id   uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  run_id           uuid NOT NULL,
  evidence_id      uuid NOT NULL,
  ordinal          integer NOT NULL CHECK (ordinal >= 0),
  kind             text NOT NULL CHECK (kind ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  outcome          text NOT NULL CHECK (outcome IN ('VALID','INVALID','MISSING','UNAVAILABLE','INDETERMINATE',
                                                    'NOT_APPLICABLE','OBSERVED','UNSUPPORTED')),
  value            jsonb NOT NULL,
  interval_lo_ms   bigint,
  interval_hi_ms   bigint,
  clock_source     text,
  FOREIGN KEY (tenant_id, run_id) REFERENCES vt.forensic_run (tenant_id, run_id),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id),
  UNIQUE (tenant_id, observation_id),
  UNIQUE (run_id, ordinal),
  CHECK ((interval_lo_ms IS NULL) = (interval_hi_ms IS NULL)),
  CHECK (interval_lo_ms IS NULL OR interval_lo_ms <= interval_hi_ms)
);
CREATE INDEX forensic_observation_evidence ON vt.forensic_observation (tenant_id, evidence_id);
CREATE TRIGGER forensic_observation_append_only BEFORE UPDATE OR DELETE ON vt.forensic_observation
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Analyst findings: attributed assertions with support references and uncertainty; revisions append.
CREATE TABLE vt.forensic_finding (
  finding_id       uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  examination_id   uuid NOT NULL,
  lineage_id       uuid NOT NULL,
  revision         integer NOT NULL CHECK (revision >= 1),
  statement        text NOT NULL CHECK (char_length(statement) BETWEEN 1 AND 4000),
  basis            text NOT NULL CHECK (basis IN ('EXAMINER_ASSERTION')),
  supporting_refs  jsonb NOT NULL,
  uncertainty      text NOT NULL CHECK (char_length(uncertainty) BETWEEN 1 AND 2000),
  interval_lo_ms   bigint,
  interval_hi_ms   bigint,
  asserted_by      uuid NOT NULL,
  asserted_at      timestamptz NOT NULL DEFAULT now(),
  correlation_id   text NOT NULL,
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  UNIQUE (lineage_id, revision),
  CHECK ((interval_lo_ms IS NULL) = (interval_hi_ms IS NULL)),
  CHECK (interval_lo_ms IS NULL OR interval_lo_ms <= interval_hi_ms)
);
CREATE TRIGGER forensic_finding_append_only BEFORE UPDATE OR DELETE ON vt.forensic_finding
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- Published timeline revisions (US-M09-002): ordered pairs, unresolved comparisons and their digest.
CREATE TABLE vt.forensic_timeline (
  timeline_id      uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  examination_id   uuid NOT NULL,
  revision         integer NOT NULL CHECK (revision >= 1),
  content          jsonb NOT NULL,
  content_sha256   bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
  published_by     uuid NOT NULL,
  published_at     timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  UNIQUE (examination_id, revision)
);
CREATE TRIGGER forensic_timeline_append_only BEFORE UPDATE OR DELETE ON vt.forensic_timeline
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ ENT-DERIVED
CREATE TABLE vt.derived_artifact (
  derived_id       uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  derived_version  integer NOT NULL DEFAULT 1 CHECK (derived_version = 1),
  examination_id   uuid NOT NULL,
  run_id           uuid,
  parents          jsonb NOT NULL,
  transformation   text NOT NULL CHECK (char_length(transformation) BETWEEN 1 AND 2000),
  tool_name        text NOT NULL,
  tool_version     text NOT NULL,
  purpose          text NOT NULL CHECK (char_length(purpose) BETWEEN 1 AND 2000),
  media_type       text NOT NULL CHECK (char_length(media_type) <= 127),
  sha256           bytea NOT NULL CHECK (octet_length(sha256) = 32),
  size_bytes       bigint NOT NULL CHECK (size_bytes >= 0),
  storage_ref      text NOT NULL,
  created_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  correlation_id   text NOT NULL,
  FOREIGN KEY (tenant_id, examination_id) REFERENCES vt.forensic_examination (tenant_id, examination_id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES vt.forensic_run (tenant_id, run_id),
  UNIQUE (tenant_id, derived_id)
);
CREATE INDEX derived_artifact_examination ON vt.derived_artifact (tenant_id, examination_id);
CREATE TRIGGER derived_artifact_append_only BEFORE UPDATE OR DELETE ON vt.derived_artifact
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ ENT-PROV_NODE / ENT-PROV_EDGE / ENT-CONFLICT
-- Persistent form of Engine G (Package C, research/veritrace-mathematics abc5b7a). Node identity
-- tenant + type + resource key + version is immutable; the endpoint-type sets are Engine G's OD-G-1 reading.
CREATE TABLE vt.prov_node (
  node_id          uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  node_type        text NOT NULL CHECK (node_type IN ('EVIDENCE','DERIVED','SOURCE','ASSET','AGENT','ACTIVITY','EVENT',
                                                      'INCIDENT','CUSTODY_ACTION','VERIFICATION_RESULT',
                                                      'EXTERNAL_COMMITMENT')),
  resource_key     text NOT NULL CHECK (char_length(resource_key) BETWEEN 1 AND 256),
  version          integer NOT NULL CHECK (version >= 0),
  digest           bytea CHECK (digest IS NULL OR octet_length(digest) = 32),
  interval_lo_ms   bigint,
  interval_hi_ms   bigint,
  subject_node_id  uuid,
  subject_digest   bytea CHECK (subject_digest IS NULL OR octet_length(subject_digest) = 32),
  declared_parents jsonb NOT NULL DEFAULT '[]'::jsonb,
  availability     text NOT NULL DEFAULT 'AVAILABLE' CHECK (availability IN ('AVAILABLE','UNAVAILABLE','WITHHELD',
                                                                              'TOMBSTONED')),
  registered_by    uuid NOT NULL,
  registered_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, node_id),
  UNIQUE (tenant_id, node_type, resource_key, version),
  FOREIGN KEY (tenant_id, subject_node_id) REFERENCES vt.prov_node (tenant_id, node_id),
  CHECK ((interval_lo_ms IS NULL) = (interval_hi_ms IS NULL)),
  CHECK (interval_lo_ms IS NULL OR interval_lo_ms <= interval_hi_ms),
  CHECK (node_type NOT IN ('EVIDENCE','DERIVED') OR digest IS NOT NULL)
);
CREATE TRIGGER prov_node_append_only BEFORE UPDATE OR DELETE ON vt.prov_node
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

CREATE TABLE vt.prov_edge (
  edge_id           uuid NOT NULL,
  assertion_version integer NOT NULL CHECK (assertion_version >= 1),
  tenant_id         uuid NOT NULL REFERENCES vt.tenant,
  edge_type         text NOT NULL CHECK (edge_type IN ('derived_from','custody_successor','generated_by','performed_by',
                                                       'reports','correlates_with','verified_by','anchored_to')),
  source_node_id    uuid NOT NULL,
  target_node_id    uuid NOT NULL,
  evidence_node_id  uuid,
  asserting_actor   uuid NOT NULL,
  confidence_basis  text NOT NULL CHECK (confidence_basis IN ('DECLARED','EVIDENCE_SUPPORTED','INDEPENDENTLY_VERIFIED')),
  receipt_time_ms   bigint NOT NULL,
  event_lo_ms       bigint,
  event_hi_ms       bigint,
  disposition       text NOT NULL CHECK (disposition IN ('APPENDED','APPENDED_DISPUTED')),
  engine_reason     text NOT NULL,
  correlation_id    text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (edge_id, assertion_version),
  FOREIGN KEY (tenant_id, source_node_id) REFERENCES vt.prov_node (tenant_id, node_id),
  FOREIGN KEY (tenant_id, target_node_id) REFERENCES vt.prov_node (tenant_id, node_id),
  FOREIGN KEY (tenant_id, evidence_node_id) REFERENCES vt.prov_node (tenant_id, node_id),
  CHECK (source_node_id <> target_node_id),
  CHECK ((event_lo_ms IS NULL) = (event_hi_ms IS NULL)),
  CHECK (event_lo_ms IS NULL OR event_lo_ms <= event_hi_ms)
);
-- One logical assertion per immutable binding (IF-12).
CREATE UNIQUE INDEX prov_edge_binding ON vt.prov_edge
  (tenant_id, edge_type, source_node_id, target_node_id, asserting_actor,
   COALESCE(evidence_node_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE assertion_version = 1;
CREATE INDEX prov_edge_out ON vt.prov_edge (tenant_id, source_node_id, edge_type);
CREATE INDEX prov_edge_in ON vt.prov_edge (tenant_id, target_node_id, edge_type);
CREATE TRIGGER prov_edge_append_only BEFORE UPDATE OR DELETE ON vt.prov_edge
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

CREATE TABLE vt.prov_conflict (
  conflict_id      uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  category         text NOT NULL CHECK (category ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  refs             jsonb NOT NULL,
  detail           text NOT NULL CHECK (char_length(detail) <= 4000),
  competing        jsonb,
  raised_by        uuid NOT NULL,
  raised_at        timestamptz NOT NULL DEFAULT now(),
  correlation_id   text NOT NULL,
  UNIQUE (tenant_id, conflict_id)
);
CREATE INDEX prov_conflict_refs ON vt.prov_conflict USING gin (refs jsonb_path_ops);
CREATE TRIGGER prov_conflict_append_only BEFORE UPDATE OR DELETE ON vt.prov_conflict
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ENT-CONFLICT lifecycle (open, under review, resolved, reopened): appended review decisions.
CREATE TABLE vt.prov_conflict_review (
  review_id        uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  conflict_id      uuid NOT NULL,
  decision         text NOT NULL CHECK (decision IN ('UNDER_REVIEW','RESOLVED','REOPENED')),
  reason           text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 2000),
  reviewer         uuid NOT NULL,
  decided_at       timestamptz NOT NULL DEFAULT now(),
  correlation_id   text NOT NULL,
  FOREIGN KEY (tenant_id, conflict_id) REFERENCES vt.prov_conflict (tenant_id, conflict_id)
);
CREATE INDEX prov_conflict_review_conflict ON vt.prov_conflict_review (conflict_id, decided_at);
CREATE TRIGGER prov_conflict_review_append_only BEFORE UPDATE OR DELETE ON vt.prov_conflict_review
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ ENT-CUSTODY (SM-07) and ENT-APPROVAL
CREATE TABLE vt.custody_action (
  action_id          uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL REFERENCES vt.tenant,
  evidence_id        uuid NOT NULL,
  evidence_version   integer NOT NULL DEFAULT 1,
  evidence_sha256    bytea NOT NULL CHECK (octet_length(evidence_sha256) = 32),
  action_kind        text NOT NULL CHECK (action_kind IN ('ESTABLISH','TRANSFER','EXAMINATION_HANDOVER','RETURN',
                                                          'STORAGE_ASSIGNMENT','CLOSE','CORRECTION')),
  predecessor_id     uuid,
  corrects_action_id uuid,
  requested_by       uuid NOT NULL,
  recipient_id       uuid,
  storage_location   text CHECK (storage_location IS NULL OR char_length(storage_location) BETWEEN 1 AND 200),
  reason             text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 2000),
  idempotency_key    text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
  request_sha256     bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
  state              text NOT NULL DEFAULT 'PROPOSED'
                     CHECK (state IN ('PROPOSED','AUTHORIZED','RECORDED','REJECTED','DISPUTED')),
  proposed_at        timestamptz NOT NULL DEFAULT now(),
  authorized_at      timestamptz,
  recorded_by        uuid,
  recorded_at        timestamptz,
  disputed_at        timestamptz,
  dispute_conflict_id uuid,
  correlation_id     text NOT NULL,
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id),
  FOREIGN KEY (tenant_id, requested_by) REFERENCES vt.principal (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES vt.principal (tenant_id, principal_id),
  UNIQUE (tenant_id, action_id),
  UNIQUE (tenant_id, idempotency_key),
  CHECK ((recorded_by IS NULL) = (recorded_at IS NULL)),
  CHECK ((action_kind = 'ESTABLISH') = (predecessor_id IS NULL)),
  CHECK ((action_kind = 'CORRECTION') = (corrects_action_id IS NOT NULL))
);
ALTER TABLE vt.custody_action ADD FOREIGN KEY (tenant_id, predecessor_id) REFERENCES vt.custody_action (tenant_id, action_id);
ALTER TABLE vt.custody_action ADD FOREIGN KEY (tenant_id, corrects_action_id) REFERENCES vt.custody_action (tenant_id, action_id);
-- No two actions are ever recorded against the same predecessor (no duplicate active ownership), and an
-- item has at most one recorded establishment.
CREATE UNIQUE INDEX custody_one_successor ON vt.custody_action (tenant_id, evidence_id,
  COALESCE(predecessor_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE recorded_at IS NOT NULL;
CREATE INDEX custody_action_evidence ON vt.custody_action (tenant_id, evidence_id, proposed_at);

CREATE FUNCTION vt.custody_action_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'custody actions are never deleted' USING ERRCODE = '42501';
  END IF;
  IF (NEW.action_id, NEW.tenant_id, NEW.evidence_id, NEW.evidence_version, NEW.evidence_sha256, NEW.action_kind,
      NEW.predecessor_id, NEW.corrects_action_id, NEW.requested_by, NEW.recipient_id, NEW.storage_location,
      NEW.reason, NEW.idempotency_key, NEW.request_sha256, NEW.proposed_at, NEW.correlation_id)
     IS DISTINCT FROM (OLD.action_id, OLD.tenant_id, OLD.evidence_id, OLD.evidence_version, OLD.evidence_sha256,
      OLD.action_kind, OLD.predecessor_id, OLD.corrects_action_id, OLD.requested_by, OLD.recipient_id,
      OLD.storage_location, OLD.reason, OLD.idempotency_key, OLD.request_sha256, OLD.proposed_at, OLD.correlation_id) THEN
    RAISE EXCEPTION 'custody action evidence is immutable' USING ERRCODE = '42501';
  END IF;
  IF OLD.recorded_at IS NOT NULL AND NEW.recorded_at IS DISTINCT FROM OLD.recorded_at
     OR OLD.recorded_by IS NOT NULL AND NEW.recorded_by IS DISTINCT FROM OLD.recorded_by
     OR OLD.authorized_at IS NOT NULL AND NEW.authorized_at IS DISTINCT FROM OLD.authorized_at THEN
    RAISE EXCEPTION 'recorded custody facts are immutable' USING ERRCODE = '42501';
  END IF;
  -- SM-07 allowed transitions only (DISPUTED -> PROPOSED is a new successor row, never an update).
  IF NOT ((OLD.state, NEW.state) IN (('PROPOSED','AUTHORIZED'), ('PROPOSED','REJECTED'), ('AUTHORIZED','RECORDED'),
          ('AUTHORIZED','DISPUTED'), ('RECORDED','DISPUTED'))) THEN
    RAISE EXCEPTION 'SM-07 transition % -> % is not permitted', OLD.state, NEW.state USING ERRCODE = '23514';
  END IF;
  IF NEW.state = 'RECORDED' AND NEW.recorded_at IS NULL THEN
    RAISE EXCEPTION 'a recorded action needs its recorder and time' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.custody_action_guard() FROM PUBLIC;
CREATE TRIGGER custody_action_guarded BEFORE UPDATE OR DELETE ON vt.custody_action
  FOR EACH ROW EXECUTE FUNCTION vt.custody_action_guard();

-- Head of each item's custody chain: the serialization point for transitions (row lock + revision).
CREATE TABLE vt.custody_chain (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  evidence_id      uuid NOT NULL,
  head_action_id   uuid,
  head_revision    integer NOT NULL DEFAULT 0 CHECK (head_revision >= 0),
  holder_id        uuid,
  storage_location text,
  closed           boolean NOT NULL DEFAULT false,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, evidence_id),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id),
  FOREIGN KEY (tenant_id, head_action_id) REFERENCES vt.custody_action (tenant_id, action_id)
);
CREATE FUNCTION vt.custody_chain_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'custody chains are never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.head_action_id IS NOT NULL OR NEW.head_revision <> 0 OR NEW.closed OR NEW.holder_id IS NOT NULL THEN
      RAISE EXCEPTION 'a custody chain starts empty' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.head_revision <> OLD.head_revision + 1 OR NEW.head_action_id IS NULL OR (OLD.closed AND NOT NEW.closed) THEN
    RAISE EXCEPTION 'custody head must advance by exactly one recorded action' USING ERRCODE = '40001';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM vt.custody_action a WHERE a.action_id = NEW.head_action_id
                 AND a.tenant_id = NEW.tenant_id AND a.evidence_id = NEW.evidence_id AND a.state = 'RECORDED'
                 AND a.predecessor_id IS NOT DISTINCT FROM OLD.head_action_id) THEN
    RAISE EXCEPTION 'new head must be a recorded successor of the previous head' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vt.custody_chain_guard() FROM PUBLIC;
CREATE TRIGGER custody_chain_guarded BEFORE INSERT OR UPDATE OR DELETE ON vt.custody_chain
  FOR EACH ROW EXECUTE FUNCTION vt.custody_chain_guard();

CREATE TABLE vt.custody_approval (
  approval_id      uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  action_id        uuid NOT NULL UNIQUE,
  decision         text NOT NULL CHECK (decision IN ('APPROVED','DENIED')),
  approver_id      uuid NOT NULL,
  reason           text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 2000),
  intent_sha256    bytea NOT NULL CHECK (octet_length(intent_sha256) = 32),
  valid_until      timestamptz,
  decided_at       timestamptz NOT NULL DEFAULT now(),
  correlation_id   text NOT NULL,
  FOREIGN KEY (tenant_id, action_id) REFERENCES vt.custody_action (tenant_id, action_id),
  FOREIGN KEY (tenant_id, approver_id) REFERENCES vt.principal (tenant_id, principal_id)
);
CREATE TRIGGER custody_approval_append_only BEFORE UPDATE OR DELETE ON vt.custody_approval
  FOR EACH ROW EXECUTE FUNCTION vt.append_only_guard();

-- ------------------------------------------------------------------ RLS, grants
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['forensic_examination','forensic_status_event','forensic_assignment','forensic_scope_item',
                           'forensic_run','forensic_observation','forensic_finding','forensic_timeline',
                           'derived_artifact','prov_node','prov_edge','prov_conflict','prov_conflict_review',
                           'custody_action','custody_chain','custody_approval'] LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
    EXECUTE format('GRANT SELECT, INSERT ON vt.%I TO veritrace_app', t);
  END LOOP;
END $$;
GRANT UPDATE (status, revision) ON vt.forensic_examination TO veritrace_app;
GRANT UPDATE (revoked_by, revoked_at) ON vt.forensic_assignment TO veritrace_app;
GRANT UPDATE (state, authorized_at, recorded_by, recorded_at, disputed_at, dispute_conflict_id)
  ON vt.custody_action TO veritrace_app;
GRANT UPDATE (head_action_id, head_revision, holder_id, storage_location, closed, updated_at)
  ON vt.custody_chain TO veritrace_app;
