-- VERITRACE migration 0009. SOC-CTI.01 schema source SHA-256 da60382878a6a2acc9f0ef87152d2e3db6fc9b00f6a0a2c347f7cd6199ce3e84.
-- SOC-CTI.01 canonical persistence REQUIREMENTS (P25-P28). NOT A NUMBERED MIGRATION.
--
-- Ownership: Master Engineering numbers and applies this in the single integrated migration sequence
-- (0001-0005 MEC03/MEC04, 0006 MEC05; F04's optional role-timeout migration and this file follow as 0007+).
-- It is deliberately kept outside product/src/veritrace/migrations so it cannot compete with that sequence.
--
-- Qualified (scripts/soc_cti_schema_qualification.py) on an isolated PostgreSQL 16 cluster on top of
-- (a) 0001-0005 at b70c1af and (b) 0001-0006 at MEC05 ce48938. Conventions follow 0001/0006: FORCE RLS with
-- vt.current_tenant(), runtime role veritrace_app with column-scoped UPDATE grants only, append-only guards.

-- ------------------------------------------------------------------------------- shared guard
CREATE FUNCTION vt.soc_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '42501'; END $$;

-- ------------------------------------------------------------------------------- M13 / P25
CREATE TABLE vt.soc_source_profile (               -- ENT-SOURCE parser profile, immutable per version
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  source_id      text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 256),
  version        text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
  profile        jsonb NOT NULL,
  digest         text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  state          text NOT NULL CHECK (state IN ('ACTIVE','SUPERSEDED','RETIRED')),
  approved_by    uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  revision       integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, source_id, version)
);
CREATE UNIQUE INDEX soc_source_profile_one_active ON vt.soc_source_profile (tenant_id, source_id) WHERE state = 'ACTIVE';

CREATE TABLE vt.soc_event (                        -- ENT-EVENT normalized revision
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  event_id         uuid NOT NULL,                  -- UUIDv5(tenant, source, observation)
  event_revision   integer NOT NULL CHECK (event_revision >= 1),
  observation_id   text NOT NULL,
  source_id        text NOT NULL,
  profile_version  text NOT NULL,
  state            text NOT NULL CHECK (state IN ('CURRENT','SUPERSEDED')),
  parse_state      text NOT NULL CHECK (parse_state IN ('PARSED','PARTIAL','UNSUPPORTED')),
  fields           jsonb NOT NULL,
  parse_issues     jsonb NOT NULL,
  source_time      timestamptz,
  receipt_time     timestamptz NOT NULL,
  effective_time   timestamptz NOT NULL,
  effective_basis  text NOT NULL CHECK (effective_basis IN ('SOURCE','RECEIPT')),
  clock_quality    text NOT NULL CHECK (clock_quality IN ('SYNCHRONIZED','RECEIPT_ONLY','SKEWED','UNKNOWN')),
  attribution      jsonb NOT NULL,
  uncertainty      jsonb NOT NULL,
  raw_digest       text CHECK (raw_digest ~ '^sha256:[0-9a-f]{64}$'),
  evidence_ref     jsonb,                          -- exact MEC03 evidence id + digest when the raw record is vaulted
  stream_id        text,
  sequence         numeric(20,0) CHECK (sequence >= 0),
  digest           text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  superseded_by    integer,
  sequence_observation jsonb,
  created_at       timestamptz NOT NULL DEFAULT now(),
  revision         integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, event_id, event_revision),
  UNIQUE (tenant_id, event_id, profile_version),
  FOREIGN KEY (tenant_id, source_id, profile_version) REFERENCES vt.soc_source_profile (tenant_id, source_id, version)
);
CREATE INDEX soc_event_window ON vt.soc_event (tenant_id, effective_time, event_id) WHERE state = 'CURRENT';
CREATE INDEX soc_event_user ON vt.soc_event (tenant_id, (fields->>'user.name'), effective_time) WHERE state = 'CURRENT';

CREATE TABLE vt.soc_event_conflict (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  conflict_id      uuid NOT NULL,
  event_id         uuid NOT NULL,
  observation_id   text NOT NULL,
  original_digest  text NOT NULL,
  competing_digest text NOT NULL,
  recorded_at      timestamptz NOT NULL DEFAULT now(),
  state            text NOT NULL DEFAULT 'OPEN' CHECK (state IN ('OPEN','UNDER_REVIEW','RESOLVED','REOPENED')),
  revision         integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, conflict_id),
  UNIQUE (tenant_id, event_id, competing_digest),
  CHECK (original_digest <> competing_digest)
);

CREATE TABLE vt.soc_rule (                         -- ENT-RULE, immutable definition per version
  tenant_id           uuid NOT NULL REFERENCES vt.tenant,
  rule_id             text NOT NULL,
  version             integer NOT NULL CHECK (version >= 1),
  definition          jsonb NOT NULL,
  digest              text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  state               text NOT NULL CHECK (state IN ('DRAFT','APPROVED','ACTIVE','DISABLED','SUPERSEDED','QUARANTINED')),
  quarantine_reasons  text[] NOT NULL DEFAULT '{}',
  prepared_by         uuid NOT NULL,
  approved_by         uuid,
  history             jsonb NOT NULL DEFAULT '[]',
  revision            integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, rule_id, version),
  CHECK (approved_by IS NULL OR approved_by <> prepared_by),                       -- separation of duties
  CHECK (state <> 'QUARANTINED' OR cardinality(quarantine_reasons) > 0),
  CHECK (state NOT IN ('APPROVED','ACTIVE','DISABLED','SUPERSEDED') OR approved_by IS NOT NULL)
);
CREATE UNIQUE INDEX soc_rule_one_active ON vt.soc_rule (tenant_id, rule_id) WHERE state = 'ACTIVE';

CREATE TABLE vt.soc_detection (                    -- one evaluation result (not an alert)
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  detection_id    uuid NOT NULL,                   -- UUIDv5 over rule, version and exact inputs (idempotent)
  rule_id         text NOT NULL,
  rule_version    integer NOT NULL CHECK (rule_version >= 0),   -- 0: built-in (Engine H, CTI context)
  rule_digest     text,
  family          text NOT NULL CHECK (family IN ('EVENT_SIGNATURE','BEHAVIOR','EVIDENCE_TRUST','CONTEXT')),
  outcome         text NOT NULL CHECK (outcome IN ('MATCHED','MISSING_FIELDS','INDETERMINATE','NOT_MATCHED')),
  missing_fields  text[] NOT NULL DEFAULT '{}',
  inputs          jsonb NOT NULL,
  group_values    jsonb,
  window_start    timestamptz NOT NULL,
  window_end      timestamptz NOT NULL,
  severity        text NOT NULL CHECK (severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL')),
  severity_basis  text NOT NULL,
  uncertainty     jsonb NOT NULL,
  coverage        jsonb,
  explanation     text NOT NULL,
  evaluated_at    timestamptz NOT NULL,
  evaluator       uuid NOT NULL,
  PRIMARY KEY (tenant_id, detection_id),
  CHECK (window_start <= window_end),
  CHECK (rule_version > 0 OR rule_digest IS NULL)
);
CREATE TRIGGER soc_detection_append_only BEFORE UPDATE OR DELETE ON vt.soc_detection
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_evaluation (                   -- per-event rule outcome summary (reproducibility)
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  event_id        uuid NOT NULL,
  event_revision  integer NOT NULL,
  rules           jsonb NOT NULL,
  evaluated_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, event_id, event_revision),
  FOREIGN KEY (tenant_id, event_id, event_revision) REFERENCES vt.soc_event (tenant_id, event_id, event_revision)
);
CREATE TRIGGER soc_evaluation_append_only BEFORE UPDATE OR DELETE ON vt.soc_evaluation
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

-- ------------------------------------------------------------------------------- M15 / P25
CREATE TABLE vt.soc_incident (                     -- ENT-INCIDENT (SM-09)
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  incident_id    uuid NOT NULL,
  title          text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
  state          text NOT NULL CHECK (state IN ('OPEN','TRIAGE','INVESTIGATING','REVIEW','HOLD','CLOSED','REOPENED')),
  case_revision  integer NOT NULL DEFAULT 1 CHECK (case_revision >= 1),
  owner          uuid NOT NULL,
  assignees      uuid[] NOT NULL DEFAULT '{}',
  submitted_by   uuid,
  hold           jsonb,
  created_at     timestamptz NOT NULL DEFAULT now(),
  revision       integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, incident_id)
);

CREATE TABLE vt.soc_alert (                        -- ENT-ALERT (SM-08)
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  alert_id        uuid NOT NULL,                   -- UUIDv5(dedup_key)
  dedup_key       text NOT NULL CHECK (dedup_key ~ '^sha256:[0-9a-f]{64}$'),
  rule_id         text NOT NULL,
  rule_version    integer NOT NULL,
  family          text NOT NULL,
  state           text NOT NULL CHECK (state IN ('OPEN','TRIAGED','ESCALATED','CLOSED','REOPENED')),
  severity        text NOT NULL CHECK (severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL')),
  severity_basis  text NOT NULL,
  uncertainty     jsonb NOT NULL,
  occurrences     integer NOT NULL CHECK (occurrences >= 1),
  first_seen      timestamptz NOT NULL,
  last_seen       timestamptz NOT NULL,
  triage          jsonb,
  disposition     jsonb,
  incident_id     uuid,
  created_at      timestamptz NOT NULL DEFAULT now(),
  revision        integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, alert_id),
  UNIQUE (tenant_id, dedup_key),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id),
  CHECK (first_seen <= last_seen),
  CHECK (state <> 'ESCALATED' OR incident_id IS NOT NULL),
  CHECK (state <> 'TRIAGED' OR triage IS NOT NULL),
  CHECK (state <> 'CLOSED' OR disposition IS NOT NULL)
);

CREATE TABLE vt.soc_alert_detection (              -- references only; duplicates never create alerts
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  alert_id      uuid NOT NULL,
  detection_id  uuid NOT NULL,
  role          text NOT NULL CHECK (role IN ('ATTACHED','REOPEN_CANDIDATE','REOPEN_GROUND')),
  attached_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, alert_id, detection_id),
  FOREIGN KEY (tenant_id, alert_id) REFERENCES vt.soc_alert (tenant_id, alert_id),
  FOREIGN KEY (tenant_id, detection_id) REFERENCES vt.soc_detection (tenant_id, detection_id)
);
CREATE TRIGGER soc_alert_detection_append_only BEFORE UPDATE OR DELETE ON vt.soc_alert_detection
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_lifecycle_history (            -- SM-08/SM-09/rule/CTI/share transitions, append-only
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  entity         text NOT NULL CHECK (entity IN ('ALERT','INCIDENT','RULE','CTI_OBJECT','CTI_SHARE','GAP','AUDIENCE')),
  entity_key     text NOT NULL,
  seq            integer NOT NULL CHECK (seq >= 1),
  at             timestamptz NOT NULL,
  actor          uuid NOT NULL,
  from_state     text,
  to_state       text NOT NULL,
  reason         text,
  detail         jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, entity, entity_key, seq)
);
CREATE TRIGGER soc_lifecycle_history_append_only BEFORE UPDATE OR DELETE ON vt.soc_lifecycle_history
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_incident_evidence (            -- exact references to MEC03/MEC05 records; no bytes copied
  tenant_id    uuid NOT NULL REFERENCES vt.tenant,
  incident_id  uuid NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('EVIDENCE','EVENT','DETECTION','ALERT','OBSERVATION','GAP','CTI_OBJECT',
                                             'INTELLIGENCE_MATCH','FORENSIC_EXAMINATION','FORENSIC_FINDING',
                                             'CUSTODY_ACTION','PROVENANCE_NODE','REVIEW','EXTERNAL_OBSERVATION')),
  ref_id       text NOT NULL,
  ref_version  text NOT NULL DEFAULT '',
  digest       text CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  owner        text NOT NULL,
  added_by     uuid NOT NULL,
  added_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, incident_id, kind, ref_id, ref_version),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id)
);
CREATE TRIGGER soc_incident_evidence_append_only BEFORE UPDATE OR DELETE ON vt.soc_incident_evidence
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_incident_finding (             -- versioned, attributable findings
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  incident_id    uuid NOT NULL,
  finding_id     uuid NOT NULL,
  version        integer NOT NULL CHECK (version >= 1),
  statement      text NOT NULL CHECK (length(statement) BETWEEN 1 AND 4000),
  basis          text NOT NULL CHECK (basis IN ('OBSERVED','DETERMINISTIC_RESULT','INFERRED','HUMAN_CONCLUSION')),
  evidence       jsonb NOT NULL,
  uncertainty    jsonb NOT NULL,
  author         uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  review_status  text NOT NULL DEFAULT 'UNREVIEWED' CHECK (review_status IN ('UNREVIEWED','REVIEWED')),
  reviewed_by    uuid,
  digest         text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  PRIMARY KEY (tenant_id, incident_id, finding_id, version),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id),
  CHECK (basis = 'HUMAN_CONCLUSION' OR jsonb_array_length(evidence) > 0),
  CHECK (reviewed_by IS NULL OR reviewed_by <> author)
);

CREATE TABLE vt.soc_incident_decision (
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  incident_id    uuid NOT NULL,
  decision_id    uuid NOT NULL,
  case_revision  integer NOT NULL,
  disposition    text NOT NULL CHECK (disposition IN ('CONFIRMED_INCIDENT','NOT_AN_INCIDENT',
                                                      'UNDETERMINED_INSUFFICIENT_EVIDENCE','DUPLICATE_CASE')),
  reason         text NOT NULL,
  decided_by     uuid NOT NULL,
  submitted_by   uuid NOT NULL,
  decided_at     timestamptz NOT NULL DEFAULT now(),
  findings       text[] NOT NULL,
  PRIMARY KEY (tenant_id, incident_id, decision_id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id),
  CHECK (decided_by <> submitted_by)
);
CREATE TRIGGER soc_incident_decision_append_only BEFORE UPDATE OR DELETE ON vt.soc_incident_decision
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_incident_handoff (             -- request only; release belongs to MEC05 custody
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  incident_id    uuid NOT NULL,
  handoff_id     uuid NOT NULL,
  recipient      text NOT NULL,
  purpose        text NOT NULL,
  evidence       jsonb NOT NULL,
  requested_by   uuid NOT NULL,
  requested_at   timestamptz NOT NULL DEFAULT now(),
  state          text NOT NULL CHECK (state IN ('PENDING_CUSTODIAL_APPROVAL','APPROVED_PENDING_CUSTODY_TRANSFER',
                                                'DECLINED')),
  decided_by     uuid,
  decision_reason text,
  revision       integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, incident_id, handoff_id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES vt.soc_incident (tenant_id, incident_id),
  CHECK (decided_by IS NULL OR decided_by <> requested_by)
);

-- ------------------------------------------------------------------------------- M14 / P26 (Engine H state)
CREATE TABLE vt.soc_stream (                       -- ENT-STREAM subset: sequence contract and explicit policies
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  source_id        text NOT NULL,
  stream_id        text NOT NULL,
  profile_version  text NOT NULL,
  semantics        text NOT NULL CHECK (semantics IN ('CONTIGUOUS','UNSEQUENCED')),
  heartbeat        jsonb,                          -- {interval, slack, clock_uncertainty} ms; NULL = no contract
  grace_policy     jsonb NOT NULL,                 -- PD-08: explicit input, never defaulted
  clock_qualified  boolean NOT NULL,
  revision         integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, source_id, stream_id)
);

CREATE TABLE vt.soc_epoch (                        -- ENT-EPOCH: immutable; reuse with other context refused
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  source_id       text NOT NULL,
  stream_id       text NOT NULL,
  epoch_id        text NOT NULL,
  authenticated   boolean NOT NULL,
  start_sequence  numeric(20,0),
  basis_ref       text,
  registered_by   uuid NOT NULL,
  registered_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id, stream_id, epoch_id),
  FOREIGN KEY (tenant_id, source_id, stream_id) REFERENCES vt.soc_stream (tenant_id, source_id, stream_id),
  CHECK (NOT authenticated OR basis_ref IS NOT NULL)
);
CREATE TRIGGER soc_epoch_append_only BEFORE UPDATE OR DELETE ON vt.soc_epoch
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_observation (                  -- ENT-OBSERVATION as classified by Engine H
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  source_id       text NOT NULL,
  stream_id       text NOT NULL,
  epoch_id        text NOT NULL,
  observation_id  text NOT NULL,
  sequence        numeric(20,0),
  evidence_id     text NOT NULL,
  digest          bytea NOT NULL CHECK (octet_length(digest) = 32),
  receipt_ms      bigint NOT NULL,
  arrival         text NOT NULL,
  classification  text NOT NULL CHECK (classification IN ('IN_ORDER','GAP_OPENED','REORDERED','DELAYED','UNSEQUENCED',
                                                          'DUPLICATED','CONFLICT','REJECTED','UNAVAILABLE')),
  PRIMARY KEY (tenant_id, source_id, stream_id, epoch_id, observation_id)
);
CREATE TRIGGER soc_observation_append_only BEFORE UPDATE OR DELETE ON vt.soc_observation
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_gap (                          -- ENT-GAP (SM-06), sparse interval records
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  gap_id          text NOT NULL,
  source_id       text NOT NULL,
  stream_id       text NOT NULL,
  epoch_id        text NOT NULL,
  lo              numeric(20,0) NOT NULL,
  hi              numeric(20,0) NOT NULL,
  state           text NOT NULL CHECK (state IN ('PENDING','DELAYED_RESOLVED','UNKNOWN','CONFIRMED_OBSERVABLE',
                                                 'REOPENED','CLOSED_SCOPE')),
  coarse          boolean NOT NULL DEFAULT false,
  unknown_cause   text,
  premature_confirmation boolean NOT NULL DEFAULT false,
  basis_time_ms   bigint NOT NULL,
  revealed_by     text NOT NULL,
  parent_gap_id   text,
  revision        integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, gap_id),
  FOREIGN KEY (tenant_id, source_id, stream_id, epoch_id)
    REFERENCES vt.soc_epoch (tenant_id, source_id, stream_id, epoch_id),
  CHECK (lo <= hi)
);
CREATE INDEX soc_gap_open ON vt.soc_gap (tenant_id, source_id, stream_id, epoch_id, lo)
  WHERE state IN ('PENDING','UNKNOWN','CONFIRMED_OBSERVABLE','REOPENED');

CREATE TABLE vt.soc_heartbeat (
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  source_id      text NOT NULL,
  stream_id      text NOT NULL,
  heartbeat_id   text NOT NULL,
  epoch_id       text NOT NULL,
  receipt_ms     bigint NOT NULL,
  outcome        text NOT NULL CHECK (outcome IN ('ACCEPTED','DUPLICATE','IGNORED_UNAUTHENTICATED','EPOCH_MISMATCH',
                                                  'TIME_REGRESSION')),
  PRIMARY KEY (tenant_id, source_id, stream_id, heartbeat_id)
);
CREATE TRIGGER soc_heartbeat_append_only BEFORE UPDATE OR DELETE ON vt.soc_heartbeat
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

-- ------------------------------------------------------------------------------- M16 / P27
CREATE TABLE vt.cti_collection (
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  collection_id   text NOT NULL,
  name            text NOT NULL,
  classification  text NOT NULL CHECK (classification IN ('TLP:RED','TLP:AMBER+STRICT','TLP:AMBER','TLP:GREEN','TLP:CLEAR')),
  created_by      uuid NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, collection_id)
);

CREATE TABLE vt.cti_source (
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  source_id     text NOT NULL,
  name          text NOT NULL,
  reliability   text NOT NULL CHECK (reliability IN ('A','B','C','D','E','F','UNKNOWN')),
  basis         text NOT NULL,
  decided_by    uuid NOT NULL,
  revision      integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, source_id)
);

CREATE TABLE vt.cti_object (                       -- ENT-CTI (SM-10): tenant + collection + STIX id + version
  tenant_id            uuid NOT NULL REFERENCES vt.tenant,
  collection_id        text NOT NULL,
  stix_id              text NOT NULL CHECK (stix_id ~ '^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
  stix_type            text NOT NULL CHECK (split_part(stix_id, '--', 1) = stix_type),
  version              text NOT NULL,
  digest               text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),   -- RFC 8785 of the object
  object               jsonb NOT NULL,
  state                text NOT NULL CHECK (state IN ('ACCEPTED','ACTIVE','STALE','SUPERSEDED','REVOKED')),
  assertion_kind       text NOT NULL CHECK (assertion_kind IN ('OBSERVED_INDICATOR','REPORTED_INDICATOR',
                                             'REPORTED_RELATIONSHIP','INFERRED_RELATIONSHIP','REPORTED_CONTEXT')),
  source_id            text NOT NULL,
  producer             text,
  producer_confidence  smallint CHECK (producer_confidence BETWEEN 0 AND 100),
  disposition_claim    text NOT NULL CHECK (disposition_claim IN ('MALICIOUS_CLAIMED','BENIGN_CLAIMED',
                                                                  'CONFLICTING_CLAIMS','UNSPECIFIED')),
  valid_from           timestamptz,
  valid_until          timestamptz,
  revoked_in_source    boolean NOT NULL DEFAULT false,
  matchable            boolean NOT NULL,
  predecessor          text,
  received_by          uuid NOT NULL,
  activated_by         uuid,
  policy_ref           text,
  received_at          timestamptz NOT NULL DEFAULT now(),
  revision             integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, collection_id, stix_id, version),
  FOREIGN KEY (tenant_id, collection_id) REFERENCES vt.cti_collection (tenant_id, collection_id),
  CHECK (valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from),
  CHECK (activated_by IS NULL OR activated_by <> received_by),
  CHECK (state = 'ACCEPTED' OR activated_by IS NOT NULL)
);
CREATE UNIQUE INDEX cti_object_one_active ON vt.cti_object (tenant_id, collection_id, stix_id) WHERE state = 'ACTIVE';

CREATE TABLE vt.cti_observable (                   -- tenant-partitioned matching index
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  collection_id  text NOT NULL,
  stix_id        text NOT NULL,
  version        text NOT NULL,
  obs_type       text NOT NULL CHECK (obs_type IN ('domain-name','ipv4-addr','ipv6-addr','url','email-addr',
                                                   'file:SHA-256','file:SHA-1','file:MD5')),
  value          text NOT NULL,
  sco_id         text NOT NULL,
  conjunctive    boolean NOT NULL,
  validation     jsonb NOT NULL,
  PRIMARY KEY (tenant_id, collection_id, stix_id, version, obs_type, value),
  FOREIGN KEY (tenant_id, collection_id, stix_id, version)
    REFERENCES vt.cti_object (tenant_id, collection_id, stix_id, version)
);
CREATE INDEX cti_observable_lookup ON vt.cti_observable (tenant_id, obs_type, value);
CREATE TRIGGER cti_observable_append_only BEFORE UPDATE OR DELETE ON vt.cti_observable
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.cti_quarantine (                   -- isolated invalid or conflicting versions
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  quarantine_id    uuid NOT NULL,
  collection_id    text NOT NULL,
  stix_id          text,
  version          text,
  digest           text,
  reasons          text[] NOT NULL CHECK (cardinality(reasons) > 0),
  envelope_digest  text NOT NULL,
  competing_object jsonb,
  conflicts_with   text,                           -- original object key when same version/different digest
  received_by      uuid NOT NULL,
  received_at      timestamptz NOT NULL DEFAULT now(),
  state            text NOT NULL DEFAULT 'QUARANTINED' CHECK (state IN ('QUARANTINED','REASSESSED')),
  PRIMARY KEY (tenant_id, quarantine_id)
);

CREATE TABLE vt.cti_assessment (                   -- CAP-16-02 factors; no aggregate score column exists
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  assessment_id   text NOT NULL,
  collection_id   text NOT NULL,
  stix_id         text NOT NULL,
  version         text NOT NULL,
  assessment_version integer NOT NULL,
  object_digest   text NOT NULL,
  factors         jsonb NOT NULL,
  assessed_by     uuid NOT NULL,
  assessed_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, assessment_id),
  UNIQUE (tenant_id, collection_id, stix_id, version, assessment_version),
  FOREIGN KEY (tenant_id, collection_id, stix_id, version)
    REFERENCES vt.cti_object (tenant_id, collection_id, stix_id, version)
);
CREATE TRIGGER cti_assessment_append_only BEFORE UPDATE OR DELETE ON vt.cti_assessment
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

CREATE TABLE vt.soc_intel_match (                  -- distinct entity: not a detection, alert or incident
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  match_id         uuid NOT NULL,
  event_id         uuid NOT NULL,
  event_revision   integer NOT NULL,
  event_field      text NOT NULL,
  collection_id    text NOT NULL,
  stix_id          text NOT NULL,
  version          text NOT NULL,
  obs_type         text NOT NULL,
  value_digest     text NOT NULL,
  classification   text NOT NULL CHECK (classification IN ('RELEVANT_ACTIVE','PARTIAL_PATTERN_TERM',
                                        'OUT_OF_VALIDITY_WINDOW','STALE_AT_EVALUATION','REVOKED_EXCLUDED')),
  event_time       timestamptz NOT NULL,
  uncertainty      jsonb NOT NULL,
  evaluated_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, match_id),
  FOREIGN KEY (tenant_id, event_id, event_revision) REFERENCES vt.soc_event (tenant_id, event_id, event_revision),
  FOREIGN KEY (tenant_id, collection_id, stix_id, version)
    REFERENCES vt.cti_object (tenant_id, collection_id, stix_id, version)
);
CREATE TRIGGER soc_intel_match_append_only BEFORE UPDATE OR DELETE ON vt.soc_intel_match
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

-- ------------------------------------------------------------------------------- M17 / P28
CREATE TABLE vt.cti_audience_grant (               -- CAP-17-03, versioned and revocable
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  grant_id       uuid NOT NULL,
  collection_id  text NOT NULL,
  audience_id    text NOT NULL,
  state          text NOT NULL CHECK (state IN ('PENDING','ACTIVE','DECLINED','REVOKED')),
  requested_by   uuid NOT NULL,
  decided_by     uuid,
  revision       integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, grant_id),
  FOREIGN KEY (tenant_id, collection_id) REFERENCES vt.cti_collection (tenant_id, collection_id),
  CHECK (state = 'PENDING' OR decided_by IS NOT NULL),
  CHECK (state <> 'ACTIVE' OR decided_by <> requested_by)
);

CREATE TABLE vt.cti_share (                        -- ENT-CTI_SHARE (SM-11) submission INTENT
  tenant_id          uuid NOT NULL REFERENCES vt.tenant,
  intent_id          uuid NOT NULL,
  target_collection  text NOT NULL,
  upstream_kind      text NOT NULL CHECK (upstream_kind IN ('GENUINE_LAB','RECORDED_GENUINE_REPLAY','TEST_DOUBLE')),
  upstream_commit    text NOT NULL,
  audience           text[] NOT NULL CHECK (cardinality(audience) >= 1),
  envelope           bytea,                       -- frozen RFC 8785 envelope; immutable (no UPDATE grant)
  envelope_digest    text CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
  state              text NOT NULL CHECK (state IN ('PREPARED','QUEUED','STATUS_PENDING','MANIFEST_PENDING','PARTIAL',
                                                    'VERIFIED','REJECTED','BLOCKED','AMBIGUOUS')),
  reason             text,
  requested_by       uuid NOT NULL,
  approved_by        uuid,
  external_writes    integer NOT NULL DEFAULT 0,
  created_at         timestamptz NOT NULL DEFAULT now(),
  revision           integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, intent_id),
  CHECK (approved_by IS NULL OR approved_by <> requested_by),
  CHECK ((envelope IS NULL) = (envelope_digest IS NULL)),
  -- SOC-CTI.01 boundary: no genuine write admission exists. Master Engineering lifts this only with a recorded
  -- authorization and the M12 writer integration (separate migration, separate review).
  CHECK (external_writes = 0 AND state NOT IN ('QUEUED','STATUS_PENDING','MANIFEST_PENDING','PARTIAL','VERIFIED'))
);

CREATE TABLE vt.cti_share_item (
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  intent_id      uuid NOT NULL,
  stix_id        text NOT NULL,
  version        text NOT NULL,
  collection_id  text NOT NULL,
  object_digest  text NOT NULL,
  local_class    text NOT NULL CHECK (local_class IN ('ADMISSIBLE','DUPLICATE','CONFLICT','OLDER_VERSION','BLOCKED')),
  state          text NOT NULL CHECK (state IN ('PREPARED','BLOCKED','STATUS_PENDING','MANIFEST_PENDING','VERIFIED',
                                                'REJECTED','AMBIGUOUS')),
  reason         text,
  PRIMARY KEY (tenant_id, intent_id, stix_id, version),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES vt.cti_share (tenant_id, intent_id),
  FOREIGN KEY (tenant_id, collection_id, stix_id, version)
    REFERENCES vt.cti_object (tenant_id, collection_id, stix_id, version)
);
CREATE UNIQUE INDEX cti_share_item_one_admissible ON vt.cti_share_item (tenant_id, stix_id, version, object_digest)
  WHERE local_class = 'ADMISSIBLE';

CREATE TABLE vt.bcbcti_status_observation (        -- read-only observations (ENT-EXT_ATTEMPT read records)
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  tracking_id     uuid NOT NULL,
  seq             integer NOT NULL CHECK (seq >= 1),
  status_id       text NOT NULL,
  upstream_kind   text NOT NULL CHECK (upstream_kind IN ('GENUINE_LAB','RECORDED_GENUINE_REPLAY','TEST_DOUBLE')),
  http_status     integer,
  response_sha256 text NOT NULL CHECK (response_sha256 ~ '^[0-9a-f]{64}$'),
  aggregate       text NOT NULL,
  items           jsonb NOT NULL,
  observed_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, tracking_id, seq)
);
CREATE TRIGGER bcbcti_status_observation_append_only BEFORE UPDATE OR DELETE ON vt.bcbcti_status_observation
  FOR EACH ROW EXECUTE FUNCTION vt.soc_append_only();

-- ------------------------------------------------------------------------------- ENT-WORK kinds (SM-14)
-- Extends the 0001 CHECK; none of the added kinds performs an external write.
ALTER TABLE vt.work DROP CONSTRAINT work_kind_check;
ALTER TABLE vt.work ADD CONSTRAINT work_kind_check CHECK (kind IN (
  'SEAL_EVIDENCE','SEAL_BATCH','REGISTRY_COMMIT','REGISTRY_RECONCILE',
  'SOC_DETECT_EVALUATE','SOC_GAP_EVALUATE','CTI_CORRELATE','CTI_STALENESS_SWEEP',
  'BCBCTI_STATUS_POLL','BCBCTI_MANIFEST_READ','INCIDENT_HANDOFF_REQUEST'));
-- vt.work.subject_id is uuid; SOC subjects that are not UUIDs (event revision keys, CTI keys) are mapped to
-- UUIDv5(subject) by the outbox writer and the original key is kept in the domain row.

-- ------------------------------------------------------------------------------- RLS and grants
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['soc_source_profile','soc_event','soc_event_conflict','soc_rule','soc_detection',
    'soc_evaluation','soc_incident','soc_alert','soc_alert_detection','soc_lifecycle_history','soc_incident_evidence',
    'soc_incident_finding','soc_incident_decision','soc_incident_handoff','soc_stream','soc_epoch','soc_observation',
    'soc_gap','soc_heartbeat','cti_collection','cti_source','cti_object','cti_observable','cti_quarantine',
    'cti_assessment','soc_intel_match','cti_audience_grant','cti_share','cti_share_item','bcbcti_status_observation']
  LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
    EXECUTE format('GRANT SELECT, INSERT ON vt.%I TO veritrace_app', t);
  END LOOP;
END $$;

-- Column-scoped mutability: every column not listed is immutable for the runtime role.
GRANT UPDATE (state, revision) ON vt.soc_source_profile TO veritrace_app;
GRANT UPDATE (state, superseded_by, revision) ON vt.soc_event TO veritrace_app;
GRANT UPDATE (state, revision) ON vt.soc_event_conflict TO veritrace_app;
GRANT UPDATE (state, approved_by, history, revision) ON vt.soc_rule TO veritrace_app;
GRANT UPDATE (state, severity, severity_basis, uncertainty, occurrences, first_seen, last_seen, triage, disposition,
              incident_id, revision) ON vt.soc_alert TO veritrace_app;
GRANT UPDATE (state, case_revision, assignees, submitted_by, hold, revision) ON vt.soc_incident TO veritrace_app;
GRANT UPDATE (review_status, reviewed_by) ON vt.soc_incident_finding TO veritrace_app;
GRANT UPDATE (state, decided_by, decision_reason, revision) ON vt.soc_incident_handoff TO veritrace_app;
GRANT UPDATE (clock_qualified, heartbeat, grace_policy, revision) ON vt.soc_stream TO veritrace_app;
GRANT UPDATE (state, unknown_cause, premature_confirmation, basis_time_ms, revision) ON vt.soc_gap TO veritrace_app;
GRANT UPDATE (reliability, basis, decided_by, revision) ON vt.cti_source TO veritrace_app;
GRANT UPDATE (state, activated_by, policy_ref, revision) ON vt.cti_object TO veritrace_app;
GRANT UPDATE (state) ON vt.cti_quarantine TO veritrace_app;
GRANT UPDATE (state, decided_by, revision) ON vt.cti_audience_grant TO veritrace_app;
GRANT UPDATE (state, reason, approved_by, revision) ON vt.cti_share TO veritrace_app;
GRANT UPDATE (state, reason) ON vt.cti_share_item TO veritrace_app;
REVOKE ALL ON FUNCTION vt.soc_append_only() FROM PUBLIC;
