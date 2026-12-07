-- VERITRACE migration 0001: first end-to-end workflow entity subset.
-- Canonical source: docs/product/DOMAIN_ENTITY_CATALOG.json (52 entities). This migration
-- implements 19 of them; the remaining 33 are listed as deferred in product/docs/ENTITY_COVERAGE.md.
-- Runs as veritrace_owner. Roles veritrace_app and veritrace_definer are created by the
-- cluster bootstrap (scripts/lab-postgres.sh), never by migrations.

CREATE SCHEMA vt AUTHORIZATION veritrace_owner;
REVOKE ALL ON SCHEMA vt FROM PUBLIC;
GRANT USAGE ON SCHEMA vt TO veritrace_app, veritrace_definer;

-- Fail-closed tenant context: unset or empty yields NULL, which matches no row.
CREATE FUNCTION vt.current_tenant() RETURNS uuid
LANGUAGE sql STABLE PARALLEL SAFE
AS $$ SELECT NULLIF(current_setting('veritrace.tenant_id', true), '')::uuid $$;

-- ENT-ORG -------------------------------------------------------------------------
CREATE TABLE vt.tenant (
  tenant_id     uuid PRIMARY KEY,
  slug          text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  display_name  text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  state         text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('PROPOSED','ACTIVE','SUSPENDED','ARCHIVED')),
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- ENT-PRINCIPAL --------------------------------------------------------------------
CREATE TABLE vt.principal (
  principal_id   uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  username       text NOT NULL CHECK (username ~ '^[a-z0-9._-]{2,64}$'),
  display_name   text NOT NULL,
  password_hash  text NOT NULL,
  state          text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ENROLLED','ACTIVE','SUSPENDED','REVOKED')),
  kind           text NOT NULL DEFAULT 'HUMAN' CHECK (kind IN ('HUMAN','SERVICE')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, username),
  UNIQUE (tenant_id, principal_id)
);

-- ENT-MEMBERSHIP -------------------------------------------------------------------
CREATE TABLE vt.membership (
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  principal_id  uuid NOT NULL,
  roles         text[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 16),
  state         text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE','SUSPENDED','REVOKED')),
  version       integer NOT NULL DEFAULT 1,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, principal_id),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES vt.principal (tenant_id, principal_id)
);

-- ENT-SESSION ----------------------------------------------------------------------
CREATE TABLE vt.session (
  session_id     uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  principal_id   uuid NOT NULL,
  token_sha256   bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
  purpose        text NOT NULL DEFAULT 'INTERACTIVE',
  issued_at      timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz,
  revoked_reason text,
  last_seen_at   timestamptz,
  FOREIGN KEY (tenant_id, principal_id) REFERENCES vt.principal (tenant_id, principal_id)
);

-- ENT-KEYREF (laboratory signing keys; platform-scoped public material) -------------
CREATE TABLE vt.keyref (
  key_id      text PRIMARY KEY,
  algorithm   text NOT NULL CHECK (algorithm = 'Ed25519'),
  public_key  bytea NOT NULL CHECK (octet_length(public_key) = 32),
  purpose     text NOT NULL CHECK (purpose IN ('MANIFEST','CHECKPOINT','PACKAGE')),
  policy      text NOT NULL CHECK (policy = 'LAB_ONLY_NOT_PD04'),
  state       text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE','RETIRED','REVOKED')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (public_key, purpose)
);

-- ENT-INTAKE -----------------------------------------------------------------------
CREATE TABLE vt.intake (
  intake_id     uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES vt.tenant,
  source_id     text NOT NULL CHECK (source_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  replay_key    text NOT NULL CHECK (replay_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  principal_id  uuid NOT NULL,
  state         text NOT NULL CHECK (state IN ('RECEIVED','STAGED','DURABLE','SEALED','PUBLISHED','REJECTED','QUARANTINED')),
  raw_sha256    bytea CHECK (raw_sha256 IS NULL OR octet_length(raw_sha256) = 32),
  size_bytes    bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
  reason        text,
  evidence_id   uuid,
  received_at   timestamptz NOT NULL DEFAULT now()
);
-- One accepted digest per replay identity; rejected/quarantined attempts are retained separately.
CREATE UNIQUE INDEX intake_replay_accepted ON vt.intake (tenant_id, source_id, replay_key)
  WHERE state NOT IN ('REJECTED','QUARANTINED');

-- ENT-EVIDENCE (+ ENT-VAULT locator as storage_ref) -------------------------------
CREATE TABLE vt.evidence (
  evidence_id      uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  version          integer NOT NULL DEFAULT 1 CHECK (version = 1),
  intake_id        uuid NOT NULL UNIQUE REFERENCES vt.intake,
  source_id        text NOT NULL,
  stream_id        text NOT NULL DEFAULT 'default',
  epoch            integer NOT NULL DEFAULT 1,
  media_type       text NOT NULL CHECK (length(media_type) <= 127),
  original_name    text CHECK (original_name IS NULL OR length(original_name) <= 255),
  raw_sha256       bytea NOT NULL CHECK (octet_length(raw_sha256) = 32),
  size_bytes       bigint NOT NULL CHECK (size_bytes >= 0),
  storage_ref      text NOT NULL,
  acquired_at      timestamptz,
  received_at      timestamptz NOT NULL,
  created_by       uuid NOT NULL,
  state            text NOT NULL CHECK (state IN ('DURABLE','SEALED','PUBLISHED')),
  sealed_at        timestamptz,
  published_at     timestamptz,
  UNIQUE (tenant_id, evidence_id)
);
CREATE INDEX evidence_tenant_received ON vt.evidence (tenant_id, received_at DESC);

-- ENT-MANIFEST ---------------------------------------------------------------------
CREATE TABLE vt.manifest (
  manifest_id      uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  evidence_id      uuid NOT NULL UNIQUE,
  schema_id        text NOT NULL,
  manifest_jcs     bytea NOT NULL,
  manifest_sha256  bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
  signature        bytea NOT NULL CHECK (octet_length(signature) = 64),
  key_id           text NOT NULL REFERENCES vt.keyref,
  signed_at        timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id)
);

-- ENT-CHAIN_ENTRY (epoch hash chain + signed laboratory checkpoint) ---------------
CREATE TABLE vt.chain_entry (
  tenant_id         uuid NOT NULL REFERENCES vt.tenant,
  stream_id         text NOT NULL,
  epoch             integer NOT NULL,
  position          bigint NOT NULL CHECK (position >= 1),
  manifest_id       uuid NOT NULL UNIQUE REFERENCES vt.manifest,
  prev_head         bytea NOT NULL CHECK (octet_length(prev_head) = 32),
  manifest_sha256   bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
  head              bytea NOT NULL CHECK (octet_length(head) = 32),
  checkpoint_jcs    bytea NOT NULL,
  checkpoint_sig    bytea NOT NULL CHECK (octet_length(checkpoint_sig) = 64),
  key_id            text NOT NULL REFERENCES vt.keyref,
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, stream_id, epoch, position)
);

-- ENT-BATCH ------------------------------------------------------------------------
CREATE TABLE vt.batch (
  batch_id     uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES vt.tenant,
  state        text NOT NULL CHECK (state IN ('OPEN','SEALED','HELD','QUEUED','BLOCKED','ANCHORED','REJECTED')),
  tree_alg     text NOT NULL DEFAULT 'RFC9162-SHA256/veritrace-leaf-v1',
  size         integer CHECK (size IS NULL OR size >= 1),
  root         bytea CHECK (root IS NULL OR octet_length(root) = 32),
  sealed_at    timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, batch_id)
);
CREATE TABLE vt.batch_member (
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  batch_id         uuid NOT NULL,
  leaf_index       integer NOT NULL CHECK (leaf_index >= 0),
  manifest_id      uuid NOT NULL UNIQUE REFERENCES vt.manifest,
  manifest_sha256  bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
  PRIMARY KEY (batch_id, leaf_index),
  FOREIGN KEY (tenant_id, batch_id) REFERENCES vt.batch (tenant_id, batch_id)
);

-- ENT-REG_INTENT (SM-04) -----------------------------------------------------------
CREATE TABLE vt.reg_intent (
  intent_id        uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES vt.tenant,
  subject_type     text NOT NULL CHECK (subject_type IN ('EVIDENCE_MANIFEST','MERKLE_BATCH')),
  subject_id       uuid NOT NULL,
  operation        text NOT NULL CHECK (operation = 'CREATE'),
  profile          text NOT NULL,
  payload          bytea NOT NULL,
  payload_sha256   bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
  writer_scope     text NOT NULL,
  state            text NOT NULL CHECK (state IN ('QUEUED','LEASED','SUBMITTED','BLOCKED','VERIFIED','REJECTED',
                                                  'INVALID','AMBIGUOUS','MANUAL_REVIEW')),
  reason           text,
  tar_id           text,
  registry_version integer,
  requested_by     uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, subject_type, subject_id, operation),
  UNIQUE (tenant_id, intent_id)
);

-- ENT-EXT_ATTEMPT (dispatch + SM-05 reconciliation observations) -------------------
CREATE TABLE vt.ext_attempt (
  attempt_id      uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  intent_id       uuid NOT NULL,
  attempt_no      integer NOT NULL CHECK (attempt_no >= 1),
  kind            text NOT NULL CHECK (kind IN ('DISPATCH','OBSERVE','RECONCILE')),
  state           text NOT NULL CHECK (state IN ('DISPATCHING','RESPONDED','NOT_SENT','UNCERTAIN',
                                                 'OPEN','OBSERVING','INDETERMINATE','MANUAL_REVIEW',
                                                 'RESOLVED_NO_EFFECT','RESOLVED_MATCHED_EFFECT','RESOLVED_INVALID_EFFECT')),
  http_status     integer,
  response_body   bytea,
  error           text,
  observations    jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at      timestamptz NOT NULL DEFAULT now(),
  completed_at    timestamptz,
  UNIQUE (intent_id, attempt_no),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES vt.reg_intent (tenant_id, intent_id)
);

-- ENT-EXT_BIND ---------------------------------------------------------------------
CREATE TABLE vt.ext_bind (
  bind_id           uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES vt.tenant,
  intent_id         uuid NOT NULL,
  tar_id            text NOT NULL,
  registry_version  integer NOT NULL,
  receipt_id        text,
  registry_checksum text,
  chain_id          bigint NOT NULL,
  contract_address  text NOT NULL,
  chain_index       integer,
  block_number      bigint,
  block_hash        text,
  code_sha256       text,
  status            text NOT NULL CHECK (status IN ('OBSERVED','VERIFIED','DISPUTED')),
  classification    jsonb NOT NULL,
  observed_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (chain_id, contract_address, registry_version, intent_id),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES vt.reg_intent (tenant_id, intent_id)
);

-- ENT-PACKAGE (SM-13) --------------------------------------------------------------
CREATE TABLE vt.package (
  package_id      uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES vt.tenant,
  evidence_id     uuid NOT NULL,
  state           text NOT NULL CHECK (state IN ('DRAFT','APPROVAL_PENDING','APPROVED','RELEASED','RECEIPT_RECORDED',
                                                 'EXPIRED','REVOKED','SUPERSEDED','WITHHELD')),
  package_sha256  bytea NOT NULL CHECK (octet_length(package_sha256) = 32),
  size_bytes      bigint NOT NULL,
  storage_ref     text NOT NULL,
  includes_registry boolean NOT NULL,
  includes_merkle   boolean NOT NULL,
  requested_by    uuid NOT NULL,
  approved_by     uuid,
  approved_at     timestamptz,
  released_at     timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (approved_by IS NULL OR approved_by <> requested_by),
  UNIQUE (tenant_id, package_id),
  FOREIGN KEY (tenant_id, evidence_id) REFERENCES vt.evidence (tenant_id, evidence_id)
);

-- ENT-VERIFY (SM-02; producer-hosted runs are labelled as such) --------------------
CREATE TABLE vt.verify_run (
  run_id         uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  package_id     uuid NOT NULL,
  host_kind      text NOT NULL CHECK (host_kind IN ('PRODUCER_HOSTED_DIAGNOSTIC','EXTERNAL_REPORT')),
  state          text NOT NULL CHECK (state IN ('CREATED','LOCAL_CHECKED','EXTERNAL_PENDING','COMPLETED','FAILED','ABORTED')),
  disposition    text CHECK (disposition IN ('VERIFIED','FAILED','INCONCLUSIVE')),
  exit_code      integer,
  report         jsonb,
  requested_by   uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  completed_at   timestamptz,
  FOREIGN KEY (tenant_id, package_id) REFERENCES vt.package (tenant_id, package_id)
);

-- ENT-AUDIT (append-only, per-tenant hash chained) ---------------------------------
CREATE TABLE vt.audit (
  audit_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id      uuid REFERENCES vt.tenant,
  seq            bigint NOT NULL,
  occurred_at    timestamptz NOT NULL DEFAULT now(),
  principal_id   uuid,
  action         text NOT NULL,
  resource_type  text,
  resource_id    text,
  outcome        text NOT NULL CHECK (outcome IN ('SUCCESS','DENIED','FAILED','NOT_FOUND','CONFLICT','PENDING')),
  correlation_id text NOT NULL,
  detail         jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash      bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  entry_hash     bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
  UNIQUE (tenant_id, seq)
);
CREATE FUNCTION vt.audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit records are append-only' USING ERRCODE = '42501'; END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON vt.audit FOR EACH ROW EXECUTE FUNCTION vt.audit_immutable();

-- ENT-WORK (SM-14 transactional outbox) ----------------------------------------------
CREATE TABLE vt.work (
  work_id        uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES vt.tenant,
  kind           text NOT NULL CHECK (kind IN ('SEAL_EVIDENCE','SEAL_BATCH','REGISTRY_COMMIT','REGISTRY_RECONCILE')),
  subject_id     uuid NOT NULL,
  state          text NOT NULL CHECK (state IN ('QUEUED','LEASED','RUNNING','RETRY_WAIT','RECONCILE','HOLD',
                                                'COMPLETED','FAILED','CANCELLED')),
  attempts       integer NOT NULL DEFAULT 0,
  fence          bigint NOT NULL DEFAULT 0,
  lease_owner    text,
  lease_expires  timestamptz,
  not_before     timestamptz NOT NULL DEFAULT now(),
  last_error     text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kind, subject_id)
);
CREATE INDEX work_due ON vt.work (not_before) WHERE state IN ('QUEUED','RETRY_WAIT','LEASED','RUNNING');

-- Row-level security ----------------------------------------------------------------
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['principal','membership','session','intake','evidence','manifest','chain_entry',
                           'batch','batch_member','reg_intent','ext_attempt','ext_bind','package','verify_run','work']
  LOOP
    EXECUTE format('ALTER TABLE vt.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE vt.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON vt.%I USING (tenant_id = vt.current_tenant()) '
                   'WITH CHECK (tenant_id = vt.current_tenant())', t);
  END LOOP;
END $$;

ALTER TABLE vt.tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON vt.tenant USING (tenant_id = vt.current_tenant());

ALTER TABLE vt.audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.audit FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_read ON vt.audit FOR SELECT USING (tenant_id = vt.current_tenant());
CREATE POLICY audit_append ON vt.audit FOR INSERT
  WITH CHECK (tenant_id = vt.current_tenant() OR (tenant_id IS NULL AND vt.current_tenant() IS NULL));

ALTER TABLE vt.keyref ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.keyref FORCE ROW LEVEL SECURITY;
CREATE POLICY keyref_public_read ON vt.keyref FOR SELECT USING (true);
-- Key registration is a platform administration action performed by the owner role only.
CREATE POLICY keyref_owner_register ON vt.keyref FOR INSERT TO veritrace_owner WITH CHECK (true);

-- Runtime privileges (least privilege; immutable columns are simply not updatable) -----
GRANT SELECT ON vt.tenant, vt.principal, vt.membership, vt.keyref TO veritrace_app;
GRANT SELECT, INSERT ON vt.session, vt.intake, vt.evidence, vt.manifest, vt.chain_entry, vt.batch, vt.batch_member,
                       vt.reg_intent, vt.ext_attempt, vt.ext_bind, vt.package, vt.verify_run, vt.work TO veritrace_app;
GRANT SELECT, INSERT ON vt.audit TO veritrace_app;
GRANT UPDATE (revoked_at, revoked_reason, last_seen_at) ON vt.session TO veritrace_app;
GRANT UPDATE (state, reason, evidence_id) ON vt.intake TO veritrace_app;
GRANT UPDATE (state, sealed_at, published_at) ON vt.evidence TO veritrace_app;
GRANT UPDATE (state, size, root, sealed_at) ON vt.batch TO veritrace_app;
GRANT UPDATE (state, reason, tar_id, registry_version, updated_at) ON vt.reg_intent TO veritrace_app;
GRANT UPDATE (state, http_status, response_body, error, observations, completed_at) ON vt.ext_attempt TO veritrace_app;
GRANT UPDATE (status, classification, chain_index, block_number, block_hash, code_sha256, observed_at) ON vt.ext_bind TO veritrace_app;
GRANT UPDATE (state, approved_by, approved_at, released_at) ON vt.package TO veritrace_app;
GRANT UPDATE (state, disposition, exit_code, report, completed_at) ON vt.verify_run TO veritrace_app;
GRANT UPDATE (state, attempts, fence, lease_owner, lease_expires, not_before, last_error, updated_at) ON vt.work TO veritrace_app;

-- SECURITY DEFINER functions owned by the NOLOGIN BYPASSRLS definer role ------------------
GRANT SELECT ON vt.tenant, vt.principal, vt.membership, vt.session, vt.work, vt.reg_intent, vt.evidence TO veritrace_definer;
GRANT UPDATE (state, attempts, fence, lease_owner, lease_expires, updated_at) ON vt.work TO veritrace_definer;

-- Pre-authentication principal lookup (the only cross-tenant read before a session exists).
CREATE FUNCTION vt.auth_login_lookup(p_tenant_slug text, p_username text)
RETURNS TABLE (tenant_id uuid, principal_id uuid, password_hash text, principal_state text,
               tenant_state text, membership_state text, roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, vt
AS $$
  SELECT t.tenant_id, p.principal_id, p.password_hash, p.state, t.state, m.state, m.roles
    FROM vt.tenant t
    JOIN vt.principal p ON p.tenant_id = t.tenant_id AND p.username = p_username
    LEFT JOIN vt.membership m ON m.tenant_id = t.tenant_id AND m.principal_id = p.principal_id
   WHERE t.slug = p_tenant_slug
$$;

-- Bearer-token resolution by SHA-256 of the token (raw tokens are never stored).
CREATE FUNCTION vt.auth_session_resolve(p_token_sha256 bytea)
RETURNS TABLE (session_id uuid, tenant_id uuid, principal_id uuid, username text, display_name text,
               roles text[], expires_at timestamptz, revoked_at timestamptz, principal_state text,
               membership_state text, tenant_state text, tenant_slug text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, vt
AS $$
  SELECT s.session_id, s.tenant_id, s.principal_id, p.username, p.display_name, m.roles, s.expires_at,
         s.revoked_at, p.state, m.state, t.state, t.slug
    FROM vt.session s
    JOIN vt.principal p ON p.tenant_id = s.tenant_id AND p.principal_id = s.principal_id
    JOIN vt.tenant t ON t.tenant_id = s.tenant_id
    LEFT JOIN vt.membership m ON m.tenant_id = s.tenant_id AND m.principal_id = s.principal_id
   WHERE s.token_sha256 = p_token_sha256
$$;

-- Worker claim: returns only (work, tenant) identity; all processing then runs under RLS.
CREATE FUNCTION vt.work_claim(p_kinds text[], p_worker text, p_lease_seconds integer)
RETURNS TABLE (work_id uuid, tenant_id uuid, kind text, subject_id uuid, fence bigint, attempts integer,
               recovered boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, vt
AS $$
DECLARE r record;
BEGIN
  SELECT w.* INTO r FROM vt.work w
   WHERE w.kind = ANY (p_kinds)
     AND ((w.state IN ('QUEUED','RETRY_WAIT') AND w.not_before <= now())
          OR (w.state IN ('LEASED','RUNNING') AND w.lease_expires < now()))
   ORDER BY w.not_before
   LIMIT 1
   FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE vt.work w SET state = 'LEASED', fence = w.fence + 1, attempts = w.attempts + 1, lease_owner = p_worker,
         lease_expires = now() + make_interval(secs => p_lease_seconds), updated_at = now()
   WHERE w.work_id = r.work_id;
  RETURN QUERY SELECT r.work_id, r.tenant_id, r.kind, r.subject_id, r.fence + 1, r.attempts + 1,
                      r.state IN ('LEASED','RUNNING');
END $$;

-- Administrative slug resolution for the owner-role CLI (owner is itself subject to FORCE RLS).
CREATE FUNCTION vt.admin_tenant_by_slug(p_slug text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, vt
AS $$ SELECT tenant_id FROM vt.tenant WHERE slug = p_slug $$;

-- Aggregate, non-identifying operational counts for System Health (DASH-16).
CREATE FUNCTION vt.health_counts()
RETURNS TABLE (category text, state text, n bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, vt
AS $$
  SELECT 'work', w.state, count(*) FROM vt.work w GROUP BY w.state
  UNION ALL SELECT 'registry_intent', i.state, count(*) FROM vt.reg_intent i GROUP BY i.state
  UNION ALL SELECT 'evidence', e.state, count(*) FROM vt.evidence e GROUP BY e.state
$$;

-- Privileges are fixed BEFORE ownership transfer: ALTER ... OWNER re-attributes existing ACL
-- entries to the new owner, after which a REVOKE issued by the schema owner has no effect.
REVOKE ALL ON FUNCTION vt.auth_login_lookup(text, text), vt.auth_session_resolve(bytea),
                       vt.work_claim(text[], text, integer), vt.health_counts(),
                       vt.admin_tenant_by_slug(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vt.auth_login_lookup(text, text), vt.auth_session_resolve(bytea),
                          vt.work_claim(text[], text, integer), vt.health_counts() TO veritrace_app;
GRANT EXECUTE ON FUNCTION vt.admin_tenant_by_slug(text) TO veritrace_owner;
REVOKE ALL ON FUNCTION vt.current_tenant(), vt.audit_immutable() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vt.current_tenant() TO veritrace_app, veritrace_definer;

GRANT CREATE ON SCHEMA vt TO veritrace_definer;  -- required transiently to transfer ownership
ALTER FUNCTION vt.auth_login_lookup(text, text) OWNER TO veritrace_definer;
ALTER FUNCTION vt.admin_tenant_by_slug(text) OWNER TO veritrace_definer;
ALTER FUNCTION vt.auth_session_resolve(bytea) OWNER TO veritrace_definer;
ALTER FUNCTION vt.work_claim(text[], text, integer) OWNER TO veritrace_definer;
ALTER FUNCTION vt.health_counts() OWNER TO veritrace_definer;
REVOKE CREATE ON SCHEMA vt FROM veritrace_definer;
