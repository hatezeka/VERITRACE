-- =====================================================================================================
-- VERITRACE F04.01 shared resource admission: SCHEMA REQUIREMENTS (INTEGRATION CANDIDATE)
--
-- THIS IS NOT A PRODUCT MIGRATION. Master Engineering owns the migration sequence (latest published: 0006).
-- To integrate, Master Engineering copies this file into the next forward-only migration and replaces:
--   {{SCHEMA}}  schema name                         (proposal: vt_adm)
--   {{OWNER}}   schema/table owner, no login use     (product: veritrace_owner)
--   {{DEFINER}} NOLOGIN BYPASSRLS function owner     (product: veritrace_definer)
--   {{APP}}     API runtime role                     (product: veritrace_app)
--   {{WORKER}}  worker/supervisor runtime role       (proposal: veritrace_worker; may equal {{APP}} until split)
--   {{ADMIN}}   quota administration role            (product: veritrace_owner or a dedicated admin role)
-- The F04.01 tests apply this exact file with f0401_* role names in an isolated PostgreSQL 16 cluster.
--
-- Design invariants
--   * Runtime roles hold NO table privileges: only EXECUTE on the functions below. CVE-2026-120154 needs
--     INSERT+UPDATE+SELECT on a table, so its precondition is absent for these roles even on 16.15.
--   * Every capacity and queue decision runs while holding the single global_config row lock (FOR UPDATE),
--     then the tenant_quota row lock, always in that order. Decisions are therefore serialized across all
--     application processes and hosts sharing the database. No process-local counter is authoritative.
--   * All time comes from the database: now() for windows (transaction time), clock_timestamp() for leases.
--   * Tenant identity comes only from the transaction-local setting veritrace.tenant_id that the server sets
--     from the authenticated principal; there is no tenant parameter on any runtime-role function.
--   * Fail closed: no configuration, no tenant quota or no tenant context -> refusal or error, never a default.
--   * Capacity held by a job whose lease expired is NOT released until a supervisor confirms termination of
--     that worker epoch (or an administrator force-releases it with an audited reason).
-- =====================================================================================================

CREATE SCHEMA {{SCHEMA}} AUTHORIZATION {{OWNER}};
REVOKE ALL ON SCHEMA {{SCHEMA}} FROM PUBLIC;
GRANT USAGE ON SCHEMA {{SCHEMA}} TO {{DEFINER}}, {{APP}}, {{WORKER}}, {{ADMIN}};

-- ----------------------------------------------------------------------------------------- configuration
CREATE TABLE {{SCHEMA}}.global_config (
    singleton     boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    max_running   integer     NOT NULL CHECK (max_running BETWEEN 1 AND 10000),
    max_queued    integer     NOT NULL CHECK (max_queued BETWEEN 0 AND 1000000),
    lease_seconds integer     NOT NULL CHECK (lease_seconds BETWEEN 1 AND 3600),
    max_attempts  integer     NOT NULL CHECK (max_attempts BETWEEN 1 AND 20),
    version       bigint      NOT NULL DEFAULT 1,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text        NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 200)
);

CREATE TABLE {{SCHEMA}}.tenant_quota (
    tenant_id       uuid        PRIMARY KEY,
    max_running     integer     NOT NULL CHECK (max_running BETWEEN 0 AND 10000),
    max_queued      integer     NOT NULL CHECK (max_queued BETWEEN 0 AND 1000000),
    byte_budget     bigint      NOT NULL CHECK (byte_budget BETWEEN 0 AND 1099511627776),
    window_seconds  integer     NOT NULL CHECK (window_seconds BETWEEN 1 AND 2678400),
    max_job_bytes   bigint      NOT NULL CHECK (max_job_bytes BETWEEN 1 AND 1099511627776),
    max_run_seconds integer     NOT NULL CHECK (max_run_seconds BETWEEN 1 AND 86400),
    version         bigint      NOT NULL DEFAULT 1,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    updated_by      text        NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 200)
);

-- ----------------------------------------------------------------------------------------- accounting
CREATE TABLE {{SCHEMA}}.byte_window (
    tenant_id     uuid        NOT NULL,
    window_start  timestamptz NOT NULL,
    window_seconds integer    NOT NULL CHECK (window_seconds > 0),
    bytes_charged bigint      NOT NULL DEFAULT 0 CHECK (bytes_charged >= 0),
    PRIMARY KEY (tenant_id, window_start)
);

CREATE TABLE {{SCHEMA}}.admission (
    admission_id     uuid        PRIMARY KEY,
    tenant_id        uuid        NOT NULL,
    job_kind         text        NOT NULL CHECK (job_kind ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    job_ref          text        NOT NULL CHECK (job_ref ~ '^[A-Za-z0-9._:-]{1,128}$'),
    idempotency_key  text        NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
    request_sha256   bytea       NOT NULL CHECK (octet_length(request_sha256) = 32),
    input_bytes      bigint      NOT NULL CHECK (input_bytes >= 0),
    charged_window   timestamptz NOT NULL,
    state            text        NOT NULL CHECK (state IN ('QUEUED', 'LEASED', 'DRAINING', 'FINISHED')),
    outcome          text        CHECK (outcome IN ('COMPLETED', 'FAILED', 'UNAVAILABLE', 'CANCELLED')),
    outcome_reason   text        CHECK (outcome_reason ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    drain_reason     text        CHECK (drain_reason IN ('LEASE_EXPIRED', 'RUN_DEADLINE', 'CANCELLED')),
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    fence            bigint      NOT NULL DEFAULT 0,
    worker_id        text        CHECK (worker_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    worker_host      text        CHECK (worker_host ~ '^[A-Za-z0-9._:-]{1,255}$'),
    worker_pid       integer,
    worker_pid_start text        CHECK (worker_pid_start ~ '^[0-9]{1,20}$'),
    submitted_at     timestamptz NOT NULL,
    leased_at        timestamptz,
    lease_expires_at timestamptz,
    run_deadline     timestamptz,
    heartbeat_at     timestamptz,
    drained_at       timestamptz,
    finished_at      timestamptz,
    result_sha256    bytea       CHECK (result_sha256 IS NULL OR octet_length(result_sha256) = 32),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, job_kind, job_ref),
    CHECK ((state = 'FINISHED') = (outcome IS NOT NULL)),
    CHECK ((state = 'DRAINING') = (drain_reason IS NOT NULL)),
    CHECK (state NOT IN ('LEASED', 'DRAINING') OR (fence > 0 AND lease_expires_at IS NOT NULL AND run_deadline IS NOT NULL))
);
CREATE INDEX admission_queue_idx  ON {{SCHEMA}}.admission (submitted_at, admission_id) WHERE state = 'QUEUED';
CREATE INDEX admission_active_idx ON {{SCHEMA}}.admission (tenant_id, state) WHERE state IN ('QUEUED', 'LEASED', 'DRAINING');
CREATE INDEX admission_lease_idx  ON {{SCHEMA}}.admission (lease_expires_at) WHERE state = 'LEASED';
CREATE INDEX admission_running_idx ON {{SCHEMA}}.admission (tenant_id) WHERE state IN ('LEASED', 'DRAINING');

CREATE SEQUENCE {{SCHEMA}}.fence_seq AS bigint MINVALUE 1 NO CYCLE;

-- Append-only decision log (every admission, refusal, lease, heartbeat refusal, completion, cancellation,
-- reaping, termination confirmation and administrative change).
CREATE TABLE {{SCHEMA}}.decision (
    seq          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at           timestamptz NOT NULL DEFAULT clock_timestamp(),
    tenant_id    uuid,
    admission_id uuid,
    actor        text        NOT NULL CHECK (length(actor) BETWEEN 1 AND 200),
    action       text        NOT NULL CHECK (action ~ '^[A-Z][A-Z_]{0,63}$'),
    outcome      text        NOT NULL CHECK (outcome IN ('ACCEPTED', 'REFUSED', 'DUPLICATE', 'NOOP')),
    reason       text        CHECK (reason ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    fence        bigint,
    detail       jsonb       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX decision_tenant_idx ON {{SCHEMA}}.decision (tenant_id, seq);

CREATE FUNCTION {{SCHEMA}}.decision_immutable() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS
$$ BEGIN RAISE EXCEPTION 'decision log is append-only' USING ERRCODE = '42501'; END $$;
CREATE TRIGGER decision_no_update BEFORE UPDATE OR DELETE ON {{SCHEMA}}.decision
    FOR EACH ROW EXECUTE FUNCTION {{SCHEMA}}.decision_immutable();
CREATE TRIGGER decision_no_truncate BEFORE TRUNCATE ON {{SCHEMA}}.decision
    FOR EACH STATEMENT EXECUTE FUNCTION {{SCHEMA}}.decision_immutable();

-- Defence in depth: row security on every tenant table (runtime roles have no table privileges anyway).
ALTER TABLE {{SCHEMA}}.global_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE {{SCHEMA}}.global_config FORCE ROW LEVEL SECURITY;
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_quota', 'byte_window', 'admission', 'decision'] LOOP
    EXECUTE format('ALTER TABLE {{SCHEMA}}.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE {{SCHEMA}}.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON {{SCHEMA}}.%I USING (tenant_id = '
                   'nullif(current_setting(''veritrace.tenant_id'', true), '''')::uuid)', t);
  END LOOP; END $$;

-- Table privileges: definer only (it owns the functions). No runtime role, no PUBLIC.
REVOKE ALL ON ALL TABLES IN SCHEMA {{SCHEMA}} FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON {{SCHEMA}}.global_config, {{SCHEMA}}.tenant_quota, {{SCHEMA}}.byte_window,
    {{SCHEMA}}.admission TO {{DEFINER}};
GRANT SELECT, INSERT ON {{SCHEMA}}.decision TO {{DEFINER}};
GRANT USAGE ON SEQUENCE {{SCHEMA}}.fence_seq TO {{DEFINER}};

-- ----------------------------------------------------------------------------------------- helpers
CREATE FUNCTION {{SCHEMA}}._tenant() RETURNS uuid LANGUAGE plpgsql STABLE
    SET search_path = pg_catalog, pg_temp AS
$$ DECLARE v text := nullif(current_setting('veritrace.tenant_id', true), '');
BEGIN
  IF v IS NULL THEN RAISE EXCEPTION 'ADM_NO_TENANT_CONTEXT' USING ERRCODE = '42501'; END IF;
  RETURN v::uuid;
END $$;

CREATE FUNCTION {{SCHEMA}}._log(p_tenant uuid, p_admission uuid, p_actor text, p_action text, p_outcome text,
                                p_reason text, p_fence bigint, p_detail jsonb) RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$ INSERT INTO {{SCHEMA}}.decision (tenant_id, admission_id, actor, action, outcome, reason, fence, detail)
   VALUES (p_tenant, p_admission, left(coalesce(nullif(p_actor, ''), 'unknown'), 200), p_action, p_outcome,
           p_reason, p_fence, coalesce(p_detail, '{}'::jsonb)) $$;

-- ----------------------------------------------------------------------------------------- APP: submit
-- Returns one row: decision QUEUED | DUPLICATE | REFUSED, reason, admission_id, retry_after_seconds.
CREATE FUNCTION {{SCHEMA}}.submit(p_job_kind text, p_job_ref text, p_idempotency_key text, p_request_sha256 bytea,
                                  p_input_bytes bigint, p_actor text)
    RETURNS TABLE (decision text, reason text, admission_id uuid, retry_after_seconds integer)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE
  t uuid := {{SCHEMA}}._tenant();
  g {{SCHEMA}}.global_config%ROWTYPE;
  q {{SCHEMA}}.tenant_quota%ROWTYPE;
  ex {{SCHEMA}}.admission%ROWTYPE;
  w timestamptz; used bigint; nq integer; gq integer; aid uuid; d jsonb;
BEGIN
  IF p_input_bytes IS NULL OR p_input_bytes < 0 OR p_request_sha256 IS NULL OR octet_length(p_request_sha256) <> 32
     OR p_job_kind !~ '^[A-Z][A-Z0-9_]{0,63}$' OR p_job_ref !~ '^[A-Za-z0-9._:-]{1,128}$'
     OR p_idempotency_key !~ '^[A-Za-z0-9._:-]{1,128}$' THEN
    RAISE EXCEPTION 'ADM_INVALID_REQUEST' USING ERRCODE = '22023';
  END IF;
  d := jsonb_build_object('job_kind', p_job_kind, 'job_ref', p_job_ref, 'input_bytes', p_input_bytes);
  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;          -- serialization point 1
  IF NOT FOUND THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'ADMISSION_NOT_CONFIGURED', NULL, d);
    RETURN QUERY SELECT 'REFUSED', 'ADMISSION_NOT_CONFIGURED', NULL::uuid, NULL::integer; RETURN;
  END IF;
  SELECT * INTO q FROM {{SCHEMA}}.tenant_quota WHERE tenant_id = t FOR UPDATE;       -- serialization point 2
  IF NOT FOUND THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'TENANT_QUOTA_NOT_CONFIGURED', NULL, d);
    RETURN QUERY SELECT 'REFUSED', 'TENANT_QUOTA_NOT_CONFIGURED', NULL::uuid, NULL::integer; RETURN;
  END IF;
  -- idempotency: same key and identical request -> the existing admission, no new charge
  SELECT * INTO ex FROM {{SCHEMA}}.admission a WHERE a.tenant_id = t AND a.idempotency_key = p_idempotency_key;
  IF FOUND THEN
    IF ex.request_sha256 = p_request_sha256 AND ex.job_kind = p_job_kind AND ex.job_ref = p_job_ref
       AND ex.input_bytes = p_input_bytes THEN
      PERFORM {{SCHEMA}}._log(t, ex.admission_id, p_actor, 'SUBMIT', 'DUPLICATE', NULL, NULL, d);
      RETURN QUERY SELECT 'DUPLICATE', NULL::text, ex.admission_id, NULL::integer; RETURN;
    END IF;
    PERFORM {{SCHEMA}}._log(t, ex.admission_id, p_actor, 'SUBMIT', 'REFUSED', 'IDEMPOTENCY_CONFLICT', NULL, d);
    RETURN QUERY SELECT 'REFUSED', 'IDEMPOTENCY_CONFLICT', NULL::uuid, NULL::integer; RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM {{SCHEMA}}.admission a WHERE a.tenant_id = t AND a.job_kind = p_job_kind
                                                    AND a.job_ref = p_job_ref) THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'JOB_ALREADY_SUBMITTED', NULL, d);
    RETURN QUERY SELECT 'REFUSED', 'JOB_ALREADY_SUBMITTED', NULL::uuid, NULL::integer; RETURN;
  END IF;
  IF p_input_bytes > q.max_job_bytes THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'JOB_INPUT_TOO_LARGE', NULL,
                            d || jsonb_build_object('max_job_bytes', q.max_job_bytes));
    RETURN QUERY SELECT 'REFUSED', 'JOB_INPUT_TOO_LARGE', NULL::uuid, NULL::integer; RETURN;
  END IF;
  SELECT count(*) INTO nq FROM {{SCHEMA}}.admission a WHERE a.tenant_id = t AND a.state = 'QUEUED';
  IF nq >= q.max_queued THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'TENANT_QUEUE_FULL', NULL,
                            d || jsonb_build_object('queued', nq, 'max_queued', q.max_queued));
    RETURN QUERY SELECT 'REFUSED', 'TENANT_QUEUE_FULL', NULL::uuid, 1; RETURN;
  END IF;
  SELECT count(*) INTO gq FROM {{SCHEMA}}.admission a WHERE a.state = 'QUEUED';
  IF gq >= g.max_queued THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'GLOBAL_QUEUE_FULL', NULL, d);
    RETURN QUERY SELECT 'REFUSED', 'GLOBAL_QUEUE_FULL', NULL::uuid, 1; RETURN;
  END IF;
  w := date_bin(make_interval(secs => q.window_seconds), now(), timestamptz '2000-01-01 00:00:00+00');
  SELECT coalesce(sum(b.bytes_charged), 0) INTO used FROM {{SCHEMA}}.byte_window b
   WHERE b.tenant_id = t AND b.window_start = w;
  IF used + p_input_bytes > q.byte_budget THEN
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT', 'REFUSED', 'TENANT_BYTE_BUDGET_EXHAUSTED', NULL,
                            d || jsonb_build_object('window_start', w, 'used', used, 'budget', q.byte_budget));
    RETURN QUERY SELECT 'REFUSED', 'TENANT_BYTE_BUDGET_EXHAUSTED', NULL::uuid,
                        greatest(1, ceil(extract(epoch FROM (w + make_interval(secs => q.window_seconds) - now()))))::integer;
    RETURN;
  END IF;
  INSERT INTO {{SCHEMA}}.byte_window AS b (tenant_id, window_start, window_seconds, bytes_charged)
       VALUES (t, w, q.window_seconds, p_input_bytes)
  ON CONFLICT (tenant_id, window_start) DO UPDATE SET bytes_charged = b.bytes_charged + EXCLUDED.bytes_charged;
  aid := gen_random_uuid();
  INSERT INTO {{SCHEMA}}.admission (admission_id, tenant_id, job_kind, job_ref, idempotency_key, request_sha256,
                                    input_bytes, charged_window, state, submitted_at)
       VALUES (aid, t, p_job_kind, p_job_ref, p_idempotency_key, p_request_sha256, p_input_bytes, w, 'QUEUED',
               clock_timestamp());
  PERFORM {{SCHEMA}}._log(t, aid, p_actor, 'SUBMIT', 'ACCEPTED', NULL, NULL,
                          d || jsonb_build_object('window_start', w, 'used_after', used + p_input_bytes));
  RETURN QUERY SELECT 'QUEUED', NULL::text, aid, NULL::integer;
END $$;

-- ----------------------------------------------------------------------------------------- WORKER: lease
-- Grants at most one lease. Global and per-tenant running capacity count LEASED and DRAINING admissions.
CREATE FUNCTION {{SCHEMA}}.lease(p_worker_id text, p_worker_host text, p_worker_pid integer, p_worker_pid_start text,
                                 p_job_kinds text[])
    RETURNS TABLE (admission_id uuid, tenant_id uuid, job_kind text, job_ref text, input_bytes bigint,
                   fence bigint, lease_expires_at timestamptz, run_deadline timestamptz, attempt integer)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE
  g {{SCHEMA}}.global_config%ROWTYPE; running integer; c {{SCHEMA}}.admission%ROWTYPE; q {{SCHEMA}}.tenant_quota%ROWTYPE;
  f bigint; now_ts timestamptz;
BEGIN
  IF p_worker_id !~ '^[A-Za-z0-9._:-]{1,128}$' OR p_worker_host !~ '^[A-Za-z0-9._:-]{1,255}$'
     OR p_worker_pid IS NULL OR p_worker_pid <= 0 OR p_worker_pid_start !~ '^[0-9]{1,20}$'
     OR p_job_kinds IS NULL OR cardinality(p_job_kinds) = 0 THEN
    RAISE EXCEPTION 'ADM_INVALID_REQUEST' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;          -- serialization point 1
  IF NOT FOUND THEN RETURN; END IF;                                                    -- fail closed: no lease
  SELECT count(*) INTO running FROM {{SCHEMA}}.admission a WHERE a.state IN ('LEASED', 'DRAINING');
  IF running >= g.max_running THEN RETURN; END IF;
  -- eligible tenants are computed once per tenant (not once per queued row); ITER-F4
  SELECT a.* INTO c FROM {{SCHEMA}}.admission a
   WHERE a.state = 'QUEUED' AND a.job_kind = ANY (p_job_kinds)
     AND a.tenant_id IN (SELECT tq.tenant_id FROM {{SCHEMA}}.tenant_quota tq
                          WHERE tq.max_running > (SELECT count(*) FROM {{SCHEMA}}.admission b
                                                   WHERE b.tenant_id = tq.tenant_id AND b.state IN ('LEASED', 'DRAINING')))
   ORDER BY a.submitted_at, a.admission_id
   LIMIT 1 FOR UPDATE OF a;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT * INTO q FROM {{SCHEMA}}.tenant_quota WHERE {{SCHEMA}}.tenant_quota.tenant_id = c.tenant_id FOR UPDATE;
  f := nextval('{{SCHEMA}}.fence_seq');
  now_ts := clock_timestamp();
  UPDATE {{SCHEMA}}.admission a
     SET state = 'LEASED', attempts = a.attempts + 1, fence = f, worker_id = p_worker_id, worker_host = p_worker_host,
         worker_pid = p_worker_pid, worker_pid_start = p_worker_pid_start, leased_at = now_ts, heartbeat_at = now_ts,
         run_deadline = now_ts + make_interval(secs => q.max_run_seconds),
         lease_expires_at = least(now_ts + make_interval(secs => g.lease_seconds),
                                  now_ts + make_interval(secs => q.max_run_seconds))
   WHERE a.admission_id = c.admission_id;
  PERFORM {{SCHEMA}}._log(c.tenant_id, c.admission_id, p_worker_id, 'LEASE', 'ACCEPTED', NULL, f,
                          jsonb_build_object('worker_host', p_worker_host, 'worker_pid', p_worker_pid,
                                             'attempt', c.attempts + 1, 'running_before', running));
  RETURN QUERY SELECT a.admission_id, a.tenant_id, a.job_kind, a.job_ref, a.input_bytes, a.fence, a.lease_expires_at,
                      a.run_deadline, a.attempts
                 FROM {{SCHEMA}}.admission a WHERE a.admission_id = c.admission_id;
END $$;

-- ----------------------------------------------------------------------------------------- WORKER: heartbeat
CREATE FUNCTION {{SCHEMA}}.heartbeat(p_admission_id uuid, p_fence bigint, p_worker_id text)
    RETURNS TABLE (accepted boolean, reason text, lease_expires_at timestamptz)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE c {{SCHEMA}}.admission%ROWTYPE; g {{SCHEMA}}.global_config%ROWTYPE; r text; now_ts timestamptz; e timestamptz;
BEGIN
  SELECT * INTO c FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id FOR UPDATE;
  now_ts := clock_timestamp();
  r := CASE WHEN NOT FOUND THEN 'NOT_FOUND'
            WHEN c.fence <> p_fence THEN 'STALE_FENCE'
            WHEN c.state = 'DRAINING' THEN 'AUTHORITY_REVOKED_' || c.drain_reason
            WHEN c.state <> 'LEASED' THEN 'NOT_LEASED'
            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'
            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;
  IF r IS NOT NULL THEN
    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'HEARTBEAT', 'REFUSED', r, p_fence, '{}');
    RETURN QUERY SELECT false, r, NULL::timestamptz; RETURN;
  END IF;
  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton;
  e := least(now_ts + make_interval(secs => coalesce(g.lease_seconds, 1)), c.run_deadline);
  UPDATE {{SCHEMA}}.admission a SET lease_expires_at = e, heartbeat_at = now_ts WHERE a.admission_id = p_admission_id;
  RETURN QUERY SELECT true, NULL::text, e;
END $$;

-- ----------------------------------------------------------------------------------------- WORKER: complete
-- The caller MUST persist its result in the same transaction and roll back if accepted = false.
CREATE FUNCTION {{SCHEMA}}.complete(p_admission_id uuid, p_fence bigint, p_worker_id text, p_outcome text,
                                    p_outcome_reason text, p_result_sha256 bytea)
    RETURNS TABLE (accepted boolean, reason text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE c {{SCHEMA}}.admission%ROWTYPE; r text; now_ts timestamptz;
BEGIN
  IF p_outcome NOT IN ('COMPLETED', 'FAILED', 'UNAVAILABLE')
     OR (p_outcome_reason IS NOT NULL AND p_outcome_reason !~ '^[A-Z][A-Z0-9_]{0,63}$')
     OR (p_result_sha256 IS NOT NULL AND octet_length(p_result_sha256) <> 32) THEN
    RAISE EXCEPTION 'ADM_INVALID_REQUEST' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO c FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id FOR UPDATE;
  now_ts := clock_timestamp();
  r := CASE WHEN NOT FOUND THEN 'NOT_FOUND'
            WHEN c.state = 'FINISHED' AND c.fence = p_fence THEN 'DUPLICATE_COMPLETION'
            WHEN c.fence <> p_fence THEN 'STALE_FENCE'
            WHEN c.state = 'DRAINING' THEN 'AUTHORITY_REVOKED_' || c.drain_reason
            WHEN c.state <> 'LEASED' THEN 'NOT_LEASED'
            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'
            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;
  IF r IS NOT NULL THEN
    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE', 'REFUSED', r, p_fence,
                            jsonb_build_object('outcome', p_outcome));
    RETURN QUERY SELECT false, r; RETURN;
  END IF;
  UPDATE {{SCHEMA}}.admission a
     SET state = 'FINISHED', outcome = p_outcome, outcome_reason = p_outcome_reason, result_sha256 = p_result_sha256,
         finished_at = now_ts
   WHERE a.admission_id = p_admission_id;
  PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE', 'ACCEPTED', p_outcome_reason, p_fence,
                          jsonb_build_object('outcome', p_outcome));
  RETURN QUERY SELECT true, NULL::text;
END $$;

-- ----------------------------------------------------------------------------------------- APP: cancel / status / usage
CREATE FUNCTION {{SCHEMA}}.cancel(p_admission_id uuid, p_actor text)
    RETURNS TABLE (result text, state text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE t uuid := {{SCHEMA}}._tenant(); g {{SCHEMA}}.global_config%ROWTYPE; c {{SCHEMA}}.admission%ROWTYPE;
BEGIN
  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;
  SELECT * INTO c FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id AND a.tenant_id = t FOR UPDATE;
  IF NOT FOUND THEN                                  -- another tenant's job is indistinguishable from none
    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'CANCEL', 'REFUSED', 'NOT_FOUND', NULL,
                            jsonb_build_object('admission_id', p_admission_id));
    RETURN QUERY SELECT 'NOT_FOUND', NULL::text; RETURN;
  END IF;
  IF c.state = 'QUEUED' THEN
    UPDATE {{SCHEMA}}.admission a SET state = 'FINISHED', outcome = 'CANCELLED', outcome_reason = 'CANCELLED_QUEUED',
           finished_at = clock_timestamp() WHERE a.admission_id = c.admission_id;
    PERFORM {{SCHEMA}}._log(t, c.admission_id, p_actor, 'CANCEL', 'ACCEPTED', 'CANCELLED_QUEUED', NULL, '{}');
    RETURN QUERY SELECT 'CANCELLED', 'FINISHED'; RETURN;
  ELSIF c.state = 'LEASED' THEN                      -- authority revoked now; capacity held until termination confirmed
    UPDATE {{SCHEMA}}.admission a SET state = 'DRAINING', drain_reason = 'CANCELLED', drained_at = clock_timestamp()
     WHERE a.admission_id = c.admission_id;
    PERFORM {{SCHEMA}}._log(t, c.admission_id, p_actor, 'CANCEL', 'ACCEPTED', 'AUTHORITY_REVOKED', c.fence, '{}');
    RETURN QUERY SELECT 'DRAINING', 'DRAINING'; RETURN;
  END IF;
  PERFORM {{SCHEMA}}._log(t, c.admission_id, p_actor, 'CANCEL', 'NOOP', 'ALREADY_' || c.state, c.fence, '{}');
  RETURN QUERY SELECT 'NOOP', c.state;
END $$;

CREATE FUNCTION {{SCHEMA}}.status(p_admission_id uuid)
    RETURNS TABLE (admission_id uuid, job_kind text, job_ref text, state text, outcome text, outcome_reason text,
                   attempts integer, submitted_at timestamptz, finished_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$ SELECT a.admission_id, a.job_kind, a.job_ref, a.state, a.outcome, a.outcome_reason, a.attempts, a.submitted_at,
          a.finished_at
     FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id AND a.tenant_id = {{SCHEMA}}._tenant() $$;

CREATE FUNCTION {{SCHEMA}}.tenant_usage()
    RETURNS TABLE (running integer, queued integer, max_running integer, max_queued integer, window_start timestamptz,
                   bytes_charged bigint, byte_budget bigint)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$ WITH t AS (SELECT {{SCHEMA}}._tenant() AS id), q AS (SELECT * FROM {{SCHEMA}}.tenant_quota, t WHERE tenant_id = t.id),
        w AS (SELECT date_bin(make_interval(secs => q.window_seconds), now(), timestamptz '2000-01-01 00:00:00+00') AS ws FROM q)
   SELECT (SELECT count(*) FROM {{SCHEMA}}.admission a, t WHERE a.tenant_id = t.id AND a.state IN ('LEASED','DRAINING'))::int,
          (SELECT count(*) FROM {{SCHEMA}}.admission a, t WHERE a.tenant_id = t.id AND a.state = 'QUEUED')::int,
          q.max_running, q.max_queued, w.ws,
          coalesce((SELECT b.bytes_charged FROM {{SCHEMA}}.byte_window b WHERE b.tenant_id = q.tenant_id AND b.window_start = w.ws), 0),
          q.byte_budget
     FROM q, w $$;

-- ----------------------------------------------------------------------------------------- WORKER: reap / confirm
-- Expired or overdue leases lose authority (DRAINING) but KEEP their capacity: an expired lease is not proof
-- that the worker stopped consuming CPU or memory.
CREATE FUNCTION {{SCHEMA}}.reap(p_actor text)
    RETURNS TABLE (admission_id uuid, fence bigint, drain_reason text, worker_host text, worker_pid integer,
                   worker_pid_start text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE c record; now_ts timestamptz := clock_timestamp();
BEGIN
  PERFORM 1 FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;
  FOR c IN SELECT a.* FROM {{SCHEMA}}.admission a
            WHERE a.state = 'LEASED' AND (a.lease_expires_at <= now_ts OR a.run_deadline <= now_ts)
            ORDER BY a.lease_expires_at FOR UPDATE LOOP
    UPDATE {{SCHEMA}}.admission a SET state = 'DRAINING', drained_at = now_ts,
           drain_reason = CASE WHEN c.run_deadline <= now_ts THEN 'RUN_DEADLINE' ELSE 'LEASE_EXPIRED' END
     WHERE a.admission_id = c.admission_id;
    PERFORM {{SCHEMA}}._log(c.tenant_id, c.admission_id, p_actor, 'REAP', 'ACCEPTED',
                            CASE WHEN c.run_deadline <= now_ts THEN 'RUN_DEADLINE' ELSE 'LEASE_EXPIRED' END, c.fence, '{}');
  END LOOP;
  RETURN QUERY SELECT a.admission_id, a.fence, a.drain_reason, a.worker_host, a.worker_pid, a.worker_pid_start
                 FROM {{SCHEMA}}.admission a WHERE a.state = 'DRAINING' ORDER BY a.drained_at;
END $$;

-- A supervisor that has PROVEN termination of the exact worker epoch (host, pid and pid start time) releases
-- its capacity. LEASE_EXPIRED is requeued while attempts remain (the next lease gets a new, larger fence).
CREATE FUNCTION {{SCHEMA}}.confirm_terminated(p_admission_id uuid, p_fence bigint, p_actor text, p_evidence jsonb)
    RETURNS TABLE (accepted boolean, reason text, new_state text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE g {{SCHEMA}}.global_config%ROWTYPE; c {{SCHEMA}}.admission%ROWTYPE; ns text; oc text; orr text;
BEGIN
  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;
  SELECT * INTO c FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id FOR UPDATE;
  IF NOT FOUND OR c.state <> 'DRAINING' OR c.fence <> p_fence
     OR p_evidence IS NULL OR (p_evidence ->> 'worker_pid')::int IS DISTINCT FROM c.worker_pid
     OR (p_evidence ->> 'worker_pid_start') IS DISTINCT FROM c.worker_pid_start
     OR (p_evidence ->> 'worker_host') IS DISTINCT FROM c.worker_host THEN
    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_actor, 'CONFIRM_TERMINATED', 'REFUSED', 'EPOCH_MISMATCH',
                            p_fence, coalesce(p_evidence, '{}'));
    RETURN QUERY SELECT false, 'EPOCH_MISMATCH', c.state; RETURN;
  END IF;
  IF c.drain_reason = 'LEASE_EXPIRED' AND c.attempts < g.max_attempts THEN
    UPDATE {{SCHEMA}}.admission a SET state = 'QUEUED', drain_reason = NULL, lease_expires_at = NULL, run_deadline = NULL,
           leased_at = NULL, heartbeat_at = NULL, worker_id = NULL, worker_host = NULL, worker_pid = NULL,
           worker_pid_start = NULL
     WHERE a.admission_id = c.admission_id;
    ns := 'QUEUED';
  ELSE
    oc := CASE c.drain_reason WHEN 'CANCELLED' THEN 'CANCELLED' ELSE 'FAILED' END;
    orr := CASE c.drain_reason WHEN 'CANCELLED' THEN 'CANCELLED_RUNNING' WHEN 'RUN_DEADLINE' THEN 'RUN_DEADLINE_EXCEEDED'
                ELSE 'ATTEMPTS_EXHAUSTED' END;
    UPDATE {{SCHEMA}}.admission a SET state = 'FINISHED', outcome = oc, outcome_reason = orr, drain_reason = NULL,
           finished_at = clock_timestamp()
     WHERE a.admission_id = c.admission_id;
    ns := 'FINISHED';
  END IF;
  PERFORM {{SCHEMA}}._log(c.tenant_id, c.admission_id, p_actor, 'CONFIRM_TERMINATED', 'ACCEPTED', c.drain_reason,
                          c.fence, p_evidence || jsonb_build_object('new_state', ns));
  RETURN QUERY SELECT true, NULL::text, ns;
END $$;

-- ----------------------------------------------------------------------------------------- ADMIN
CREATE FUNCTION {{SCHEMA}}.set_global_config(p_max_running integer, p_max_queued integer, p_lease_seconds integer,
                                             p_max_attempts integer, p_actor text)
    RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE before jsonb; v bigint;
BEGIN
  SELECT to_jsonb(g) INTO before FROM {{SCHEMA}}.global_config g WHERE singleton FOR UPDATE;
  INSERT INTO {{SCHEMA}}.global_config AS g (singleton, max_running, max_queued, lease_seconds, max_attempts, updated_by)
       VALUES (true, p_max_running, p_max_queued, p_lease_seconds, p_max_attempts, p_actor)
  ON CONFLICT (singleton) DO UPDATE SET max_running = EXCLUDED.max_running, max_queued = EXCLUDED.max_queued,
       lease_seconds = EXCLUDED.lease_seconds, max_attempts = EXCLUDED.max_attempts, updated_by = EXCLUDED.updated_by,
       updated_at = now(), version = g.version + 1
  RETURNING version INTO v;
  PERFORM {{SCHEMA}}._log(NULL, NULL, p_actor, 'SET_GLOBAL_CONFIG', 'ACCEPTED', NULL, NULL,
                          jsonb_build_object('before', before, 'version', v, 'max_running', p_max_running,
                                             'max_queued', p_max_queued, 'lease_seconds', p_lease_seconds,
                                             'max_attempts', p_max_attempts));
  RETURN v;
END $$;

CREATE FUNCTION {{SCHEMA}}.set_tenant_quota(p_tenant_id uuid, p_max_running integer, p_max_queued integer,
                                            p_byte_budget bigint, p_window_seconds integer, p_max_job_bytes bigint,
                                            p_max_run_seconds integer, p_actor text)
    RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE before jsonb; v bigint;
BEGIN
  PERFORM 1 FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;
  SELECT to_jsonb(q) INTO before FROM {{SCHEMA}}.tenant_quota q WHERE q.tenant_id = p_tenant_id FOR UPDATE;
  INSERT INTO {{SCHEMA}}.tenant_quota AS q (tenant_id, max_running, max_queued, byte_budget, window_seconds, max_job_bytes,
                                            max_run_seconds, updated_by)
       VALUES (p_tenant_id, p_max_running, p_max_queued, p_byte_budget, p_window_seconds, p_max_job_bytes,
               p_max_run_seconds, p_actor)
  ON CONFLICT (tenant_id) DO UPDATE SET max_running = EXCLUDED.max_running, max_queued = EXCLUDED.max_queued,
       byte_budget = EXCLUDED.byte_budget, window_seconds = EXCLUDED.window_seconds,
       max_job_bytes = EXCLUDED.max_job_bytes, max_run_seconds = EXCLUDED.max_run_seconds,
       updated_by = EXCLUDED.updated_by, updated_at = now(), version = q.version + 1
  RETURNING version INTO v;
  PERFORM {{SCHEMA}}._log(p_tenant_id, NULL, p_actor, 'SET_TENANT_QUOTA', 'ACCEPTED', NULL, NULL,
                          jsonb_build_object('before', before, 'version', v));
  RETURN v;
END $$;

-- Last resort when termination cannot be proven. The operator accepts the risk explicitly and it is logged.
CREATE FUNCTION {{SCHEMA}}.force_release(p_admission_id uuid, p_reason text, p_actor text)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
DECLARE c {{SCHEMA}}.admission%ROWTYPE;
BEGIN
  IF p_reason IS NULL OR length(p_reason) < 10 THEN RAISE EXCEPTION 'ADM_REASON_REQUIRED' USING ERRCODE = '22023'; END IF;
  PERFORM 1 FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;
  SELECT * INTO c FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id FOR UPDATE;
  IF NOT FOUND OR c.state <> 'DRAINING' THEN RETURN false; END IF;
  UPDATE {{SCHEMA}}.admission a SET state = 'FINISHED', outcome = 'FAILED', outcome_reason = 'FORCED_RELEASE_UNCONFIRMED',
         drain_reason = NULL, finished_at = clock_timestamp() WHERE a.admission_id = c.admission_id;
  PERFORM {{SCHEMA}}._log(c.tenant_id, c.admission_id, p_actor, 'FORCE_RELEASE', 'ACCEPTED', 'FORCED_RELEASE_UNCONFIRMED',
                          c.fence, jsonb_build_object('reason', left(p_reason, 500)));
  RETURN true;
END $$;

-- Resource-accounting reconciliation: returns every inconsistency (an empty result means consistent).
CREATE FUNCTION {{SCHEMA}}.reconcile()
    RETURNS TABLE (check_name text, tenant_id uuid, detail jsonb)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$
  SELECT 'BYTE_WINDOW_MISMATCH', b.tenant_id, jsonb_build_object('window', b.window_start, 'charged', b.bytes_charged,
                                                                   'admitted', coalesce(s.total, 0))
    FROM {{SCHEMA}}.byte_window b
    LEFT JOIN (SELECT a.tenant_id, a.charged_window, sum(a.input_bytes) AS total FROM {{SCHEMA}}.admission a
                GROUP BY 1, 2) s ON s.tenant_id = b.tenant_id AND s.charged_window = b.window_start
   WHERE b.bytes_charged <> coalesce(s.total, 0)
  UNION ALL
  SELECT 'BYTE_BUDGET_EXCEEDED', b.tenant_id, jsonb_build_object('window', b.window_start, 'charged', b.bytes_charged,
                                                                   'budget', q.byte_budget)
    FROM {{SCHEMA}}.byte_window b JOIN {{SCHEMA}}.tenant_quota q USING (tenant_id) WHERE b.bytes_charged > q.byte_budget
  UNION ALL
  SELECT 'GLOBAL_RUNNING_EXCEEDED', NULL, jsonb_build_object('running', n, 'max', g.max_running)
    FROM {{SCHEMA}}.global_config g,
         (SELECT count(*) AS n FROM {{SCHEMA}}.admission WHERE state IN ('LEASED','DRAINING')) r WHERE r.n > g.max_running
  UNION ALL
  SELECT 'TENANT_RUNNING_EXCEEDED', q.tenant_id, jsonb_build_object('running', r.n, 'max', q.max_running)
    FROM {{SCHEMA}}.tenant_quota q JOIN (SELECT a.tenant_id, count(*) AS n FROM {{SCHEMA}}.admission a
                                          WHERE a.state IN ('LEASED','DRAINING') GROUP BY 1) r USING (tenant_id)
   WHERE r.n > q.max_running
  UNION ALL
  SELECT 'ORPHAN_BYTE_CHARGE', a.tenant_id, jsonb_build_object('admission_id', a.admission_id)
    FROM {{SCHEMA}}.admission a WHERE NOT EXISTS (SELECT 1 FROM {{SCHEMA}}.byte_window b
                                                    WHERE b.tenant_id = a.tenant_id AND b.window_start = a.charged_window)
$$;

-- ----------------------------------------------------------------------------------------- ownership and EXECUTE
-- ALTER ... OWNER requires the new owner to hold CREATE on the schema at that moment; it is revoked right after.
GRANT CREATE ON SCHEMA {{SCHEMA}} TO {{DEFINER}};
DO $$ DECLARE f record; BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p WHERE p.pronamespace = '{{SCHEMA}}'::regnamespace LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO {{DEFINER}}', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP; END $$;
REVOKE CREATE ON SCHEMA {{SCHEMA}} FROM {{DEFINER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}._tenant() TO {{DEFINER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.submit(text, text, text, bytea, bigint, text) TO {{APP}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.cancel(uuid, text) TO {{APP}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.status(uuid) TO {{APP}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.tenant_usage() TO {{APP}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.lease(text, text, integer, text, text[]) TO {{WORKER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.heartbeat(uuid, bigint, text) TO {{WORKER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.complete(uuid, bigint, text, text, text, bytea) TO {{WORKER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.reap(text) TO {{WORKER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.confirm_terminated(uuid, bigint, text, jsonb) TO {{WORKER}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.set_global_config(integer, integer, integer, integer, text) TO {{ADMIN}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.set_tenant_quota(uuid, integer, integer, bigint, integer, bigint, integer, text) TO {{ADMIN}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.force_release(uuid, text, text) TO {{ADMIN}};
GRANT EXECUTE ON FUNCTION {{SCHEMA}}.reconcile() TO {{ADMIN}};
