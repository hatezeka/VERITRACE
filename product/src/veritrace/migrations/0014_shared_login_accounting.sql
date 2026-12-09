-- A transaction reserves one existing scrypt slot and serializes one submitted
-- identity. Rolling back an interrupted verification leaves prior failures intact.
CREATE TABLE vt.login_accounting (
    identity_sha256 bytea PRIMARY KEY CHECK (octet_length(identity_sha256) = 32),
    failures timestamptz[] NOT NULL DEFAULT '{}' CHECK (cardinality(failures) <= 100),
    expires_at timestamptz NOT NULL,
    reservation xid8
);
CREATE INDEX login_accounting_expiry ON vt.login_accounting (expires_at);
ALTER TABLE vt.login_accounting ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt.login_accounting FORCE ROW LEVEL SECURITY;
REVOKE ALL ON vt.login_accounting FROM PUBLIC, veritrace_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON vt.login_accounting TO veritrace_definer;

CREATE FUNCTION vt.login_accounting_begin(identity bytea, failure_limit integer, window_seconds integer)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, vt AS $$
DECLARE
    slot integer;
    reserved boolean := false;
    recent timestamptz[];
    observed_at timestamptz;
BEGIN
    IF octet_length(identity) IS DISTINCT FROM 32 OR failure_limit IS NULL
        OR failure_limit NOT BETWEEN 1 AND 100 OR window_seconds IS NULL OR window_seconds < 1 THEN
        RAISE EXCEPTION 'invalid login accounting parameters';
    END IF;
    -- The existing F04 laboratory scrypt bound is four concurrent hashes.
    FOR slot IN 1..4 LOOP
        IF pg_try_advisory_xact_lock(1481921613, slot) THEN
            reserved := true;
            EXIT;
        END IF;
    END LOOP;
    IF NOT reserved THEN RETURN NULL; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(encode(identity, 'hex'), 1481921613));
    observed_at := clock_timestamp();
    SELECT failures INTO recent FROM vt.login_accounting WHERE identity_sha256 = identity FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM pg_advisory_xact_lock(1481921613, 0);
        DELETE FROM vt.login_accounting WHERE identity_sha256 IN (
            SELECT identity_sha256 FROM vt.login_accounting WHERE expires_at <= observed_at FOR UPDATE SKIP LOCKED
        );
        -- Retain the previous bound on tracked identities and refuse when it is
        -- exhausted rather than removing still-active credential failures.
        IF (SELECT count(*) FROM vt.login_accounting) >= 65536 THEN RETURN false; END IF;
        INSERT INTO vt.login_accounting (identity_sha256, expires_at, reservation)
        VALUES (identity, observed_at, pg_current_xact_id());
        RETURN true;
    END IF;
    IF (SELECT count(*) FROM unnest(recent) AS failure(at)
        WHERE at > observed_at - make_interval(secs => window_seconds)) >= failure_limit THEN
        RETURN false;
    END IF;
    UPDATE vt.login_accounting SET reservation = pg_current_xact_id() WHERE identity_sha256 = identity;
    RETURN true;
END;
$$;

CREATE FUNCTION vt.login_accounting_finish(identity bytea, failed boolean, window_seconds integer)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, vt AS $$
DECLARE observed_at timestamptz := clock_timestamp();
BEGIN
    IF octet_length(identity) IS DISTINCT FROM 32 OR failed IS NULL OR window_seconds IS NULL OR window_seconds < 1 THEN
        RAISE EXCEPTION 'invalid login accounting parameters';
    END IF;
    IF failed THEN
        UPDATE vt.login_accounting AS account SET
            failures = ARRAY(SELECT at FROM unnest(account.failures) AS failure(at)
                WHERE at > observed_at - make_interval(secs => window_seconds) ORDER BY at DESC LIMIT 99)
                || observed_at,
            expires_at = observed_at + make_interval(secs => window_seconds), reservation = NULL
        WHERE identity_sha256 = identity AND reservation = pg_current_xact_id();
    ELSE
        DELETE FROM vt.login_accounting WHERE identity_sha256 = identity AND reservation = pg_current_xact_id();
    END IF;
    IF NOT FOUND THEN RAISE EXCEPTION 'missing login accounting reservation'; END IF;
END;
$$;

REVOKE ALL ON FUNCTION vt.login_accounting_begin(bytea, integer, integer),
    vt.login_accounting_finish(bytea, boolean, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vt.login_accounting_begin(bytea, integer, integer),
    vt.login_accounting_finish(bytea, boolean, integer) TO veritrace_app;
GRANT CREATE ON SCHEMA vt TO veritrace_definer;
ALTER FUNCTION vt.login_accounting_begin(bytea, integer, integer) OWNER TO veritrace_definer;
ALTER FUNCTION vt.login_accounting_finish(bytea, boolean, integer) OWNER TO veritrace_definer;
REVOKE CREATE ON SCHEMA vt FROM veritrace_definer;
