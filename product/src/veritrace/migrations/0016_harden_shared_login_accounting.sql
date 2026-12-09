-- Pre-authentication accounting belongs to the shared admission schema. The
-- application can execute the two routines and has no access to bucket rows.
ALTER TABLE vt.login_accounting SET SCHEMA vt_adm;
REVOKE ALL ON vt_adm.login_accounting FROM PUBLIC, veritrace_app, veritrace_admission_worker;

GRANT CREATE ON SCHEMA vt_adm TO veritrace_definer;
SET LOCAL ROLE veritrace_definer;
ALTER FUNCTION vt.login_accounting_begin(bytea, integer, integer) SET SCHEMA vt_adm;
ALTER FUNCTION vt.login_accounting_finish(bytea, boolean, integer) SET SCHEMA vt_adm;

CREATE OR REPLACE FUNCTION vt_adm.login_accounting_begin(identity bytea, failure_limit integer, window_seconds integer)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    slot integer;
    reserved boolean := false;
    recent timestamptz[];
    exists_account boolean;
    observed_at timestamptz;
BEGIN
    IF octet_length(identity) IS DISTINCT FROM 32 OR failure_limit IS NULL
        OR failure_limit NOT BETWEEN 1 AND 100 OR window_seconds IS NULL OR window_seconds < 1 THEN
        RAISE EXCEPTION 'invalid login accounting parameters';
    END IF;

    -- Contention returns a busy outcome. The caller releases its transaction
    -- before waiting, so same-identity waiters cannot occupy hash slots.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(encode(identity, 'hex'), 1481921613)) THEN
        RETURN NULL;
    END IF;
    observed_at := clock_timestamp();
    SELECT failures INTO recent
    FROM vt_adm.login_accounting
    WHERE identity_sha256 = identity FOR UPDATE;
    exists_account := FOUND;
    IF exists_account AND (SELECT count(*) FROM pg_catalog.unnest(recent) AS failure(at)
        WHERE at > observed_at - make_interval(secs => window_seconds)) >= failure_limit THEN
        RETURN false;
    END IF;

    FOR slot IN 1..4 LOOP
        IF pg_try_advisory_xact_lock(1481921613, slot) THEN
            reserved := true;
            EXIT;
        END IF;
    END LOOP;
    IF NOT reserved THEN RETURN NULL; END IF;

    IF NOT exists_account THEN
        IF NOT pg_try_advisory_xact_lock(1481921613, 0) THEN RETURN NULL; END IF;
        DELETE FROM vt_adm.login_accounting WHERE identity_sha256 IN (
            SELECT identity_sha256 FROM vt_adm.login_accounting
            WHERE expires_at <= observed_at FOR UPDATE SKIP LOCKED
        );
        IF (SELECT count(*) FROM vt_adm.login_accounting) >= 65536 THEN RETURN false; END IF;
        INSERT INTO vt_adm.login_accounting (identity_sha256, expires_at, reservation)
        VALUES (identity, observed_at, pg_current_xact_id());
    ELSE
        UPDATE vt_adm.login_accounting SET reservation = pg_current_xact_id() WHERE identity_sha256 = identity;
    END IF;
    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION vt_adm.login_accounting_finish(identity bytea, failed boolean, window_seconds integer)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE observed_at timestamptz := clock_timestamp();
BEGIN
    IF octet_length(identity) IS DISTINCT FROM 32 OR failed IS NULL OR window_seconds IS NULL OR window_seconds < 1 THEN
        RAISE EXCEPTION 'invalid login accounting parameters';
    END IF;
    IF failed THEN
        UPDATE vt_adm.login_accounting AS account SET
            failures = ARRAY(SELECT at FROM pg_catalog.unnest(account.failures) AS failure(at)
                WHERE at > observed_at - make_interval(secs => window_seconds) ORDER BY at DESC LIMIT 99)
                || observed_at,
            expires_at = observed_at + make_interval(secs => window_seconds), reservation = NULL
        WHERE identity_sha256 = identity AND reservation = pg_current_xact_id();
    ELSE
        DELETE FROM vt_adm.login_accounting WHERE identity_sha256 = identity AND reservation = pg_current_xact_id();
    END IF;
    IF NOT FOUND THEN RAISE EXCEPTION 'missing login accounting reservation'; END IF;
END;
$$;

REVOKE ALL ON FUNCTION vt_adm.login_accounting_begin(bytea, integer, integer),
    vt_adm.login_accounting_finish(bytea, boolean, integer) FROM PUBLIC, veritrace_admission_worker;
GRANT EXECUTE ON FUNCTION vt_adm.login_accounting_begin(bytea, integer, integer),
    vt_adm.login_accounting_finish(bytea, boolean, integer) TO veritrace_app;
RESET ROLE;
REVOKE CREATE ON SCHEMA vt_adm FROM veritrace_definer;
