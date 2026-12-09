-- SC-10 / P35. General requests use the existing admission database and
-- runtime role. Their budget has no effect on login or analysis admission.
CREATE TABLE vt_adm.request_bucket (
    caller_hash bytea PRIMARY KEY CHECK (octet_length(caller_hash) = 32),
    tokens double precision NOT NULL CHECK (tokens >= 0),
    observed_at timestamptz NOT NULL,
    full_at timestamptz NOT NULL
);
CREATE INDEX request_bucket_expiry ON vt_adm.request_bucket (full_at);
ALTER TABLE vt_adm.request_bucket ENABLE ROW LEVEL SECURITY;
ALTER TABLE vt_adm.request_bucket FORCE ROW LEVEL SECURITY;
REVOKE ALL ON vt_adm.request_bucket FROM PUBLIC, veritrace_app, veritrace_admission_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON vt_adm.request_bucket TO veritrace_definer;

CREATE FUNCTION vt_adm.take_request(p_caller bytea, p_per_minute integer, p_burst integer, p_max_keys integer)
RETURNS double precision
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, vt_adm, pg_temp AS $$
DECLARE
    saved vt_adm.request_bucket%ROWTYPE;
    seen timestamptz;
    remaining double precision;
    refill double precision;
    delay_seconds double precision := 0;
BEGIN
    IF octet_length(p_caller) IS DISTINCT FROM 32 OR p_per_minute IS NULL OR p_burst IS NULL OR p_max_keys IS NULL
       OR p_per_minute NOT BETWEEN 1 AND 1000000 OR p_burst NOT BETWEEN 1 AND 100000
       OR p_max_keys NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid API quota arguments';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(encode(p_caller, 'hex'), 1481921614));
    SELECT * INTO saved FROM vt_adm.request_bucket WHERE caller_hash = p_caller FOR UPDATE;
    refill := p_per_minute / 60.0;
    seen := clock_timestamp();
    IF NOT FOUND THEN
        PERFORM pg_advisory_xact_lock(1481921614, 0);
        seen := clock_timestamp();
        DELETE FROM vt_adm.request_bucket WHERE caller_hash IN (
            SELECT caller_hash FROM vt_adm.request_bucket WHERE full_at <= seen FOR UPDATE SKIP LOCKED
        );
        IF (SELECT count(*) FROM vt_adm.request_bucket) >= p_max_keys THEN
            RETURN 60.0;
        END IF;
        INSERT INTO vt_adm.request_bucket VALUES
            (p_caller, p_burst - 1, seen, seen + make_interval(secs => 1.0 / refill));
        RETURN 0.0;
    END IF;

    seen := greatest(seen, saved.observed_at);
    remaining := least(p_burst, saved.tokens + extract(epoch FROM seen - saved.observed_at) * refill);
    IF remaining >= 1.0 THEN
        remaining := remaining - 1.0;
    ELSE
        delay_seconds := (1.0 - remaining) / refill;
    END IF;
    UPDATE vt_adm.request_bucket
    SET tokens = remaining, observed_at = seen, full_at = seen + make_interval(secs => (p_burst - remaining) / refill)
    WHERE caller_hash = p_caller;
    RETURN delay_seconds;
END;
$$;

REVOKE ALL ON FUNCTION vt_adm.take_request(bytea, integer, integer, integer) FROM PUBLIC;
GRANT CREATE ON SCHEMA vt_adm TO veritrace_definer;
ALTER FUNCTION vt_adm.take_request(bytea, integer, integer, integer) OWNER TO veritrace_definer;
REVOKE CREATE ON SCHEMA vt_adm FROM veritrace_definer;
SET LOCAL ROLE veritrace_definer;
GRANT EXECUTE ON FUNCTION vt_adm.take_request(bytea, integer, integer, integer) TO veritrace_app;
RESET ROLE;
