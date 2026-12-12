#!/usr/bin/env bash
# VERITRACE isolated-laboratory PostgreSQL 16 cluster (loopback only, SCRAM-SHA-256).
#
# Usage: lab-postgres.sh init|start|stop|status|ai-worker   (LAB_DIR defaults to /var/tmp/veritrace-lab)
#
# Creates three roles (no superuser, no BYPASSRLS except the NOLOGIN definer):
#   veritrace_owner    LOGIN  owns the schema, runs migrations only
#   veritrace_app      LOGIN  runtime DML, always subject to row-level security
#   veritrace_definer  NOLOGIN BYPASSRLS, owns narrowly scoped SECURITY DEFINER functions
# Generated passwords are written to $LAB_DIR/secrets.env (mode 0600), never to the repository.
set -euo pipefail

LAB_DIR="${LAB_DIR:-/var/tmp/veritrace-lab}"
PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
PG_PORT="${VERITRACE_DB_PORT:-55432}"
PG_DATA="$LAB_DIR/pgdata"
PG_SOCK="$LAB_DIR/pgsock"
PG_USER="${PG_OS_USER:-postgres}"
DB_NAME="${VERITRACE_DB_NAME:-veritrace}"

as_pg() {
  if [ "$(id -un)" = "$PG_USER" ]; then "$@"; else su -s /bin/bash "$PG_USER" -c "$(printf '%q ' "$@")"; fi
}

cmd_init() {
  if [ -e "$PG_DATA/PG_VERSION" ]; then echo "cluster already initialized at $PG_DATA"; exit 0; fi
  mkdir -p "$LAB_DIR" "$PG_SOCK"
  chown "$PG_USER" "$LAB_DIR" "$PG_SOCK"; chmod 0700 "$PG_SOCK"
  as_pg "$PG_BIN/initdb" -D "$PG_DATA" -U postgres --auth-local=peer --auth-host=scram-sha-256 \
        --encoding=UTF8 --locale=C.UTF-8 --data-checksums >/dev/null
  cat >>"$PG_DATA/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $PG_PORT
unix_socket_directories = '$PG_SOCK'
unix_socket_permissions = 0700
password_encryption = 'scram-sha-256'
log_connections = on
log_statement = 'ddl'
CONF
  cat >"$PG_DATA/pg_hba.conf" <<HBA
local   all   postgres                 peer
host    $DB_NAME,${DB_NAME}_test,${DB_NAME}_upgrade  veritrace_owner,veritrace_app  127.0.0.1/32  scram-sha-256
host    ${DB_NAME}_test  vt_ml_qualification_worker  127.0.0.1/32  scram-sha-256
HBA
  cmd_start
  local owner_pw app_pw
  owner_pw="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
  app_pw="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
  as_pg "$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -v ON_ERROR_STOP=1 -q -d postgres <<SQL
CREATE ROLE veritrace_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$owner_pw';
CREATE ROLE veritrace_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$app_pw';
CREATE ROLE veritrace_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
CREATE ROLE veritrace_admission_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT veritrace_definer TO veritrace_owner WITH INHERIT FALSE, SET TRUE;
CREATE DATABASE $DB_NAME OWNER veritrace_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE $DB_NAME FROM PUBLIC;
GRANT CONNECT ON DATABASE $DB_NAME TO veritrace_app;
\c $DB_NAME
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
  umask 077
  cat >"$LAB_DIR/secrets.env" <<ENV
VERITRACE_DB_HOST=127.0.0.1
VERITRACE_DB_PORT=$PG_PORT
VERITRACE_DB_NAME=$DB_NAME
VERITRACE_DB_OWNER_USER=veritrace_owner
VERITRACE_DB_OWNER_PASSWORD=$owner_pw
VERITRACE_DB_APP_USER=veritrace_app
VERITRACE_DB_APP_PASSWORD=$app_pw
ENV
  echo "initialized; credentials in $LAB_DIR/secrets.env"
}

# v6: login for the analysis worker (ML inference, NLP extraction). It holds the runtime role and the admission
# worker role, nothing else; a fresh password is generated on every call and written to $LAB_DIR/ai-worker.env.
cmd_ai_worker() {
  local pw
  pw="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
  grep -q "veritrace_ai_worker" "$PG_DATA/pg_hba.conf" || {
    echo "host    $DB_NAME  veritrace_ai_worker  127.0.0.1/32  scram-sha-256" >> "$PG_DATA/pg_hba.conf"
    as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" reload >/dev/null
  }
  as_pg "$PG_BIN/psql" -h "$PG_SOCK" -p "$PG_PORT" -U postgres -v ON_ERROR_STOP=1 -q -d postgres <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veritrace_ai_worker') THEN
    CREATE ROLE veritrace_ai_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END \$\$;
ALTER ROLE veritrace_ai_worker PASSWORD '$pw';
GRANT veritrace_app, veritrace_admission_worker TO veritrace_ai_worker;
GRANT CONNECT ON DATABASE $DB_NAME TO veritrace_ai_worker;
SQL
  umask 077
  printf '%s\n' "VERITRACE_AI_ADMISSION_WORKER_USER=veritrace_ai_worker" \
    "VERITRACE_AI_ADMISSION_WORKER_PASSWORD=$pw" > "$LAB_DIR/ai-worker.env"
  echo "analysis worker login ready; credentials in $LAB_DIR/ai-worker.env"
}

cmd_start() {
  if as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" status >/dev/null 2>&1; then echo "already running"; return; fi
  as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" -l "$LAB_DIR/postgres.log" -w start >/dev/null
  echo "started on 127.0.0.1:$PG_PORT"
}

cmd_stop() { as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" -m fast -w stop >/dev/null && echo "stopped"; }
cmd_status() { as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" status; }

case "${1:-}" in
  init) cmd_init ;; start) cmd_start ;; stop) cmd_stop ;; status) cmd_status ;; ai-worker) cmd_ai_worker ;;
  *) echo "usage: $0 init|start|stop|status|ai-worker" >&2; exit 64 ;;
esac
