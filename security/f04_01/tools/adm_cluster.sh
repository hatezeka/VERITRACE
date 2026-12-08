#!/usr/bin/env bash
# Dedicated, disposable PostgreSQL 16 cluster for F04.01 qualification (loopback, SCRAM, own port).
# It is separate from the product laboratory cluster so outage tests can stop it without side effects.
# Usage: adm_cluster.sh init|start|stop|status|destroy     (ADM_DIR, ADM_PORT override defaults)
set -euo pipefail
ADM_DIR=${ADM_DIR:-/var/tmp/veritrace-f0401-pg}
ADM_PORT=${ADM_PORT:-55442}
BIN=$(ls -d /usr/lib/postgresql/16/bin | head -1)
asp() { su -s /bin/bash postgres -c "$*"; }
case "${1:-status}" in
  init)
    [ -d "$ADM_DIR/data" ] && { echo "exists: $ADM_DIR"; exit 0; }
    mkdir -p "$ADM_DIR/sock"; chown -R postgres:postgres "$ADM_DIR"; chmod 700 "$ADM_DIR"
    asp "$BIN/initdb -D $ADM_DIR/data -U postgres -A peer --auth-host=scram-sha-256 -E UTF8 --no-instructions >/dev/null"
    cat >> "$ADM_DIR/data/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $ADM_PORT
unix_socket_directories = '$ADM_DIR/sock'
max_connections = 120
shared_buffers = 128MB
log_lock_waits = on
deadlock_timeout = '200ms'
CONF
    "$0" start ;;
  start)  asp "$BIN/pg_ctl -D $ADM_DIR/data -l $ADM_DIR/server.log -w start >/dev/null"; echo "started :$ADM_PORT" ;;
  stop)   asp "$BIN/pg_ctl -D $ADM_DIR/data -m fast -w stop >/dev/null"; echo "stopped" ;;
  status) asp "$BIN/pg_ctl -D $ADM_DIR/data status" | head -1 ;;
  destroy) "$0" stop || true; rm -rf "$ADM_DIR"; echo "destroyed" ;;
  psql)   shift; asp "$BIN/psql -h $ADM_DIR/sock -p $ADM_PORT -U postgres -v ON_ERROR_STOP=1 $*" ;;
  *) echo "usage: $0 init|start|stop|status|destroy|psql" >&2; exit 2 ;;
esac
