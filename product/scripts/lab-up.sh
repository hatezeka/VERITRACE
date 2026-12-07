#!/usr/bin/env bash
# Reproducible isolated-laboratory bring-up for the MEC03 competition candidate.
#
#   scripts/lab-up.sh fresh  [--double]     recreate the lab database and data dir, bootstrap, start
#   scripts/lab-up.sh start  [--double]     start services against the existing lab state
#   scripts/lab-up.sh stop
#
# --double starts the labelled Registry/RPC TEST DOUBLE (NOT genuine Compellio) on 26061/28546.
# For the genuine pinned laboratory, omit --double and set in $LAB_DIR/upstream.env:
#   VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060  VERITRACE_RPC_URL=http://127.0.0.1:28545
#   VERITRACE_CHAIN_ID=31337  VERITRACE_UPSTREAM_KIND=GENUINE_LAB
#   VERITRACE_EXPECTED_TAR_CODE_SHA256=<from `veritrace registry pin-code`>
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LAB_DIR="${LAB_DIR:-/var/tmp/veritrace-lab}"
export PYTHONPATH="$HERE/src" VERITRACE_ENV_FILE="$LAB_DIR/app.env"
MODE="${1:-}"; DOUBLE="${2:-}"
PSQL() { su -s /bin/bash postgres -c "/usr/lib/postgresql/16/bin/psql -h $LAB_DIR/pgsock -p 55432 -U postgres -q -v ON_ERROR_STOP=1 $*"; }

stop() {
  pkill -f "veritrace serve" 2>/dev/null || true
  pkill -f "lab/registry_double.py" 2>/dev/null || true
  sleep 1
}

write_env() {
  umask 077
  {
    echo "VERITRACE_DATA_DIR=$LAB_DIR/data"
    echo "VERITRACE_BIND_PORT=8780"
    echo "VERITRACE_VERIFIER_TRUST_FILE=$LAB_DIR/trust.json"
    grep -E "^VERITRACE_DB_(HOST|PORT|NAME|OWNER_PASSWORD|APP_PASSWORD)=" "$LAB_DIR/secrets.env"
    if [ "$DOUBLE" = "--double" ]; then
      echo "VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26061"
      echo "VERITRACE_RPC_URL=http://127.0.0.1:28546"
      echo "VERITRACE_CHAIN_ID=31337"
      echo "VERITRACE_UPSTREAM_KIND=TEST_DOUBLE"
      echo "VERITRACE_EXPECTED_TAR_CODE_SHA256=$(python3 -c 'import hashlib,sys;sys.path.insert(0,"'"$HERE"'/lab");import registry_double as d;print(hashlib.sha256(d.RUNTIME_CODE).hexdigest())')"
    elif [ -f "$LAB_DIR/upstream.env" ]; then
      grep -q "^VERITRACE_UPSTREAM_KIND=GENUINE_LAB$" "$LAB_DIR/upstream.env" || \
        { echo "upstream.env must declare VERITRACE_UPSTREAM_KIND=GENUINE_LAB" >&2; exit 65; }
      cat "$LAB_DIR/upstream.env"
    fi
  } > "$LAB_DIR/app.env"
}

start() {
  if [ "$DOUBLE" = "--double" ]; then
    nohup python3 "$HERE/lab/registry_double.py" > "$LAB_DIR/double.log" 2>&1 &
    sleep 1
  fi
  python3 -m veritrace verifier export-trust --out "$LAB_DIR/trust.json" >/dev/null
  nohup python3 -m veritrace serve > "$LAB_DIR/app.log" 2>&1 &
  for _ in $(seq 1 50); do
    curl -sf -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready >/dev/null && break; sleep 0.2
  done
  curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready; echo
}

case "$MODE" in
  fresh)
    stop
    [ -f "$LAB_DIR/secrets.env" ] || "$HERE/scripts/lab-postgres.sh" init
    "$HERE/scripts/lab-postgres.sh" start
    PSQL -d postgres -c "'DROP DATABASE IF EXISTS veritrace WITH (FORCE)'" \
         -c "'CREATE DATABASE veritrace OWNER veritrace_owner TEMPLATE template0'" \
         -c "'REVOKE ALL ON DATABASE veritrace FROM PUBLIC'" -c "'GRANT CONNECT ON DATABASE veritrace TO veritrace_app'"
    PSQL -d veritrace -c "'REVOKE CREATE ON SCHEMA public FROM PUBLIC'"
    rm -rf "$LAB_DIR/data" "$LAB_DIR/credentials.json"
    write_env
    python3 -m veritrace db migrate
    python3 -m veritrace keys init >/dev/null
    python3 -m veritrace lab bootstrap --credentials-out "$LAB_DIR/credentials.json"
    start ;;
  start) "$HERE/scripts/lab-postgres.sh" start; stop; write_env; start ;;
  stop) stop ;;
  *) echo "usage: $0 fresh|start|stop [--double]" >&2; exit 64 ;;
esac
