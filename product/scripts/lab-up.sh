#!/usr/bin/env bash
# Reproducible isolated-laboratory bring-up for the MEC03 competition candidate.
#
#   scripts/lab-up.sh fresh  [--double]     recreate the lab database and data dir, bootstrap, start
#   scripts/lab-up.sh fresh  --registry URL --rpc URL [--expect-genesis 0x..] [--reference-tar URN] [--single-tar]
#                            [--testnet]
#   scripts/lab-up.sh start  [--double]     start services against the existing lab state
#   scripts/lab-up.sh stop
#
# --double starts the labelled Registry/RPC TEST DOUBLE (NOT genuine Compellio) on 26061/28546.
# --registry/--rpc (reviewers, fresh only) use a Registry and RPC you started yourself on loopback. The read-only
# observer (python -m veritrace.registry.upstream_observation) records chain ID, genesis hash and contract code
# identity as LABELLED LABORATORY PINS in $LAB_DIR/upstream.env and $LAB_DIR/upstream-pins.json, prints them, and
# declares GENUINE_LAB only when no TEST DOUBLE signal is observed. Nothing is changed if the observation is refused.
# --single-tar records the operator decision VERITRACE_BATCH_ANCHORING=false (one TAR per evidence manifest, no
# Merkle-batch TARs), which the guarded genuine run requires.
# --testnet (owner decision C6 only) observes with the testnet profile: the local Registry instance is configured
# for Etherlink Shadownet (chain 127823, BlockJump Getting Started Guide v1.1 p.1/p.3), --rpc may be the public node
# https://node.shadownet.etherlink.com, and the pins carry PUBLIC_TESTNET_DEPTH with a minimum confirmation depth
# (not finality). See docs/competition/PUBLIC_TESTNET_RUNBOOK.md.
# $LAB_DIR/bcbcti.env, if present, adds VERITRACE_BCBCTI_* settings only (docs/competition/BCBCTI_SUBMISSION_RUNBOOK.md).
# Alternatively, for the genuine pinned laboratory, omit both and provision $LAB_DIR/upstream.env yourself:
#   VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060  VERITRACE_RPC_URL=http://127.0.0.1:28545
#   VERITRACE_CHAIN_ID=31337  VERITRACE_UPSTREAM_KIND=GENUINE_LAB
#   VERITRACE_EXPECTED_TAR_CODE_SHA256=<from `veritrace registry pin-code`>
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LAB_DIR="${LAB_DIR:-/var/tmp/veritrace-lab}"
export PYTHONPATH="$HERE/src" VERITRACE_ENV_FILE="$LAB_DIR/app.env"
MODE="${1:-}"; [ $# -gt 0 ] && shift
DOUBLE=""; REGISTRY=""; RPC=""; EXPECT_GENESIS=""; REFERENCE_TAR=""; SINGLE_TAR=""; NETWORK="lab"
usage() { echo "usage: $0 fresh|start|stop [--double] | fresh --registry URL --rpc URL [--expect-genesis H]" \
               "[--reference-tar URN] [--single-tar] [--testnet]" >&2; exit 64; }
while [ $# -gt 0 ]; do
  case "$1" in
    --double) DOUBLE="--double"; shift ;;
    --single-tar) SINGLE_TAR=1; shift ;;
    --testnet) NETWORK="testnet"; shift ;;
    --registry|--rpc|--expect-genesis|--reference-tar)
      [ $# -ge 2 ] || usage
      case "$1" in --registry) REGISTRY="$2" ;; --rpc) RPC="$2" ;; --expect-genesis) EXPECT_GENESIS="$2" ;;
                   --reference-tar) REFERENCE_TAR="$2" ;; esac
      shift 2 ;;
    *) usage ;;
  esac
done
if [ -n "$REGISTRY$RPC$EXPECT_GENESIS$REFERENCE_TAR$SINGLE_TAR" ] || [ "$NETWORK" != "lab" ]; then
  # A caller-supplied upstream needs both URLs, excludes the bundled double and is set up only on a fresh lab.
  { [ -n "$REGISTRY" ] && [ -n "$RPC" ] && [ -z "$DOUBLE" ] && [ "$MODE" = "fresh" ]; } || usage
fi
PSQL() { su -s /bin/bash postgres -c "/usr/lib/postgresql/16/bin/psql -h $LAB_DIR/pgsock -p 55432 -U postgres -q -v ON_ERROR_STOP=1 $*"; }

observe_upstream() {
  # Read-only. Refusal (non-loopback URL, unreachable upstream, chain/genesis/code conflict) exits non-zero before
  # the lab database or data directory is touched, and no upstream.env is left behind.
  [ -n "$REGISTRY" ] || return 0
  rm -f "$LAB_DIR/upstream.env" "$LAB_DIR/upstream-pins.json"
  python3 -m veritrace.registry.upstream_observation --registry "$REGISTRY" --rpc "$RPC" \
    --env-out "$LAB_DIR/upstream.env" --record-out "$LAB_DIR/upstream-pins.json" --network "$NETWORK" \
    ${EXPECT_GENESIS:+--expect-genesis "$EXPECT_GENESIS"} ${REFERENCE_TAR:+--reference-tar "$REFERENCE_TAR"}
  if [ -n "$SINGLE_TAR" ]; then
    printf '%s\n' "# Operator decision, not an observation: one TAR per evidence manifest, no Merkle-batch TARs" \
      "VERITRACE_BATCH_ANCHORING=false" >> "$LAB_DIR/upstream.env"
  fi
}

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
    # SC-06 laboratory encryption at rest (LAB_ONLY_NOT_PD04): key outside the data directory, mode 0600.
    # Set VERITRACE_VAULT_PLAINTEXT=1 to keep the earlier plaintext profile.
    if [ "${VERITRACE_VAULT_PLAINTEXT:-0}" != "1" ]; then
      [ -f "$LAB_DIR/vault.key" ] || python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600); os.write(fd, os.urandom(32)); os.close(fd)' "$LAB_DIR/vault.key"
      echo "VERITRACE_VAULT_KEY_FILE=$LAB_DIR/vault.key"
      # PRB-CL-30: a store created with the key holds no legacy plaintext, so plaintext objects are refused
      # there. The marker is written only while the store holds no objects and is kept for later starts.
      stored="$(find "$LAB_DIR/data" -type f \( -path "*/objects/*" -o -path "*/packages/*" \
                -o -path "*/derived/*" \) -print -quit 2>/dev/null || true)"
      if [ ! -f "$LAB_DIR/vault.require-encrypted" ] && [ -z "$stored" ]; then
        : > "$LAB_DIR/vault.require-encrypted"
      fi
      if [ -f "$LAB_DIR/vault.require-encrypted" ]; then echo "VERITRACE_VAULT_REQUIRE_ENCRYPTED=1"; fi
    fi
    grep -E "^VERITRACE_DB_(HOST|PORT|NAME|OWNER_PASSWORD|APP_PASSWORD)=" "$LAB_DIR/secrets.env"
    if [ "$DOUBLE" = "--double" ]; then
      # Identity values of the TEST DOUBLE are simulated; taken from the running double's identity file.
      python3 - "$LAB_DIR/double-identity.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("VERITRACE_REGISTRY_BASE_URL=" + d["registry_url"])
print("VERITRACE_RPC_URL=" + d["rpc_url"])
print("VERITRACE_CHAIN_ID=%d" % d["chain_id"])
print("VERITRACE_UPSTREAM_KIND=TEST_DOUBLE")
print("VERITRACE_GENESIS_HASH=" + d["genesis_hash"])
print("VERITRACE_EXPECTED_TAR_CODE_SHA256=" + d["code_sha256"])
print("VERITRACE_EXPECTED_CREATION_CODE_SHA256=" + d["creation_code_sha256"])
print("VERITRACE_CREATION_CODE_LENGTH=%d" % d["creation_code_length"])
PY
    elif [ -f "$LAB_DIR/upstream.env" ]; then
      grep -Eq "^VERITRACE_UPSTREAM_KIND=(GENUINE_LAB|TEST_DOUBLE)$" "$LAB_DIR/upstream.env" || \
        { echo "upstream.env must declare VERITRACE_UPSTREAM_KIND=GENUINE_LAB or TEST_DOUBLE" >&2; exit 65; }
      for pin in VERITRACE_GENESIS_HASH VERITRACE_EXPECTED_TAR_CODE_SHA256 VERITRACE_EXPECTED_CREATION_CODE_SHA256 \
                 VERITRACE_CREATION_CODE_LENGTH; do
        grep -q "^$pin=" "$LAB_DIR/upstream.env" || echo "WARNING: $pin not pinned; MEC04 commitments will stay" \
          "MANUAL_REVIEW (INDETERMINATE:UNPINNED) and can never be VERIFIED until it is provisioned" >&2
      done
      cat "$LAB_DIR/upstream.env"
    fi
    # v6 analysis worker (ML inference, NLP extraction) through the shared admission queue.
    if [ -f "$LAB_DIR/ai-worker.env" ]; then
      grep -E '^VERITRACE_AI_ADMISSION_WORKER_(USER|PASSWORD)=' "$LAB_DIR/ai-worker.env"
    fi
    if [ -f "$LAB_DIR/bcbcti.env" ]; then
      # Operator-provisioned BCBCTI settings (loopback TAXII base URL, upstream kind, collection profile and, only
      # with a recorded owner authorization, VERITRACE_BCBCTI_WRITE_ENABLED/_WRITE_AUTHORIZATION). Nothing else.
      if grep -Ev '^(#.*|[[:space:]]*|VERITRACE_BCBCTI_[A-Z_]+=.*)$' "$LAB_DIR/bcbcti.env" | grep -q .; then
        echo "bcbcti.env may set VERITRACE_BCBCTI_* keys only" >&2; exit 65
      fi
      grep -E '^VERITRACE_BCBCTI_[A-Z_]+=' "$LAB_DIR/bcbcti.env"
    fi
  } > "$LAB_DIR/app.env"
}

start_double() {
  if [ "$DOUBLE" = "--double" ]; then
    rm -f "$LAB_DIR/double-identity.json"
    nohup python3 "$HERE/lab/registry_double.py" --identity-out "$LAB_DIR/double-identity.json" > "$LAB_DIR/double.log" 2>&1 &
    for _ in $(seq 1 50); do [ -s "$LAB_DIR/double-identity.json" ] && break; sleep 0.1; done
  fi
}

start() {
  # One trust file per tenant: keys are scoped to that tenant only (cross-tenant signer trust is refused).
  tid() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tenants"][sys.argv[2]]["tenant_id"])' \
          "$LAB_DIR/credentials.json" "$1"; }
  python3 -m veritrace verifier export-trust --tenant-id "$(tid lab-alpha)" --out "$LAB_DIR/trust.json" >/dev/null
  python3 -m veritrace verifier export-trust --tenant-id "$(tid lab-bravo)" --out "$LAB_DIR/trust-lab-bravo.json" \
    >/dev/null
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
    observe_upstream
    PSQL -d postgres -c "'DROP DATABASE IF EXISTS veritrace WITH (FORCE)'" \
         -c "'CREATE DATABASE veritrace OWNER veritrace_owner TEMPLATE template0'" \
         -c "'REVOKE ALL ON DATABASE veritrace FROM PUBLIC'" -c "'GRANT CONNECT ON DATABASE veritrace TO veritrace_app'"
    PSQL -d veritrace -c "'REVOKE CREATE ON SCHEMA public FROM PUBLIC'"
    "$HERE/scripts/lab-postgres.sh" ai-worker
    rm -rf "$LAB_DIR/data" "$LAB_DIR/credentials.json" "$LAB_DIR/vault.require-encrypted"
    start_double
    write_env
    python3 -m veritrace db migrate
    python3 -m veritrace lab bootstrap --credentials-out "$LAB_DIR/credentials.json"
    python3 -m veritrace admission configure-lab --tenant lab-alpha --tenant lab-bravo
    start
    [ -z "$REGISTRY" ] || echo "Laboratory pins and their provenance: $LAB_DIR/upstream-pins.json" ;;
  start) "$HERE/scripts/lab-postgres.sh" start; stop; start_double; write_env; start ;;
  stop) stop ;;
  *) usage ;;
esac
