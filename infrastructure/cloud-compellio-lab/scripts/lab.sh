#!/usr/bin/env bash
# VERITRACE isolated cloud Compellio laboratory controller (CLAUDE.CORE.COMPELLIO.01).
#
#   lab.sh preflight            record host, Docker and image-digest facts (read-only)
#   lab.sh up                   start Anvil + Registry (DCAP.Web), fund an ephemeral signer
#   lab.sh integrated           additionally start BCBCTI against the lab Registry
#   lab.sh evaluate SCRIPT ...  run an evaluator script inside the internal network
#   lab.sh cast ARGS...         read-only cast command against the lab chain (independent reads)
#   lab.sh chain-stop|chain-start  stop/start only the lab chain (C01-R11 outage check)
#   lab.sh snapshot-cti DIR     read-only copy of the BCBCTI data volume (artifact verification)
#   lab.sh leak-scan            confirm the signer key never reached the evidence directory
#   lab.sh status               show this project's containers, volumes and network
#   lab.sh logs SERVICE         print one service's logs
#   lab.sh down                 stop and remove this project's containers + network, KEEP volumes
#   lab.sh destroy --yes        also remove this project's three named volumes and the state dir
#
# Safety properties:
#  * Only Compose project "vt-cloudlab-c01" is touched. No prune, no global cleanup.
#  * Images are referenced by digest and never pulled implicitly (pull_policy: never).
#  * The signer key is generated per lab instance, stored outside the repository in
#    $VT_LAB_STATE_DIR/secret.env (mode 600), funded only on local chain 31337, and is
#    never written to evidence. It is not one of Anvil's public default development keys.
#  * No host port is published; probes run from containers on the internal network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="${VT_LAB_PROJECT:-vt-cloudlab-c01}"   # override only for an independent re-run
NETWORK="${PROJECT}_lab"
FOUNDRY=ghcr.io/foundry-rs/foundry@sha256:aff5d1fa078d4b90f5b91f22f9476f3766da5e7a398abeefe35c0951b8bde067
STATE="${VT_LAB_STATE_DIR:-${TMPDIR:-/tmp}/${PROJECT}}"
EVIDENCE="${VT_LAB_EVIDENCE_DIR:-${STATE}/evidence}"
SECRET="${STATE}/secret.env"
FUND_WEI=0x56BC75E2D63100000   # 100 ETH on the local development chain only

log() { printf '[lab] %s\n' "$*" >&2; }

ensure_state() {
  umask 077
  mkdir -p "$STATE" "$EVIDENCE"
  chmod 700 "$STATE"
  # The evaluator runs as nobody (65534) and must write evidence there.
  chown 65534:65534 "$EVIDENCE" 2>/dev/null || chmod 777 "$EVIDENCE"
  if [[ ! -s "$SECRET" ]]; then
    log "generating ephemeral lab signer (offline container, no network)"
    docker run --rm --network none --entrypoint cast "$FOUNDRY" wallet new --json \
      | python3 -I -c 'import json,sys; w=json.load(sys.stdin)[0]; print("VT_LAB_SIGNER_KEY="+w["private_key"]); print("VT_LAB_SIGNER_ADDRESS="+w["address"])' \
      > "$SECRET"
    chmod 600 "$SECRET"
  fi
}

load_secret() { set -a; . "$SECRET"; set +a; export VT_LAB_EVIDENCE_DIR="$EVIDENCE"; }

compose() { (cd "$HERE" && docker compose -p "$PROJECT" -f compose.yaml "$@"); }

lab_cast() {
  docker run --rm --network "$NETWORK" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --entrypoint cast "$FOUNDRY" "$@"
}

wait_for() { # service, log pattern, seconds
  local i
  for ((i = 0; i < $3; i++)); do
    if compose logs --no-color "$1" 2>/dev/null | grep -q -- "$2"; then return 0; fi
    sleep 1
  done
  log "timeout waiting for $1"; return 1
}

preflight() {
  local out="${EVIDENCE}/PREFLIGHT.json"
  python3 -I - "$out" <<'PY'
import json, os, shutil, subprocess, sys, datetime
def run(*a):
    p = subprocess.run(a, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else f"ERROR rc={p.returncode}: {p.stderr.strip()[:200]}"
mem = {l.split(':')[0]: int(l.split()[1]) for l in open('/proc/meminfo') if l.split(':')[0] in ('MemTotal', 'MemAvailable')}
du = shutil.disk_usage('/var/lib/docker' if os.path.isdir('/var/lib/docker') else '/')
images = {
 "dcap-web": "ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7",
 "bcbcti": "ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d",
 "foundry": "ghcr.io/foundry-rs/foundry@sha256:aff5d1fa078d4b90f5b91f22f9476f3766da5e7a398abeefe35c0951b8bde067",
 "evaluator-python": "python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"}
rec = {"recordedAtUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "cpuCount": os.cpu_count(), "memTotalKiB": mem["MemTotal"], "memAvailableKiB": mem["MemAvailable"],
       "dockerStorageFreeBytes": du.free,
       "dockerServer": run("docker", "version", "--format", "{{.Server.Version}}"),
       "composeVersion": run("docker", "compose", "version", "--short"),
       "storageDriver": run("docker", "info", "--format", "{{.Driver}}"),
       "cgroupVersion": run("docker", "info", "--format", "{{.CgroupVersion}}"),
       "images": {k: {"reference": v, "localRepoDigests": run("docker", "image", "inspect", v, "--format", "{{json .RepoDigests}}")} for k, v in images.items()}}
json.dump(rec, open(sys.argv[1], "w"), indent=2)
print(json.dumps(rec, indent=2))
PY
}

cmd="${1:-}"; shift || true
case "$cmd" in
  preflight) ensure_state; preflight ;;
  up)
    ensure_state; load_secret
    compose up -d ethereum
    wait_for ethereum "Listening on" 60
    for _ in $(seq 30); do lab_cast block-number --rpc-url http://ethereum:8545 >/dev/null 2>&1 && break; sleep 1; done
    if [[ "$(lab_cast balance --rpc-url http://ethereum:8545 "$VT_LAB_SIGNER_ADDRESS")" == "0" ]]; then
      log "funding lab signer $VT_LAB_SIGNER_ADDRESS on chain 31337"
      lab_cast rpc --rpc-url http://ethereum:8545 anvil_setBalance "$VT_LAB_SIGNER_ADDRESS" "$FUND_WEI" >/dev/null
    else
      log "lab signer already funded (restart of an existing lab state; chain state untouched)"
    fi
    [[ "$(lab_cast chain-id --rpc-url http://ethereum:8545)" == "31337" ]] || { log "unexpected chain id"; exit 1; }
    compose up -d registry-api
    wait_for registry-api "Now listening on" 90
    log "registry and chain are up (no host ports published)" ;;
  integrated)
    ensure_state; load_secret
    compose --profile integrated up -d bcbcti
    wait_for bcbcti "Now listening on" 120
    log "bcbcti is up" ;;
  evaluate)
    ensure_state; load_secret
    script="${1:?script name}"; shift
    compose --profile evaluate run --rm --no-deps evaluator python -I "scripts/${script}" "$@" ;;
  cast) ensure_state; lab_cast "$@" ;;
  chain-stop)   # lab chain only: used by the C01-R11 dependency-outage check (not a mid-write interruption)
    ensure_state; load_secret; compose stop --timeout 30 ethereum ;;
  chain-start)
    ensure_state; load_secret; compose start ethereum
    for _ in $(seq 60); do lab_cast block-number --rpc-url http://ethereum:8545 >/dev/null 2>&1 && break; sleep 1; done
    lab_cast block-number --rpc-url http://ethereum:8545 ;;
  snapshot-cti)   # read-only copy of the BCBCTI data volume for host-side artifact verification
    dest="${1:?destination directory}"; mkdir -p "$dest"
    cid=$(docker create --network none -v "${PROJECT}_bcbcti-data:/data:ro" --entrypoint true "$FOUNDRY")
    docker cp -q "$cid:/data" "$dest/"; docker rm "$cid" >/dev/null; log "copied to $dest/data" ;;
  leak-scan)      # fail if the signer key appears anywhere in the evidence directory
    ensure_state; load_secret
    if grep -R -q -i -F -e "${VT_LAB_SIGNER_KEY#0x}" "$EVIDENCE"; then log "SIGNER KEY FOUND IN EVIDENCE"; exit 1; fi
    log "no signer key material in $EVIDENCE" ;;
  status) ensure_state; load_secret; compose --profile integrated --profile evaluate ps -a; docker volume ls --filter "label=com.docker.compose.project=${PROJECT}"; docker network ls --filter "name=${NETWORK}" ;;
  logs) ensure_state; load_secret; compose logs --no-color "${1:?service}" ;;
  down)
    ensure_state; load_secret
    compose --profile integrated --profile evaluate down --remove-orphans --timeout 30
    log "containers and network removed; volumes kept (use destroy --yes to remove them)" ;;
  destroy)
    [[ "${1:-}" == "--yes" ]] || { log "refusing: pass --yes to remove this project's volumes"; exit 2; }
    ensure_state; load_secret
    compose --profile integrated --profile evaluate down --volumes --remove-orphans --timeout 30
    rm -f "$SECRET"
    log "project volumes and signer removed; evidence kept at $EVIDENCE" ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
