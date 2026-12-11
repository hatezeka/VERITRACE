#!/usr/bin/env bash
# One authorized genuine product run for the competition record (D-05). Runs from product/ on the
# workstation that hosts the genuine pinned Compellio Registry and the local Anvil chain (Codex Local).
#
#   VERITRACE_GENUINE_WRITE_AUTHORIZATION="<who, when, how many TARs>" \
#     scripts/competition_genuine_run.sh [OUT_DIR]
#
# What it does, in order, and where it stops:
#   1. Preflight (read-only): readiness must report registry UP, genuine_compellio true, batch anchoring false,
#      chain trust PINNED and genesis MATCHES_PIN. Anything else stops before any write.
#   2. scripts/e2e_workflow.py --require-genuine: the product workflow. With batch anchoring disabled it writes
#      exactly one manifest TAR (one Registry CREATE, one chain transaction). No --registry-control, no fault steps.
#      With VERITRACE_GENUINE_TAR_PROFILE=1 it first registers the VERITRACE evidence-manifest TAR profile, and the
#      manifest TAR points to it: exactly two TARs (two CREATEs, two transactions). Authorize two in that case.
#   3. Read-only export of that intent and the independent verify-commitment (anchored profile).
#   4. scripts/genuine_run_record.py: the sanitized publishable record, written only if every check holds.
#
# It never starts, restarts or resets the Registry, Anvil or the database, and never retries a write.
set -euo pipefail

: "${LAB_DIR:?set LAB_DIR to the laboratory directory used by scripts/lab-up.sh}"
: "${VERITRACE_GENUINE_WRITE_AUTHORIZATION:?state the developer authorization for this genuine write}"
BASE="${VERITRACE_BASE:-http://127.0.0.1:8780}"
OUT="${1:-$LAB_DIR/competition-genuine-$(date -u +%Y%m%dT%H%M%SZ)}"
RECORD_DIR="${RECORD_DIR:-../docs/evidence/COMPETITION_GENUINE}"
cd "$(dirname "$0")/.."

[ -e "$OUT" ] && { echo "refusing: $OUT already exists (each run gets a new directory)"; exit 64; }
mkdir -p "$OUT"
printf '%s\n' "$VERITRACE_GENUINE_WRITE_AUTHORIZATION" >"$OUT/AUTHORIZATION.txt"

echo "== 1. preflight (read-only)"
curl -fsS -H 'Host: 127.0.0.1' "$BASE/health/ready" >"$OUT/ready_before.json"
python3 - "$OUT/ready_before.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))["dependencies"]
r, t = d["registry"], d["chain_trust"]
checks = {
    "registry UP": r.get("status") == "UP",
    "genuine_compellio true": r.get("genuine_compellio") is True,
    "batch_anchoring false": r.get("batch_anchoring") is False,
    "migrations CURRENT": d["migrations"]["status"] == "CURRENT",
    "chain_trust PINNED": t.get("status") == "PINNED",
    "genesis MATCHES_PIN": t.get("genesis_observed") == "MATCHES_PIN",
}
for k, v in checks.items():
    print(f"  [{'OK' if v else 'STOP'}] {k}")
print(f"  network: {t.get('network')} [{t.get('confirmation_policy')}, min {t.get('min_confirmations')} confirmations]")
sys.exit(0 if all(checks.values()) else 2)
PY

PROFILE_ARG=()
TARS="one TAR"
if [ "${VERITRACE_GENUINE_TAR_PROFILE:-0}" = "1" ]; then PROFILE_ARG=(--tar-profile); TARS="two TARs: profile + manifest"; fi
echo "== 2. product workflow against the genuine Registry ($TARS)"
set +e
python3 scripts/e2e_workflow.py --base "$BASE" --credentials "$LAB_DIR/credentials.json" \
  --trust "$LAB_DIR/trust.json" --out "$OUT/e2e" --require-genuine ${PROFILE_ARG[@]+"${PROFILE_ARG[@]}"}
E2E_EXIT=$?
set -e
echo "e2e exit=$E2E_EXIT"
[ "$E2E_EXIT" -eq 0 ] || { echo "STOP: the workflow did not pass; report $OUT/e2e/steps.jsonl. No retry."; exit 1; }

echo "== 3. read-only export and independent verification"
IID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["intent_id"])' "$OUT/e2e/summary.json")
TID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tenants"]["lab-alpha"]["tenant_id"])' \
  "$LAB_DIR/credentials.json")
PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" python3 -m veritrace registry export-commitment \
  --tenant-id "$TID" --intent-id "$IID" --out "$OUT/export"
TAR=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tar_id"])' "$OUT/export/intent.json")
set +e
PYTHONPATH=src python3 -s -m veritrace_verify verify-commitment --trust "$LAB_DIR/trust.json" --tar-id "$TAR" \
  --registry-version 1 --payload "$OUT/export/payload.bin" --write-response "$OUT/export/write-response.json" \
  --profile anchored --format json --out "$OUT/verify_commitment.json"
VERIFY_EXIT=$?
set -e
echo "verify-commitment exit=$VERIFY_EXIT"

echo "== 4. sanitized record"
python3 scripts/genuine_run_record.py --e2e "$OUT/e2e" --verify "$OUT/verify_commitment.json" \
  --verify-exit "$VERIFY_EXIT" --out "$RECORD_DIR"
curl -fsS -H 'Host: 127.0.0.1' "$BASE/health/ready" >"$OUT/ready_after.json"
echo "Done. Review $RECORD_DIR/README.md, then commit that directory only (raw outputs stay in $OUT)."
