#!/usr/bin/env bash
# Rehearsal of the MEC04 handoff calibration procedure (TEST DOUBLE). Mirrors handoff §4 commands.
set -euo pipefail
cd "$1"                                   # product directory of the clean candidate clone
LAB_DIR=/var/tmp/veritrace-lab
B=http://127.0.0.1:8780
J() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
C=$LAB_DIR/credentials.json
pw() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['tenants']['lab-alpha']['principals'][sys.argv[2]]['password'])" "$C" "$1"; }
tok() { curl -sf -H 'Host: 127.0.0.1' -H 'Content-Type: application/json' \
          -d "{\"tenant\":\"lab-alpha\",\"username\":\"$1\",\"password\":\"$(pw "$1")\"}" $B/api/v1/auth/login | J 'd["token"]'; }

echo "== readiness (batch anchoring must be false)"
curl -sf -H 'Host: 127.0.0.1' $B/health/ready | J 'd["dependencies"]["registry"]["batch_anchoring"], d["dependencies"]["chain_trust"]["pins"]'

F=$(tok forensic); K=$(tok custodian)
EID=$(printf 'SYNTHETIC CALIBRATION %s\n' "$(date -u +%FT%TZ)" | curl -sf -H 'Host: 127.0.0.1' -H "Authorization: Bearer $F" \
      -H "Idempotency-Key: calib-$(date +%s)" --data-binary @- \
      "$B/api/v1/evidence?source_id=calibration&media_type=text/plain" | J 'd["evidence_id"]')
for _ in $(seq 1 60); do
  [ "$(curl -sf -H 'Host: 127.0.0.1' -H "Authorization: Bearer $K" $B/api/v1/evidence/$EID | J 'd["state"]')" = PUBLISHED ] && break
  sleep 1
done
IID=$(curl -sf -X POST -H 'Host: 127.0.0.1' -H "Authorization: Bearer $K" $B/api/v1/evidence/$EID/commitments | J 'd["intent_id"]')
for _ in $(seq 1 60); do
  S=$(curl -sf -H 'Host: 127.0.0.1' -H "Authorization: Bearer $K" $B/api/v1/registry/intents/$IID | J 'd["state"]')
  case "$S" in VERIFIED|INVALID|REJECTED|MANUAL_REVIEW) break;; esac; sleep 1
done
curl -sf -H 'Host: 127.0.0.1' -H "Authorization: Bearer $K" $B/api/v1/registry/intents/$IID > $LAB_DIR/calibration_intent_before.json
echo "== calibration intent: $(J 'd["state"], d["reason"], d["tar_id"]' < $LAB_DIR/calibration_intent_before.json)"
echo "$EID $IID" > $LAB_DIR/calibration_ids.txt
