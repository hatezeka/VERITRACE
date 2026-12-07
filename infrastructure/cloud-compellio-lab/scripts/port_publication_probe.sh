#!/usr/bin/env bash
# C01-PORT: does this Engine publish a loopback port for a service attached only to an internal network?
# Reproduces the canonical registry-lab/bcbcti-lab pattern with a throwaway project, then removes it.
set -euo pipefail
OUT="${1:?output json}"; D=$(mktemp -d)
PY=python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
cat > "$D/compose.yaml" <<YAML
name: vt-cloudlab-c01-porttest
services:
  internal-published: {image: $PY, pull_policy: never, user: "65534:65534", command: [python, -m, http.server, "8000"], networks: [internal], ports: ["127.0.0.1:18999:8000"]}
  bridge-published:   {image: $PY, pull_policy: never, user: "65534:65534", command: [python, -m, http.server, "8000"], networks: [bridge], ports: ["127.0.0.1:18998:8000"]}
networks: {internal: {internal: true}, bridge: {}}
YAML
(cd "$D" && docker compose up -d >/dev/null 2>&1); sleep 3
probe() { local c; c=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 "http://127.0.0.1:$1/" || true)
  if [[ -z "$c" || "$c" == "000" ]]; then echo refused; else echo "$c"; fi; }
I=$(probe 18999); B=$(probe 18998)
IP=$(docker port vt-cloudlab-c01-porttest-internal-published-1 2>/dev/null | tr '\n' ' '); BP=$(docker port vt-cloudlab-c01-porttest-bridge-published-1 | tr '\n' ' ')
(cd "$D" && docker compose down >/dev/null 2>&1); rm -rf "$D"
python3 -I - "$OUT" "$I" "$B" "$IP" "$BP" "$(docker version --format '{{.Server.Version}}')" <<'PY'
import json, sys, datetime
o, i, b, ip, bp, v = sys.argv[1:]
json.dump({"experiment": "C01-PORT", "at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "engine": v,
           "internalNetworkLoopbackPublish": {"requested": "127.0.0.1:18999:8000", "dockerPort": ip.strip() or "(none)", "hostProbe": i},
           "bridgeNetworkLoopbackPublish": {"requested": "127.0.0.1:18998:8000", "dockerPort": bp.strip(), "hostProbe": b},
           "internalPublicationCreated": i == "200"}, open(o, "w"), indent=2)
print(open(o).read())
PY
