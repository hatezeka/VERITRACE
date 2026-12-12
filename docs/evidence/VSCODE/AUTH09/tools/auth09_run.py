"""AUTH-09 (Etherlink Shadownet, TAR Profile, through the loopback receipt relay) in the OUTBOUND fixture variant.
Derived from auth07_run.py (kept unchanged as the AUTH-07 history): same outbound variant, key handling, distro, image
rootfs, provenance clone and record handling. Differences from AUTH-07, all from the AUTH-09 text and VSCODE_V5_PROMPT
step 6: tag veritrace-challenge3-submission-v5 and its IO5-tested product tree; RECORD_DIR
../docs/evidence/COMPETITION_TESTNET_V5; marker GENUINE_RUN_ATTEMPTED_AUTH09; the wallet must be at the nonce
observed in the read-only preflight before the authorization (--expect-nonce, recorded; 2 after AUTH-07); the AUTH-07
and AUTH-08 records and markers join the protected state; and the receipt relay:

  * infrastructure/compellio/testnet/receipt_relay.py of the candidate commit is staged next to registry_testnet.py
    and started FIRST, inside the namespace: `receipt_relay.py --port 26545 --log <run tmpfs>/relay.jsonl`
    (127.0.0.1 only; forwards every request once, unchanged; only holds a null eth_getTransactionReceipt answer for
    up to 120 s);
  * the Registry's environment is registry_environment(..., blockchain_url="http://127.0.0.1:26545/");
  * VERITRACE's own reads do not use the relay: lab-up.sh --rpc stays https://node.shadownet.etherlink.com;
  * relay.jsonl (method, seconds held, polls, upstream status; no parameter except a receipt's transaction hash) is
    returned with the record.

The rehearsal adds read-only relay probes against the public node (no key, no write): eth_chainId through the relay,
eth_getTransactionReceipt of the AUTH-07 transaction through the relay (mined: answered at once), and the receipt of a
random, never-sent hash through a second relay with --hold 3 (held about 3 s, then the node's null is returned). The
throwaway-key Registry probe also points at the relay.

    py -3.14 -B auth09_run.py LABEL --commit veritrace-challenge3-submission-v5 --suite testnet-rehearsal
    py -3.14 -B auth09_run.py LABEL --commit veritrace-challenge3-submission-v5 --suite testnet-genuine \
        --authorization-file AUTH09.txt --key-file <key file outside the repository> --expect-nonce 2

Why the variant has outbound network access: AUTH-09 is a run on the public Etherlink Shadownet testnet. The
Registry must reach https://node.shadownet.etherlink.com to write, and the product's observer, binding and the
independent verifier must read it. That is impossible inside `unshare --net` (loopback only; PUBLIC_TESTNET_RUNBOOK
"Where it can run"). The variant (outbound.py) keeps the fixture guard, `unshare --pid --mount` and the tmpfs, and
drops `--net`. Its egress sampler records every established TCP connection of the run's processes; the expected
non-loopback peers are node.shadownet.etherlink.com:443 only (DNS goes to the WSL resolver).

Registry: the pinned ghcr.io/compellio/dcap-web@sha256:3784b77c... from its digest-verified image rootfs, as user
1654, with the environment of infrastructure/compellio/testnet/registry_testnet.py `registry_environment`
(AUTH-09: DCAP__BlockchainUrl http://127.0.0.1:26545/, the receipt relay in front of
https://node.shadownet.etherlink.com; DCAP__BlockchainId 127823; 127.0.0.1:26060). The
image has no /etc/resolv.conf; the distro's is copied into the rootfs (what a container runtime does).

Key handling (testnet-genuine): the key file stays outside the repository. The harness reads it with
registry_testnet.read_key, never prints or records it, and appends it to the staged archive WITHOUT a digest
entry. Inside the namespace it is moved at once to a 0700 tmpfs directory outside registry_testnet's ROOT, read by
a launcher that passes it to the Registry ONLY through the Registry's process environment, the Registry log is
checked with log_leaks_key, and the file is deleted. Before anything is written to disk, the harness checks the
whole returned output, including the private archive, for the key (hex, with and without 0x); a hit stops the run
from writing that output.

testnet-rehearsal: an in-namespace read-only eth_chainId from the public node (proves the variant's egress), the
Registry rootfs started against Shadownet with a THROWAWAY key generated in the namespace (never funded: it cannot
pay for any write) to show DNS/TLS from the rootfs and the leak check, then lab/registry_double.py --chain-id 127823
--block-interval 1 --log-range-cap 500 --premine 1200 as the upstream: lab-up.sh fresh ... --testnet --single-tar, the guarded script must refuse at
its preflight with 0 TAR posts, then the procedure with --tar-profile and a --rehearsal record in the tmpfs.
testnet-genuine (AUTH-09, once; marker GENUINE_RUN_ATTEMPTED_AUTH09): lab-up.sh fresh --registry
http://127.0.0.1:26060 --rpc https://node.shadownet.etherlink.com --testnet --single-tar (no --expect-genesis: the
genesis is trust on first use, a recorded limitation), then competition_genuine_run.sh with
VERITRACE_GENUINE_TAR_PROFILE=1 and RECORD_DIR=../docs/evidence/COMPETITION_TESTNET_V5. The wallet's nonce and
balance are read (read-only, from Windows) before and after; AUTH-09 allows at most 2 contract creations.
"""

import argparse
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import auth03_run as a3  # noqa: E402  (imports vscode_run: pinned-input checks run on import)
import outbound  # noqa: E402

vr, fixture = a3.vr, a3.fixture
WP8, RUNS, HARNESS = a3.WP8, a3.RUNS, a3.HARNESS
CAMPAIGN_DIR = RUNS / "evidence" / "AUTH09"
MARKER = CAMPAIGN_DIR / "GENUINE_RUN_ATTEMPTED_AUTH09"
PROTECTED = ("WP8", "AUTH03", "AUTH04", "AUTH05", "AUTH06", "AUTH07", "AUTH08")
OTHER_MARKERS = [RUNS / "evidence" / n / f"GENUINE_RUN_ATTEMPTED_{n}" for n in PROTECTED[1:]]
V5_TAG = "veritrace-challenge3-submission-v5"
TESTED_PRODUCT_TREE = "c7abf8c3a03fa63374d283c0a229e90ad6d77201"  # INTEGRATION_V5 (IO5_*)
AUTH09_PREFIX = "AUTH-09 (owner Hata Zeka, 2026-12-12):"
RECORD_REL = "../docs/evidence/COMPETITION_TESTNET_V5"
WALLET = "0x6a974aa27ffb3979649d6dae3534ce42d5585a3f"
# The nonce guard (AUTH-07: a constant 1) is now --expect-nonce: the value observed in the read-only preflight before
# the authorization (VSCODE_V5_PROMPT step 6: 2 after AUTH-04 and AUTH-07), recorded in the evidence.
TESTNET_REL = "infrastructure/compellio/testnet/registry_testnet.py"
RELAY_REL = "infrastructure/compellio/testnet/receipt_relay.py"
RELAY_PORT = 26545
AUTH07_TX = "0x192689dd47259bc87f4469b0b2258d38aab2a52afcc30d6407947f1bce5b943d"  # mined, block 7801841

BLOCK = r'''if test "$COMPONENT_SUITE" = testnet-genuine || test "$COMPONENT_SUITE" = testnet-rehearsal; then
    command -v curl >/dev/null
    code=0
    G="$run_dir/glab"
    W="$run_dir/wp8"
    mkdir -p "$G"
    mount -t tmpfs -o size=900m,mode=0755 tmpfs "$G"
    mkdir -m 0700 "$G/key"
    if test -e "$run_dir/k/shadownet.key"; then
        install -m 0400 "$run_dir/k/shadownet.key" "$G/key/key"; rm -f "$run_dir/k/shadownet.key"
    fi
    upstream_pids=""
    note() { printf '%s\n' "$*" >> "$G/steps.txt"; }
    TN="$W/tn/infrastructure/compellio/testnet"
    (cd "$W/registry-image" && sha256sum -c ../registry-image.sha256 >/dev/null) || code=10
    (umask 022 && python -B "$W/extract_layers.py" "$W/registry-image" "$G/rootfs") > "$G/extract.json" || code=12
    mkdir -p "$G/rootfs/data" "$G/rootfs/tmp" "$G/rootfs/proc" "$G/rootfs/dev"
    chmod 0777 "$G/rootfs/data"; chmod 1777 "$G/rootfs/tmp"
    test ! -e "$G/rootfs/etc/resolv.conf" || code=19
    install -m 0644 /etc/resolv.conf "$G/rootfs/etc/resolv.conf" || code=19
    cp /etc/resolv.conf "$G/resolv.conf.copied"
    mount -t proc proc "$G/rootfs/proc" || code=16
    mount --rbind /dev "$G/rootfs/dev" || code=17
    unshare --help | grep -q -- --setuid || code=13
    reg_env=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
             DOTNET_RUNNING_IN_CONTAINER=true DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true)
    env -i "${reg_env[@]}" unshare --root="$G/rootfs" --wd=/app --setuid=1654 --setgid=1654 \
        dotnet --list-runtimes > "$G/dotnet-runtimes.txt" 2>&1 || code=14
    test -f "$G/rootfs/app/Compellio.DCAP.Web.dll" || code=15
    PROV="$W/provenance.git"
    note "provenance $(git --version 2>&1 | tr ' ' '_') head=$(GIT_DIR="$PROV" git rev-parse HEAD 2>&1 | head -1) tree=$(GIT_DIR="$PROV" git rev-parse HEAD:product 2>&1 | head -1)"
    note "static_checks code=$code"
    getent ahostsv4 node.shadownet.etherlink.com | awk '{print $1}' | sort -u > "$G/shadownet-ips.txt" || true
    note "shadownet_resolved ips=$(tr '\n' ',' < "$G/shadownet-ips.txt")"
    egress_start
    # AUTH-09: the loopback receipt relay starts FIRST (127.0.0.1:26545); the Registry's chain URL points at it.
    relay_pid=""
    if test "$code" = 0; then
        python -B "$TN/receipt_relay.py" --port 26545 --log "$G/relay.jsonl" > "$G/relay.stdout" 2>&1 &
        relay_pid=$!
        upstream_pids="$upstream_pids $relay_pid"
        for _ in $(seq 1 100); do
            python -B -c 'import socket;socket.create_connection(("127.0.0.1",26545),0.2)' 2>/dev/null && break; sleep 0.1
        done
        note "relay_started port=26545 listening=$(ss -H -ltn | awk '{print $4}' | grep -cx '127.0.0.1:26545') pid_alive=$(kill -0 "$relay_pid" 2>/dev/null && echo 1 || echo 0)"
    fi
    # Launcher: the key goes to the Registry only through its process environment (registry_environment).
    launch_registry() {
        python -B - "$TN" "$1" "$G" "${reg_env[@]}" <<'LAUNCH'
import os, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import registry_testnet as rt
key_file, g = Path(sys.argv[2]), Path(sys.argv[3])
base = dict(item.split("=", 1) for item in sys.argv[4:])
key = rt.read_key(key_file)
env = rt.registry_environment(base, key, Path("/data"), blockchain_url="http://127.0.0.1:26545/")
assert env["DCAP__BlockchainUrl"] == "http://127.0.0.1:26545/" and env["DCAP__BlockchainId"] == "127823"
log = open(g.parent / "registry.private.log", "wb")
p = subprocess.Popen(["unshare", f"--root={g}/rootfs", "--wd=/app", "--setuid=1654", "--setgid=1654", "dotnet",
                      "Compellio.DCAP.Web.dll"], env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
print(p.pid)
LAUNCH
    }
    if test "$code" = 0 && test "$COMPONENT_SUITE" = testnet-genuine; then
        test -s "$G/key/key" || code=20
        REG_PID=$(launch_registry "$G/key/key") || code=21
        upstream_pids="$upstream_pids $REG_PID"
        python -B "$W/glab.py" wait-http http://127.0.0.1:26060/swagger/v1/swagger.json 180 || code=23
        leak=$(python -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import registry_testnet as rt; from pathlib import Path
print(rt.log_leaks_key(Path(sys.argv[2]), rt.read_key(Path(sys.argv[3]))))' "$TN" "$run_dir/registry.private.log" "$G/key/key") || leak=ERR
        test "$leak" = False || code=24
        rm -f "$G/key/key"
        note "registry_started code=$code log_leaks_key=$leak key_file_deleted=$(test -e "$G/key/key" && echo no || echo yes)"
        REGISTRY=http://127.0.0.1:26060; RPC=https://node.shadownet.etherlink.com
    elif test "$code" = 0; then
        chain=$(python -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import registry_testnet as rt
print(int(rt.rpc(rt.SHADOWNET_RPC, "eth_chainId", []), 16))' "$TN" 2>&1) || true
        note "public_node_read_only eth_chainId=$chain"
        test "$chain" = 127823 || code=25
        # Read-only relay probes (no key, no write): chainId and a mined receipt through the relay; an unknown
        # receipt through a second relay with --hold 3 (held, then the node's null is returned).
        python -B "$TN/receipt_relay.py" --port 26546 --hold 3 --log "$G/relay-hold-probe.jsonl" > /dev/null 2>&1 &
        probe_relay=$!
        for _ in $(seq 1 100); do
            python -B -c 'import socket;socket.create_connection(("127.0.0.1",26546),0.2)' 2>/dev/null && break; sleep 0.1
        done
        python -B - "$AUTH07_TX" > "$G/relay-probes.json" 2>&1 <<'PROBE' || code=29
import json, secrets, sys, time, urllib.request
def call(port, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    t = time.monotonic()
    r = urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/", body,
                               {"Content-Type": "application/json"}), timeout=60)
    doc = json.loads(r.read())
    return doc, round(time.monotonic() - t, 1)
out = {}
d, s = call(26545, "eth_chainId", [])
out["chainIdViaRelay"] = {"result": d.get("result"), "seconds": s}
d, s = call(26545, "eth_getTransactionReceipt", [sys.argv[1]])
res = d.get("result") or {}
out["auth07ReceiptViaRelay"] = {"status": res.get("status"), "blockNumber": res.get("blockNumber"),
                                "contractAddress": res.get("contractAddress"), "seconds": s}
d, s = call(26546, "eth_getTransactionReceipt", ["0x" + secrets.token_hex(32)])
out["unknownReceiptHold3"] = {"result": d.get("result"), "hasResultKey": "result" in d, "seconds": s}
print(json.dumps(out))
ok = (int(out["chainIdViaRelay"]["result"], 16) == 127823 and out["auth07ReceiptViaRelay"]["status"] == "0x1"
      and out["unknownReceiptHold3"]["hasResultKey"] and out["unknownReceiptHold3"]["result"] is None
      and 2.5 <= out["unknownReceiptHold3"]["seconds"] <= 30)
sys.exit(0 if ok else 1)
PROBE
        kill "$probe_relay" 2>/dev/null || true
        note "relay_read_only_probes code=$code $(tr -d ' ' < "$G/relay-probes.json" | head -c 400)"
        python -B -c 'import secrets; print(secrets.token_bytes(32).hex())' > "$G/key/throwaway"
        chmod 0400 "$G/key/throwaway"
        REG_PID=$(launch_registry "$G/key/throwaway") || code=26
        python -B "$W/glab.py" wait-http http://127.0.0.1:26060/swagger/v1/swagger.json 180 || code=27
        leak=$(python -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import registry_testnet as rt; from pathlib import Path
print(rt.log_leaks_key(Path(sys.argv[2]), rt.read_key(Path(sys.argv[3]))))' "$TN" "$run_dir/registry.private.log" "$G/key/throwaway") || leak=ERR
        test "$leak" = False || code=28
        kill "$REG_PID" 2>/dev/null || true
        for _ in $(seq 1 50); do kill -0 "$REG_PID" 2>/dev/null || break; sleep 0.2; done
        rm -f "$G/key/throwaway"
        cp "$run_dir/registry.private.log" "$G/registry-throwaway.log" 2>/dev/null || true
        note "registry_throwaway_probe code=$code log_leaks_key=$leak stopped"
        (cd lab && exec python3 -B registry_double.py --registry-port 26061 --rpc-port 28546 --chain-id 127823 \
            --block-interval 1 --log-range-cap 500 --premine 1200) > "$run_dir/external-double.private.log" 2>&1 &
        upstream_pids="$upstream_pids $!"
        python -B "$W/glab.py" wait-http http://127.0.0.1:26061/swagger/v1/swagger.json 30 || code=30
        REGISTRY=http://127.0.0.1:26061; RPC=http://127.0.0.1:28546
    fi
    if test "$code" = 0; then
        /bin/bash scripts/lab-up.sh fresh --registry "$REGISTRY" --rpc "$RPC" --testnet --single-tar \
            > "$run_dir/labup.private.log" 2>&1 || code=40
        note "lab_up code=$code"
        grep -E '^ *(Network|Upstream)' "$run_dir/labup.private.log" > "$G/labup-network-lines.txt" 2>/dev/null || true
    fi
    ready_before=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    REC_ABS="$G/record"
    if test "$code" = 0 && test "$COMPONENT_SUITE" = testnet-genuine; then
        REC_ABS=$(realpath -m "$RECORD_REL")
        if test -e "$REC_ABS"; then
            code=49
        else
            VERITRACE_GENUINE_WRITE_AUTHORIZATION="$(cat "$W/AUTHORIZATION.txt")" VERITRACE_GENUINE_TAR_PROFILE=1 \
                RECORD_DIR="$RECORD_REL" GIT_DIR="$PROV" \
                timeout 1800s /bin/bash scripts/competition_genuine_run.sh "$G/out" > "$G/genuine-run.log" 2>&1 || code=50
        fi
        note "competition_genuine_run code=$code tar_profile=1 record_dir=$RECORD_REL"
    elif test "$code" = 0; then
        posts0=$(python -B "$W/glab.py" double-posts "$REGISTRY") || posts0=ERR
        refused=0
        VERITRACE_GENUINE_WRITE_AUTHORIZATION="REHEARSAL on the labelled TEST DOUBLE; no genuine write" \
            VERITRACE_GENUINE_TAR_PROFILE=1 RECORD_DIR="$G/record-refused" /bin/bash scripts/competition_genuine_run.sh "$G/out-refused" \
            > "$G/refused-run.log" 2>&1 || refused=$?
        posts1=$(python -B "$W/glab.py" double-posts "$REGISTRY") || posts1=ERR
        note "guarded_preflight_against_double exit=$refused tar_posts_before=$posts0 after=$posts1"
        if test "$refused" = 0 || test "$posts0" != "$posts1" || test -e "$G/record-refused"; then code=60; fi
        if test "$code" = 0; then
            O="$G/out"; mkdir -p "$O"
            python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
                --out "$O/e2e" --tar-profile > "$G/e2e.log" 2>&1 || code=61
            IID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["intent_id"])' "$O/e2e/summary.json") || code=64
            TID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tenants"]["lab-alpha"]["tenant_id"])' \
                "$LAB_DIR/credentials.json") || code=65
            VERITRACE_ENV_FILE="$LAB_DIR/app.env" python3 -m veritrace registry export-commitment \
                --tenant-id "$TID" --intent-id "$IID" --out "$O/export" > "$G/export.log" 2>&1 || code=62
            TAR=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tar_id"])' "$O/export/intent.json") || code=66
            vexit=0
            python3 -s -m veritrace_verify verify-commitment --trust "$LAB_DIR/trust.json" --tar-id "$TAR" \
                --registry-version 1 --payload "$O/export/payload.bin" --write-response "$O/export/write-response.json" \
                --profile simulated-anchor --format json --out "$O/verify_commitment.json" > "$G/verify.log" 2>&1 \
                || vexit=$?
            case "$REC_ABS" in *COMPETITION_*|*GENUINE*) code=68 ;; esac
            test "$code" = 0 && { GIT_DIR="$PROV" python3 scripts/genuine_run_record.py --e2e "$O/e2e" \
                --verify "$O/verify_commitment.json" --verify-exit "$vexit" --out "$REC_ABS" --rehearsal \
                > "$G/record.log" 2>&1 || code=63; }
            cp "$O/e2e/steps.jsonl" "$G/rehearsal-steps.jsonl" 2>/dev/null || true
            posts2=$(python -B "$W/glab.py" double-posts "$REGISTRY") || posts2=ERR
            note "rehearsal_procedure code=$code verify_exit=$vexit tar_posts_after_workflow=$posts2"
        fi
    fi
    ready_after=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    python -B "$W/glab.py" storage-count "$G/rootfs/data" > "$G/registry-storage-count.txt" 2>&1 || true
    python -B -c 'import json,sys
from pathlib import Path
p=Path(sys.argv[1])
recs=[json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []
by={}
for r in recs:
    by[r.get("method")]=by.get(r.get("method"),0)+1
rcpt=[r for r in recs if r.get("method")=="eth_getTransactionReceipt"]
print(json.dumps({"requests":len(recs),"byMethod":by,"receiptCalls":len(rcpt),
"heldReceipts":[{k:r.get(k) for k in ("tx_hash","held_seconds","polls","final_null")} for r in rcpt if r.get("polls")],
"maxHeldSeconds":max([r.get("held_seconds",0) for r in rcpt] or [0]),
"sendRawTransaction":by.get("eth_sendRawTransaction",0),"errors":[r for r in recs if r.get("error")]}))' \
        "$G/relay.jsonl" > "$G/relay-summary.json" 2>&1 || true
    /bin/bash scripts/lab-up.sh stop >/dev/null 2>&1 || true
    for p in $upstream_pids; do kill "$p" 2>/dev/null || true; done
    for _ in $(seq 1 100); do
        test -z "$(ss -H -ltn | awk '{print $4}' | sort -u | comm -13 "$run_dir/listeners-baseline.txt" - | grep -v ':55432$')" && break
        sleep 0.2
    done
    egress_stop
    cp "$run_dir/egress.txt" "$G/egress.txt" 2>/dev/null || true
    cp "$run_dir"/labup.private.log "$run_dir"/registry.private.log "$G/" 2>/dev/null || true
    note "relay_stopped alive_after=$(test -n "$relay_pid" && kill -0 "$relay_pid" 2>/dev/null && echo 1 || echo 0)"
    tar -C "$G" --exclude=./rootfs --exclude=./key -czf "$run_dir/glab-private.tgz" . 2>/dev/null || true
    umount -R "$G/rootfs/dev" 2>/dev/null || true
    umount "$G/rootfs/proc" 2>/dev/null || true
    python -B - "$G" "$code" "$ready_before" "$ready_after" "$run_dir/glab-private.tgz" "$REC_ABS" "$run_dir" <<'RESULT'
import base64
import json
import sys
from pathlib import Path
g, code, run_dir = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[7])
def j(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return (text or "")[:400] or None
def read(p):
    p = g / p
    return p.read_text(errors="replace") if p.exists() else None
rec_dir = Path(sys.argv[6])
record = {p.name: p.read_text() for p in sorted(rec_dir.glob("*")) if p.is_file()} if rec_dir.is_dir() else {}
rsteps = [json.loads(l) for l in (read("rehearsal-steps.jsonl") or "").splitlines() if l.strip()]
steps = (read("steps.txt") or "").splitlines()
cases = {s.split(" ")[0]: ("PASS" if " code=0" in s or s.endswith("code=0") else {"status": "INFO", "summary": s[:200]})
         for s in steps}
print(json.dumps({"pytestExitCode": code, "cases": cases, "steps": steps,
                  "readyBefore": j(sys.argv[3]), "readyAfter": j(sys.argv[4]),
                  "upstreamPins": j(read("../database/upstream-pins.json")),
                  "labupNetworkLines": (read("labup-network-lines.txt") or "").splitlines(),
                  "dotnetRuntimes": read("dotnet-runtimes.txt"), "extract": j(read("extract.json")),
                  "resolvConfCopied": read("resolv.conf.copied"),
                  "shadownetIps": (read("shadownet-ips.txt") or "").split(),
                  "egress": (read("egress.txt") or "").splitlines(),
                  "netLinks": ((run_dir / "netlinks.txt").read_text() if (run_dir / "netlinks.txt").exists() else "").split(),
                  "listenersBaseline": ((run_dir / "listeners-baseline.txt").read_text()
                                        if (run_dir / "listeners-baseline.txt").exists() else "").split(),
                  "registryStorageFiles": (read("registry-storage-count.txt") or "").strip(),
                  "competitionLog": read("genuine-run.log"), "refusedLog": read("refused-run.log"),
                  "relayLog": read("relay.jsonl"), "relaySummary": j(read("relay-summary.json")),
                  "relayStdout": read("relay.stdout"), "relayProbes": j(read("relay-probes.json")),
                  "relayHoldProbeLog": read("relay-hold-probe.jsonl"),
                  "record": record, "recordDir": str(rec_dir),
                  "rehearsalSteps": [{"step": s.get("step"), "result": s.get("result")} for s in rsteps],
                  "privateArchiveB64": base64.b64encode(Path(sys.argv[5]).read_bytes()).decode()
                  if Path(sys.argv[5]).exists() else None}, sort_keys=True))
RESULT
    umount "$G" 2>/dev/null || true
    exit "$code"
fi
'''


def load_testnet(commit: str):
    """registry_testnet.py of the candidate commit (bytes from git), loaded as a module for the host-side reads."""
    data = vr.real_git("cat-file", "blob", f"{commit}:{TESTNET_REL}")
    wt = WP8.parent / "veritrace-vscode-int" / TESTNET_REL  # its ROOT gives product/src for address_of
    if sha256(wt.read_bytes()).hexdigest() != sha256(data).hexdigest():
        raise SystemExit("worktree registry_testnet.py differs from the candidate's")
    spec = importlib.util.spec_from_file_location("registry_testnet", wt)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, data


def wallet_state(rt, address: str) -> dict:
    return {"nonceLatest": int(rt.rpc(rt.SHADOWNET_RPC, "eth_getTransactionCount", [address, "latest"]), 16),
            "noncePending": int(rt.rpc(rt.SHADOWNET_RPC, "eth_getTransactionCount", [address, "pending"]), 16),
            "balanceWei": str(int(rt.rpc(rt.SHADOWNET_RPC, "eth_getBalance", [address, "latest"]), 16)),
            "head": int(rt.rpc(rt.SHADOWNET_RPC, "eth_blockNumber", []), 16),
            "observedUtc": datetime.now(timezone.utc).isoformat()}


def protected_state() -> dict:
    out = {}
    for name in PROTECTED:
        d = RUNS / "evidence" / name
        out[name] = {p.relative_to(d).as_posix(): sha256(p.read_bytes()).hexdigest()
                     for p in sorted(d.rglob("*")) if p.is_file()} if d.is_dir() else None
    out["markers"] = {p.name: p.is_file() for p in [a3.WP8_MARKER] + OTHER_MARKERS}
    return out


def leaks(blob: bytes, key: str) -> bool:
    k = key.removeprefix("0x").lower().encode()
    return k in blob.lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--suite", required=True, choices=("testnet-rehearsal", "testnet-genuine"))
    ap.add_argument("--authorization-file", type=Path, help="required for --suite testnet-genuine; recorded verbatim")
    ap.add_argument("--key-file", type=Path, help="required for --suite testnet-genuine; outside the repository")
    ap.add_argument("--expect-nonce", type=int, help="required for --suite testnet-genuine: the preflight nonce")
    opt = ap.parse_args()
    authorization = key = None
    if opt.commit != V5_TAG:
        raise SystemExit(f"AUTH-09 names the tag {V5_TAG}; refusing {opt.commit}")
    if MARKER.exists():
        raise SystemExit(f"refusing: the AUTH-09 genuine run was already attempted ({MARKER}); no retry")
    commit = vr.real_git("rev-parse", opt.commit + "^{commit}").decode().strip()
    rt, testnet_src = load_testnet(commit)
    relay_src = vr.real_git("cat-file", "blob", f"{commit}:{RELAY_REL}")
    if opt.suite == "testnet-genuine":
        if opt.authorization_file is None or opt.key_file is None or opt.expect_nonce is None:
            raise SystemExit("the genuine suite needs --authorization-file, --key-file and --expect-nonce")
        authorization = opt.authorization_file.read_text(encoding="utf-8").rstrip("\n")
        flat = " ".join(authorization.split())  # the verbatim text wraps lines; match the phrases on one line
        if not authorization.startswith(AUTH09_PREFIX) or "VERITRACE_GENUINE_TAR_PROFILE=1" not in flat \
                or f"RECORD_DIR={RECORD_REL}:" not in flat or V5_TAG not in flat or WALLET not in flat \
                or "at most 2 TAR contract creations" not in flat or RELAY_REL not in flat \
                or "Owner reply (Hata Zeka, 12 December 2026" not in flat or '"po"' not in flat:
            raise SystemExit("the authorization file is not the AUTH-09 text with the owner's reply")
        key = rt.read_key(opt.key_file)  # refuses a key inside the repository
    protected_before = protected_state()
    if not all(v for k, v in protected_before["markers"].items() if k != "GENUINE_RUN_ATTEMPTED_AUTH08"):
        raise SystemExit(f"a marker is missing: {protected_before['markers']}; stop")
    dest = CAMPAIGN_DIR / f"{opt.label}.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tree = RUNS / "tree"
    vr.export_tree(commit, tree)
    fixture.CHECKOUT = tree
    fixture.EVIDENCE = HARNESS
    fixture.git = vr.make_git(commit)
    tree_sha = vr.real_git("rev-parse", f"{commit}:product").decode().strip()
    if tree_sha != TESTED_PRODUCT_TREE:
        raise SystemExit(f"product tree {tree_sha} is not the tested tree {TESTED_PRODUCT_TREE}")
    wallet = None
    if key is not None:
        address = rt.address_of(key)
        if address.lower() != WALLET:
            raise SystemExit("the key file is not the AUTH-09 wallet's key; stop")
        pre = rt.preflight(key)  # read-only; refuses a wrong chain or an unfunded wallet
        wallet = {"address": address, "preflight": pre, "before": wallet_state(rt, address)}
        wallet["expectedNonce"] = opt.expect_nonce
        if (wallet["before"]["nonceLatest"], wallet["before"]["noncePending"]) != (opt.expect_nonce, opt.expect_nonce):
            raise SystemExit(f"wallet nonce is {wallet['before']['nonceLatest']}/{wallet['before']['noncePending']}, "
                             f"not {opt.expect_nonce} as observed in the preflight; stop and report")
    before, waited = fixture.resources(), 0
    while before["availablePhysicalBytes"] < 9 * 2**30 and waited < 300:
        vr.time.sleep(10)
        waited += 10
        before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory workspace.")
    prov_files, prov_dirs, prov_summary = a3.provenance_clone(opt.commit, commit, tree_sha)
    archive, digests = fixture.inputs(locked=True)
    extra = dict(prov_files)
    extra[f"wp8/tn/{TESTNET_REL}"] = (testnet_src, 0o644)
    extra[f"wp8/tn/{RELAY_REL}"] = (relay_src, 0o644)
    for d in ("wp8/tn", "wp8/tn/infrastructure", "wp8/tn/infrastructure/compellio",
              "wp8/tn/infrastructure/compellio/testnet"):
        prov_dirs.append(d)
    archive, wp8_digests = a3.stage_wp8(archive, authorization, extra, prov_dirs)
    if key is not None:  # appended without a digest entry; never part of any record
        buf = io.BytesIO(archive)
        with tarfile.open(fileobj=buf, mode="a") as tar:
            for name, data, mode, kind in (("k", b"", 0o700, tarfile.DIRTYPE),
                                           ("k/shadownet.key", (key.removeprefix("0x") + "\n").encode(), 0o400,
                                            tarfile.REGTYPE)):
                info = tarfile.TarInfo(name)
                info.type, info.mode, info.size = kind, mode, len(data)
                tar.addfile(info, io.BytesIO(data) if data else None)
        archive = buf.getvalue()
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.AUTH09", "label": opt.label, "suite": opt.suite,
        "scope": ("AUTH09_GENUINE_PUBLIC_TESTNET_ETHERLINK_SHADOWNET_TAR_PROFILE_VIA_RECEIPT_RELAY" if opt.suite == "testnet-genuine"
                  else "PRIVATE_REHEARSAL_SHADOWNET_SIMULATED_DOUBLE_OUTBOUND_VARIANT"),
        "networkIsolation": ("none: unshare --pid --fork --mount without --net (outbound.py). AUTH-09 is a public "
                             "testnet run: the Registry writes to and the product and verifier read "
                             "https://node.shadownet.etherlink.com, which a loopback-only namespace cannot reach."),
        "candidateCommit": commit, "requestedRef": opt.commit, "productTree": tree_sha,
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "wp8InputDigests": wp8_digests, "provenanceClone": prov_summary,
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "toolDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(TOOLS.iterdir()) if p.is_file()},
        "authorization": authorization, "tarProfile": True,
        "receiptRelay": {"source": RELAY_REL, "sha256": sha256(relay_src).hexdigest(), "port": RELAY_PORT,
                         "registryBlockchainUrl": f"http://127.0.0.1:{RELAY_PORT}/",
                         "veritraceRpc": "https://node.shadownet.etherlink.com (direct, not through the relay)"},
        "recordDir": RECORD_REL if opt.suite == "testnet-genuine" else "glab/record (private tmpfs)",
        "genesisTrust": "trust on first use (lab-up.sh without --expect-genesis)",
        "wallet": wallet, "protectedBefore": protected_before,
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "status": "BLOCKED",
    }
    if opt.suite == "testnet-genuine":
        MARKER.write_text(json.dumps({"label": opt.label, "commit": commit, "startedUtc": evidence["startedUtc"],
                                      "authorization": authorization}) + "\n", encoding="utf-8")
    started = False
    private = CAMPAIGN_DIR / "private"
    try:
        src = (HARNESS / "codex_backend_qa.reference.py").read_text(encoding="utf-8")
        namespace = {"__file__": str(HARNESS / "codex_backend_qa.reference.py"), "__name__": "codex_backend_qa"}
        exec(compile(src.split("\ndef main():")[0].replace("import run_fixture as fixture", "fixture = None"),
                     "qa", "exec"), namespace)
        namespace["fixture"] = fixture
        script = outbound.transform(namespace["test_script"]())
        run_anchor = "code=0\ntimeout 720s python -B -m pytest"
        assert script.count(run_anchor) == 1
        script = script.replace(run_anchor, BLOCK + run_anchor)
        started = True
        fixture.run(fixture.WSL, fixture.GUARD, 45)
        after_start = fixture.resources()
        evidence["resourcesAfterStartup"] = after_start
        fixture.check_floor(after_start, 256 * 2**20)
        command = fixture.GUARD + outbound.UNSHARE
        command += b"set -euo pipefail\numask 077\n"
        command += b'run_dir=$(mktemp -d /srv/mec06/vscode.XXXXXX)\n'
        command += b'mount -t tmpfs -o size=1024m,mode=0711,nodev,nosuid tmpfs "$run_dir"\n'
        command += b"base64 -d <<'PRODUCT_TAR' | tar -xf - -C \"$run_dir\"\n" + b64encode(archive) + b"\nPRODUCT_TAR\n"
        command += b'cd "$run_dir"\nsha256sum -c product.sha256 >/dev/null\n'
        command += (f"export run_dir TARGETS='tests' LOCK_SCOPE=adopted COMPONENT_SUITE={opt.suite} "
                    f"RECORD_REL='{RECORD_REL}' AUTH07_TX={AUTH07_TX}\n").encode()
        command += script.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 3000, check=False)
        del command, archive
        # The private archive travels base64-encoded inside stdout; it is decoded and scanned member by member below.
        if key is not None and (leaks(result.stdout, key) or leaks(result.stderr, key)):
            raise RuntimeError("the private key appeared in the fixture output; nothing of it is written")
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        out = next((json.loads(line) for line in lines if line.startswith("{")), None)
        evidence["versions"] = [l for l in lines if l.startswith(("Python ", "postgres ", "cryptography ", "openssl\t"))]
        evidence["exitCode"] = result.returncode
        if out is not None:
            blob = out.pop("privateArchiveB64", None)
            if blob:
                raw = b64decode(blob)
                if key is not None:
                    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                        for m in t.getmembers():
                            f = t.extractfile(m) if m.isfile() else None
                            if f is not None and leaks(f.read(), key):
                                raise RuntimeError(f"the private key appeared in {m.name}; nothing of it is written")
                private.mkdir(parents=True, exist_ok=True)
                (private / f"{opt.label}-glab-private.tgz").write_bytes(raw)
                evidence["privateArchiveSha256"] = sha256(raw).hexdigest()
                evidence["keyLeakScan"] = ("no occurrence of the key in the fixture output or the private archive"
                                           if key is not None else None)
        evidence["results"] = out
        evidence["status"] = ("PASS" if result.returncode == 0 else "FAIL") if out else "BLOCKED"
        rec_json = ((out or {}).get("record") or {}).get("RECORD.json")
        if rec_json:
            product = json.loads(rec_json).get("product") or {}
            evidence["provenanceCheck"] = {
                "recordCommit": product.get("commit"), "recordProductTree": product.get("product_tree"),
                "harnessCommit": commit, "harnessProductTree": tree_sha,
                "matches": (product.get("commit"), product.get("product_tree")) == (commit, tree_sha)}
        if result.stderr:
            evidence["setupSummary"] = result.stderr.decode("utf-8", "replace").splitlines()[-12:]
    except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError) as error:
        evidence["blocker"] = f"{type(error).__name__}: {error}"
    finally:
        if started and f"{fixture.DISTRO} Running 2" in fixture.wsl_states():
            subprocess.run(["wsl.exe", "--terminate", fixture.DISTRO], timeout=35, check=True, capture_output=True)
        evidence["wslAfter"] = fixture.wsl_states()
        evidence["resourcesAfter"] = fixture.resources()
        if wallet is not None:
            try:
                wallet["after"] = wallet_state(rt, wallet["address"])
                wallet["nonceDelta"] = wallet["after"]["nonceLatest"] - wallet["before"]["nonceLatest"]
            except Exception as error:  # noqa: BLE001  (a read failure is recorded, never retried as a write)
                wallet["after"] = f"{type(error).__name__}: {error}"
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        evidence["protectedAfter"] = protected_state()
        evidence["protectedUnchanged"] = evidence["protectedAfter"] == protected_before
        text = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
        if key is not None and leaks(text.encode(), key):
            text = json.dumps({"label": opt.label, "status": "BLOCKED", "blocker": "key found in evidence; withheld"})
        dest.write_text(text, encoding="utf-8", newline="\n")
    res = evidence.get("results") or {}
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"), "steps": res.get("steps"),
                      "blocker": evidence.get("blocker"), "setup": evidence.get("setupSummary"),
                      "network": res.get("labupNetworkLines"), "egress": res.get("egress"),
                      "wallet": {k: (wallet or {}).get(k) for k in ("address", "nonceDelta")},
                      "recordFiles": list((res.get("record") or {}).keys()),
                      "provenanceCheck": evidence.get("provenanceCheck"),
                      "protectedUnchanged": evidence.get("protectedUnchanged"),
                      "rehearsalSteps": res.get("rehearsalSteps"), "relaySummary": res.get("relaySummary"),
                      "relayProbes": res.get("relayProbes")}, indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
