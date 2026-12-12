"""AUTH-08 (BCBCTI product submission on v5, option (b)) in the private, network-isolated fixture namespace.
Derived from auth06_run.py (kept unchanged as the AUTH-06 history). Differences from AUTH-06, all from the AUTH-08
text and VSCODE_V5_PROMPT step 5: tag veritrace-challenge3-submission-v5 and its IO5-tested product tree; the record
goes to ../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5; the marker is GENUINE_RUN_ATTEMPTED_AUTH08; the
AUTH-06 and AUTH-07 records and markers join the protected state. The fixture, the pinned images, the compose
environment (ReconciliationFrequency 00:00:05) and the product lab (lab-up.sh fresh --registry 26060 --rpc 28545
--expect-genesis, the same genuine Registry and Anvil as BCBCTI) are those of AUTH-06. On v5 the driver's step 6b
resolves the manifest TAR via that Registry and binds it to that chain (BCB-03): expected VERIFIED
M12_REGISTRY_AND_CHAIN_VERIFIED; any other 6b result is published as observed (PARTIAL), never rerun.

Rehearsal change (v5): the rehearsal's BCBCTI TEST DOUBLE on 18081 still runs WITHOUT --registry, because pointing
it at the in-fixture genuine Registry would create a TAR (a write). Its placeholder TAR does not exist in the genuine
Registry, so on v5 the rehearsal procedure must pass steps 1-6a and fail only 6b, with a binding that is neither
VERIFIED nor VERIFIED_SIMULATED (M12 must not verify an unknown TAR), and the chain must show 0 contract creations.
The VERIFIED_SIMULATED path itself is covered by IO5 (io5_runs.py --suite bcbcti-m12, a TAR-creating double).

    py -3.14 -B auth08_run.py LABEL --commit veritrace-challenge3-submission-v5 --suite bcbcti-rehearsal
    py -3.14 -B auth08_run.py LABEL --commit veritrace-challenge3-submission-v5 --suite bcbcti-genuine \
        --authorization-file AUTH08.txt

Both suites start, inside `unshare --net --pid --mount` (loopback only) on a tmpfs:
  * Anvil (attested v1.5.1 binary, chain 31337), the pinned Registry
    ghcr.io/compellio/dcap-web@sha256:3784b77c... from its image rootfs, and the pinned BCBCTI
    ghcr.io/compellio/bcbcti@sha256:8c486b99... (revision 44f6ecc) from its image rootfs as the image user 1654,
    configured as the `bcbcti` service of infrastructure/compellio/bcbcti-lab/compose.yaml: RegistryAPI__ServiceUrl
    = the in-fixture Registry, MaxConcurrentIngestions 1, PublicBaseUrl https://cti-storage.example.invalid/,
    FileSystem storage under /data on the tmpfs; the image's own environment is applied, Kestrel binds loopback;
  * the read-only contract check BEFORE any write: OpenAPI (/openapi/v1.json; if the Production instance does not
    serve it, a second probe-only Development instance whose Registry URL is a closed port serves it and is stopped)
    compared with docs/evidence/P03.09/BCBCTI_OPENAPI.json and docs/integrations/BCBCTI_API_CONTRACTS.md for
    CTI01-CTI03 (bprobe.py). A difference stops the run before lab-up: nothing is written;
  * GET /api/collections (read-only) for the collection ID;
  * scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <block 0>
    (no product commitment is requested in B) with $LAB_DIR/bcbcti.env.

bcbcti-rehearsal: bcbcti.env points to lab/bcbcti_double.py (TEST_DOUBLE) on 18081. First the guard:
  bcbcti_submission_run.py --require-genuine must stop at "3b" with the intent PREPARED and external_writes 0;
  then the full procedure without the flag: 10 steps, 0 failures. The genuine BCBCTI receives no POST; the chain
  must show 0 contract creations afterwards.
bcbcti-genuine (AUTH-08, once; marker GENUINE_RUN_ATTEMPTED_AUTH08 refuses a second invocation): bcbcti.env with
  GENUINE_LAB, http://127.0.0.1:18080, the collection, WRITE_ENABLED=true and WRITE_AUTHORIZATION. The product caps
  that setting at 500 characters (config.py), so it carries the AUTH-08 heading, scope and the SHA-256 of the
  verbatim text; the verbatim text is AUTHORIZATION.txt and this harness's evidence. Then exactly one
  `bcbcti_submission_run.py --require-genuine --track-timeout 420 --out ../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5`.
  Afterwards (read-only): contract creations on the chain (AUTH-08 balance: exactly 1), BCBCTI status and manifest,
  storage counts; then the VERITRACE_BCBCTI_WRITE_* lines are removed from bcbcti.env and app.env.

The retained stores (VERITRACE-LAB WSL, the Windows-native Registry, Anvil, BCBCTI and Explorer) are not touched.
The WP8 and AUTH-03 to AUTH-07 records and markers are hashed before and after and must be unchanged.
"""

import argparse
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import auth03_run as a3  # noqa: E402  (imports vscode_run: pinned-input checks run on import)

vr, fixture = a3.vr, a3.fixture
WP8, RUNS, HARNESS = a3.WP8, a3.RUNS, a3.HARNESS
BCBCTI_MANIFEST = "sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d"
BCBCTI_REVISION = "44f6ecc767deba471d34d3a71d273debb033c4b2"
CAMPAIGN_DIR = RUNS / "evidence" / "AUTH08"
MARKER = CAMPAIGN_DIR / "GENUINE_RUN_ATTEMPTED_AUTH08"
OTHER_MARKERS = {"AUTH03": RUNS / "evidence" / "AUTH03" / "GENUINE_RUN_ATTEMPTED_AUTH03",
                 "AUTH04": RUNS / "evidence" / "AUTH04" / "GENUINE_RUN_ATTEMPTED_AUTH04",
                 "AUTH05": RUNS / "evidence" / "AUTH05" / "GENUINE_RUN_ATTEMPTED_AUTH05",
                 "AUTH06": RUNS / "evidence" / "AUTH06" / "GENUINE_RUN_ATTEMPTED_AUTH06",
                 "AUTH07": RUNS / "evidence" / "AUTH07" / "GENUINE_RUN_ATTEMPTED_AUTH07"}
V5_TAG = "veritrace-challenge3-submission-v5"
TESTED_PRODUCT_TREE = "c7abf8c3a03fa63374d283c0a229e90ad6d77201"  # INTEGRATION_V5 (IO5_*)
AUTH08_PREFIX = "AUTH-08 (owner Hata Zeka, 2026-12-12):"
RECORD_REL = "../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5"
TRACK_TIMEOUT = "420"
COMPOSE_ENV = ["RegistryAPI__ServiceUrl=http://127.0.0.1:26060",  # compose: http://registry-api:8080
               "BCBCTI__Ingestion__MaxConcurrentIngestions=1",
               "BCBCTI__Storage__FileSystem__PublicBaseUrl=https://cti-storage.example.invalid/",
               "BCBCTI__Ingestion__ReconciliationFrequency=00:00:05"]  # AUTH-06/AUTH-08 (P04.02.01 lab value)

BLOCK = r'''if test "$COMPONENT_SUITE" = bcbcti-genuine || test "$COMPONENT_SUITE" = bcbcti-rehearsal; then
    command -v curl >/dev/null
    code=0
    G="$run_dir/glab"
    W="$run_dir/wp8"
    mkdir -p "$G"
    mount -t tmpfs -o size=1600m,mode=0755 tmpfs "$G"
    upstream_pids=""
    note() { printf '%s\n' "$*" >> "$G/steps.txt"; }
    TAXII='application/taxii+json;version=2.1'
    (cd "$W/registry-image" && sha256sum -c ../registry-image.sha256 >/dev/null) || code=10
    (cd "$W/bcbcti-image" && sha256sum -c ../bcbcti-image.sha256 >/dev/null) || code=10
    echo "$(sha256sum "$W/anvil" | cut -d' ' -f1)" > "$G/anvil.sha256"
    install -m 0755 "$W/anvil" "$G/anvil" || code=18
    "$G/anvil" --version > "$G/anvil.version" 2>&1 || code=11
    (umask 022 && python -B "$W/extract_layers.py" "$W/registry-image" "$G/rootfs") > "$G/extract.json" || code=12
    (umask 022 && python -B "$W/extract_layers.py" "$W/bcbcti-image" "$G/brootfs") > "$G/bextract.json" || code=12
    for R in "$G/rootfs" "$G/brootfs"; do
        mkdir -p "$R/data" "$R/tmp" "$R/proc" "$R/dev"
        chmod 0777 "$R/data"; chmod 1777 "$R/tmp"
        mount -t proc proc "$R/proc" || code=16
        mount --rbind /dev "$R/dev" || code=17
    done
    unshare --help | grep -q -- --setuid || code=13
    reg_env=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
             DOTNET_RUNNING_IN_CONTAINER=true DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true)
    mapfile -t b_env < "$W/bcbcti-env.txt"
    env -i "${reg_env[@]}" unshare --root="$G/rootfs" --wd=/app --setuid=1654 --setgid=1654 \
        dotnet --list-runtimes > "$G/dotnet-runtimes.txt" 2>&1 || code=14
    env -i "${b_env[@]}" unshare --root="$G/brootfs" --wd=/app --setuid=1654 --setgid=1654 \
        dotnet --list-runtimes > "$G/bdotnet-runtimes.txt" 2>&1 || code=14
    test -f "$G/rootfs/app/Compellio.DCAP.Web.dll" || code=15
    test -f "$G/brootfs/app/BCBCTI.dll" || code=15
    PROV="$W/provenance.git"
    note "provenance $(git --version 2>&1 | tr ' ' '_') head=$(GIT_DIR="$PROV" git rev-parse HEAD 2>&1 | head -1) tree=$(GIT_DIR="$PROV" git rev-parse HEAD:product 2>&1 | head -1)"
    note "static_checks code=$code"
    if test "$code" = 0; then
        "$G/anvil" --host 127.0.0.1 --port 28545 --chain-id 31337 --config-out "$G/anvil-config.json" --silent \
            > "$run_dir/anvil.private.log" 2>&1 &
        upstream_pids="$upstream_pids $!"
        python -B "$W/glab.py" wait-rpc http://127.0.0.1:28545 60 || code=20
        GENESIS=$(python -B "$W/glab.py" genesis http://127.0.0.1:28545) || code=21
        note "anvil_started genesis=$GENESIS code=$code"
        DCAP__PrivateKey=$(python -B "$W/glab.py" anvil-key "$G/anvil-config.json") || code=22
        export DCAP__PrivateKey
        env -i "${reg_env[@]}" ASPNETCORE_ENVIRONMENT=Production DOTNET_ENVIRONMENT=Production \
            ASPNETCORE_URLS=http://127.0.0.1:26060 DCAP__StoragePath=/data/ \
            DCAP__BlockchainUrl=http://127.0.0.1:28545/ DCAP__BlockchainId=31337 \
            DCAP__UriPrefix=http://127.0.0.1:26060/ DCAP__PrivateKey="$DCAP__PrivateKey" \
            unshare --root="$G/rootfs" --wd=/app --setuid=1654 --setgid=1654 dotnet Compellio.DCAP.Web.dll \
            > "$run_dir/registry.private.log" 2>&1 &
        upstream_pids="$upstream_pids $!"
        unset DCAP__PrivateKey
        python -B "$W/glab.py" wait-http http://127.0.0.1:26060/swagger/v1/swagger.json 180 || code=23
        note "registry_started code=$code"
    fi
    if test "$code" = 0; then
        env -i "${b_env[@]}" ASPNETCORE_ENVIRONMENT=Production DOTNET_ENVIRONMENT=Production \
            ASPNETCORE_URLS=http://127.0.0.1:18080 \
            unshare --root="$G/brootfs" --wd=/app --setuid=1654 --setgid=1654 dotnet BCBCTI.dll \
            > "$run_dir/bcbcti.private.log" 2>&1 &
        upstream_pids="$upstream_pids $!"
        python -B "$W/glab.py" wait-http http://127.0.0.1:18080/taxii2 180 || code=24
        note "bcbcti_started code=$code"
    fi
    if test "$code" = 0; then
        # Read-only contract check before any write.
        oa_src=production
        oa=$(curl -s -o "$G/openapi.json" -w '%{http_code}' http://127.0.0.1:18080/openapi/v1.json || true)
        note "openapi_production http=$oa"
        if test "$oa" != 200; then
            oa_src=development-probe
            mkdir -p "$G/brootfs/tmp/probe-data"; chmod 0777 "$G/brootfs/tmp/probe-data"
            env -i "${b_env[@]}" ASPNETCORE_ENVIRONMENT=Development DOTNET_ENVIRONMENT=Development \
                ASPNETCORE_URLS=http://127.0.0.1:18090 RegistryAPI__ServiceUrl=http://127.0.0.1:9 \
                BCBCTI__Storage__FileSystem__BasePath=/tmp/probe-data \
                unshare --root="$G/brootfs" --wd=/app --setuid=1654 --setgid=1654 dotnet BCBCTI.dll \
                > "$G/bcbcti-probe.log" 2>&1 &
            probe_pid=$!
            python -B "$W/glab.py" wait-http http://127.0.0.1:18090/taxii2 180 || code=25
            oa=$(curl -s -o "$G/openapi.json" -w '%{http_code}' http://127.0.0.1:18090/openapi/v1.json || true)
            kill "$probe_pid" 2>/dev/null || true; wait "$probe_pid" 2>/dev/null || true
            note "openapi_development_probe http=$oa probe_stopped"
        fi
        test "$oa" = 200 || code=26
        if test "$code" = 0; then
            python -B "$W/bprobe.py" compare "$W/ref/BCBCTI_OPENAPI.json" "$G/openapi.json" \
                "$W/ref/BCBCTI_API_CONTRACTS.md" > "$G/openapi-compare.json" || code=70
            note "contract_check source=$oa_src code=$code"
        fi
        cst=$(curl -s -o "$G/collections.json" -w '%{http_code}' -H "Accept: $TAXII" http://127.0.0.1:18080/api/collections || true)
        COLLECTION=$(python -B "$W/bprobe.py" collections "$G/collections.json" 2>/dev/null | head -1) || true
        note "collections http=$cst id=$COLLECTION"
        test -n "$COLLECTION" || code=71
    fi
    double_pid=""
    if test "$code" = 0; then
        mkdir -p "$LAB_DIR"
        if test "$COMPONENT_SUITE" = bcbcti-genuine; then
            printf '%s\n' 'VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18080' 'VERITRACE_BCBCTI_UPSTREAM_KIND=GENUINE_LAB' \
                "VERITRACE_BCBCTI_COLLECTIONS=$COLLECTION" 'VERITRACE_BCBCTI_WRITE_ENABLED=true' \
                "VERITRACE_BCBCTI_WRITE_AUTHORIZATION=$(cat "$W/write-authorization.txt")" > "$LAB_DIR/bcbcti.env"
        else
            (cd lab && exec python3 -B bcbcti_double.py --port 18081) > "$G/bcbcti-double.log" 2>&1 &
            double_pid=$!
            python -B "$W/glab.py" wait-http http://127.0.0.1:18081/ 30 || code=30
            printf '%s\n' 'VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18081' 'VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE' \
                "VERITRACE_BCBCTI_COLLECTIONS=$COLLECTION" 'VERITRACE_BCBCTI_WRITE_ENABLED=true' \
                'VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE rehearsal (AUTH-08 harness); no genuine write' \
                > "$LAB_DIR/bcbcti.env"
        fi
        /bin/bash scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 \
            --expect-genesis "$GENESIS" > "$run_dir/labup.private.log" 2>&1 || code=40
        note "lab_up code=$code"
    fi
    ready_before=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    python -B "$W/glab.py" chain-stats http://127.0.0.1:28545 > "$G/chain-before.json" 2>&1 || true
    REC_ABS="$G/record"
    if test "$code" = 0 && test "$COMPONENT_SUITE" = bcbcti-genuine; then
        REC_ABS=$(realpath -m "$RECORD_REL")
        if test -e "$REC_ABS"; then
            code=49
        else
            bexit=0
            PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" timeout 900s python3 scripts/bcbcti_submission_run.py \
                --credentials "$LAB_DIR/credentials.json" --upstream-collection "$COLLECTION" \
                --out "$RECORD_REL" --require-genuine --track-timeout "$TRACK_TIMEOUT" > "$G/submission.log" 2>&1 || bexit=$?
            test "$bexit" = 0 || code=50
            note "bcbcti_submission_run exit=$bexit require_genuine=1 track_timeout=$TRACK_TIMEOUT out=$RECORD_REL"
        fi
        for _ in $(seq 1 60); do
            python -B "$W/glab.py" chain-stats http://127.0.0.1:28545 > "$G/chain-after.json" 2>&1 || true
            grep -q '"contractCreations": 0' "$G/chain-after.json" || break
            sleep 2
        done
        SID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["submission"].get("status_id") or "")' \
            "$REC_ABS/summary.json" 2>/dev/null || true)
        if test -n "$SID"; then
            curl -s -o "$G/bcbcti-status.json" -w '%{http_code}\n' -H "Accept: $TAXII" \
                "http://127.0.0.1:18080/api/status/$SID" > "$G/bcbcti-status.http" || true
        fi
        curl -s -o "$G/bcbcti-manifest.json" -w '%{http_code}\n' -H "Accept: $TAXII" \
            "http://127.0.0.1:18080/api/collections/$COLLECTION/manifest" > "$G/bcbcti-manifest.http" || true
        # AUTH-08: VERITRACE_BCBCTI_WRITE_ENABLED is removed after the run.
        sed -i '/^VERITRACE_BCBCTI_WRITE_/d' "$LAB_DIR/bcbcti.env" "$LAB_DIR/app.env"
        note "write_lines_removed bcbcti_env=$(grep -c '^VERITRACE_BCBCTI_WRITE_' "$LAB_DIR/bcbcti.env" || true) app_env=$(grep -c '^VERITRACE_BCBCTI_WRITE_' "$LAB_DIR/app.env" || true)"
    elif test "$code" = 0; then
        rexit=0
        PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" timeout 600s python3 scripts/bcbcti_submission_run.py \
            --credentials "$LAB_DIR/credentials.json" --upstream-collection "$COLLECTION" \
            --out "$G/refused" --require-genuine --track-timeout "$TRACK_TIMEOUT" > "$G/refused.log" 2>&1 || rexit=$?
        guard=$(python3 -c 'import json,sys
s=json.load(open(sys.argv[1]));sub=s["submission"]
print("ok" if s["steps"] and s["failures"] == 1 and sub.get("state") == "PREPARED" and not sub.get("external_writes") else "bad")' \
            "$G/refused/summary.json" 2>/dev/null || echo bad)
        last=$(tail -1 "$G/refused/steps.jsonl" 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["step"])' || true)
        note "require_genuine_guard_against_double exit=$rexit guard=$guard last_step=${last// /_}"
        if test "$rexit" = 0 || test "$guard" != ok; then code=60; fi
        if test "$code" = 0; then
            hexit=0
            PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" timeout 600s python3 scripts/bcbcti_submission_run.py \
                --credentials "$LAB_DIR/credentials.json" --upstream-collection "$COLLECTION" \
                --out "$G/record" --track-timeout "$TRACK_TIMEOUT" > "$G/rehearsal.log" 2>&1 || hexit=$?
            # v5: only 6b may fail, and its binding must not be VERIFIED / VERIFIED_SIMULATED (placeholder TAR).
            only6b=$(python3 -c 'import json,sys
steps=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
bad=[s["step"][:2] for s in steps if s.get("result") != "PASS"]
b=((steps[-1].get("reconciliation") or {}).get("binding") or {}) if steps else {}
ok=len(steps)==10 and bad==["6b"] and b.get("binding") not in ("VERIFIED","VERIFIED_SIMULATED")
print(("ok" if ok else "bad")+" binding="+str(b.get("binding"))+" reason="+str(b.get("reason"))+" m12="+str((b.get("m12") or {}).get("result"))+"/"+str((b.get("m12") or {}).get("reason")))' \
                "$G/record/steps.jsonl" 2>/dev/null || echo bad)
            note "rehearsal_procedure exit=$hexit only6b_unverified=${only6b// /_}"
            case "$only6b" in ok*) ;; *) code=61 ;; esac
            note "rehearsal_acceptance code=$code"
        fi
        python -B "$W/glab.py" chain-stats http://127.0.0.1:28545 > "$G/chain-after.json" 2>&1 || true
    fi
    ready_after=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    python -B "$W/glab.py" storage-count "$G/rootfs/data" > "$G/registry-storage-count.txt" 2>&1 || true
    python -B "$W/glab.py" storage-count "$G/brootfs/data" > "$G/bcbcti-storage-count.txt" 2>&1 || true
    /bin/bash scripts/lab-up.sh stop >/dev/null 2>&1 || true
    if test -n "$double_pid"; then kill "$double_pid" 2>/dev/null || true; fi
    for p in $upstream_pids; do kill "$p" 2>/dev/null || true; done
    for _ in $(seq 1 100); do test -z "$(ss -H -ltn | grep -v ':55432 ')" && break; sleep 0.2; done
    cp "$run_dir"/labup.private.log "$run_dir"/bcbcti.private.log "$G/" 2>/dev/null || true
    cp "$LAB_DIR/bcbcti.env" "$G/bcbcti.env.after" 2>/dev/null || true
    tar -C "$G" --exclude=./rootfs --exclude=./brootfs --exclude=./anvil --exclude=./anvil-config.json \
        -czf "$run_dir/glab-private.tgz" . 2>/dev/null || true
    for R in "$G/rootfs" "$G/brootfs"; do umount -R "$R/dev" 2>/dev/null || true; umount "$R/proc" 2>/dev/null || true; done
    python -B - "$G" "$code" "$ready_before" "$ready_after" "$run_dir/glab-private.tgz" "$REC_ABS" <<'RESULT'
import base64
import json
import sys
from pathlib import Path
g, code = Path(sys.argv[1]), int(sys.argv[2])
def j(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return (text or "")[:400] or None
def read(p):
    p = g / p
    return p.read_text(errors="replace") if p.exists() else None
def steps_of(d):
    p = d / "steps.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []
rec_dir = Path(sys.argv[6])
record = {p.name: p.read_text() for p in sorted(rec_dir.glob("*")) if p.is_file()} if rec_dir.is_dir() else {}
steps = (read("steps.txt") or "").splitlines()
cases = {s.split(" ")[0]: ("PASS" if " code=0" in s or s.endswith("code=0") else {"status": "INFO", "summary": s[:200]})
         for s in steps}
print(json.dumps({"pytestExitCode": code, "cases": cases, "steps": steps,
                  "readyBefore": j(sys.argv[3]), "readyAfter": j(sys.argv[4]),
                  "upstreamPins": j(read("../database/upstream-pins.json")),
                  "anvilVersion": read("anvil.version"), "anvilSha256": (read("anvil.sha256") or "").strip(),
                  "dotnetRuntimes": read("dotnet-runtimes.txt"), "bcbctiDotnetRuntimes": read("bdotnet-runtimes.txt"),
                  "extract": j(read("extract.json")), "bcbctiExtract": j(read("bextract.json")),
                  "openapiCompare": j(read("openapi-compare.json")),
                  "openapiLiveSha256": None,
                  "collections": j(read("collections.json")),
                  "chainBefore": j(read("chain-before.json")), "chainAfter": j(read("chain-after.json")),
                  "registryStorageFiles": (read("registry-storage-count.txt") or "").strip(),
                  "bcbctiStorageFiles": (read("bcbcti-storage-count.txt") or "").strip(),
                  "bcbctiStatus": j(read("bcbcti-status.json")), "bcbctiStatusHttp": (read("bcbcti-status.http") or "").strip(),
                  "bcbctiManifest": j(read("bcbcti-manifest.json")),
                  "bcbctiManifestHttp": (read("bcbcti-manifest.http") or "").strip(),
                  "bcbctiEnvAfter": read("bcbcti.env.after"),
                  "submissionLog": read("submission.log"), "refusedLog": read("refused.log"),
                  "rehearsalLog": read("rehearsal.log"),
                  "refusedSteps": [{"step": s.get("step"), "result": s.get("result")} for s in steps_of(g / "refused")],
                  "record": record, "recordDir": str(rec_dir),
                  "privateArchiveB64": base64.b64encode(Path(sys.argv[5]).read_bytes()).decode()
                  if Path(sys.argv[5]).exists() else None}, sort_keys=True))
RESULT
    umount "$G" 2>/dev/null || true
    exit "$code"
fi
'''


def bcbcti_env() -> list[str]:
    """The image's own environment (image-record.json runtime.Env) minus its HTTP port binding, plus HOME and the
    compose `bcbcti` service environment. Kestrel's loopback URL and the host environment are set per instance."""
    rec = json.loads((WP8 / "bcbcti-image" / "image-record.json").read_text(encoding="utf-8"))
    if rec["manifest"] != BCBCTI_MANIFEST or rec["revision"] != BCBCTI_REVISION:
        raise SystemExit("bcbcti image record is not the pinned manifest/revision")
    env = [e for e in rec["runtime"]["Env"] if not e.startswith("ASPNETCORE_HTTP_PORTS=")]
    return env + ["HOME=/tmp"] + COMPOSE_ENV


def stage_bcbcti(commit: str, write_authorization: str | None) -> dict:
    files, sums = {}, []
    image = WP8 / "bcbcti-image"
    for p in sorted((image / "blobs" / "sha256").iterdir()):
        data = p.read_bytes()
        if sha256(data).hexdigest() != p.name:
            raise SystemExit(f"bcbcti blob {p.name} does not match its digest")
        files[f"wp8/bcbcti-image/blobs/sha256/{p.name}"] = (data, 0o644)
        sums.append(f"{p.name}  blobs/sha256/{p.name}\n")
    files["wp8/bcbcti-image/image-record.json"] = ((image / "image-record.json").read_bytes(), 0o644)
    files["wp8/bcbcti-image.sha256"] = ("".join(sums).encode(), 0o644)
    files["wp8/bcbcti-env.txt"] = (("\n".join(bcbcti_env()) + "\n").encode(), 0o644)
    files["wp8/bprobe.py"] = ((TOOLS / "bprobe.py").read_bytes(), 0o644)
    for rel, name in (("docs/evidence/P03.09/BCBCTI_OPENAPI.json", "BCBCTI_OPENAPI.json"),
                      ("docs/integrations/BCBCTI_API_CONTRACTS.md", "BCBCTI_API_CONTRACTS.md")):
        files[f"wp8/ref/{name}"] = (vr.real_git("cat-file", "blob", f"{commit}:{rel}"), 0o644)
    if write_authorization is not None:
        files["wp8/write-authorization.txt"] = (write_authorization.encode(), 0o600)
    return files


def write_authorization_reference(text: str) -> str:
    ref = (f"AUTH-08 (owner Hata Zeka, 2026-12-12): one genuine BCBCTI product submission (CAP-17-01, write-once), "
           f"exactly ONE, no retry, --track-timeout {TRACK_TIMEOUT}, on tag {V5_TAG}; verbatim text sha256 "
           f"{sha256((text + '\n').encode('utf-8')).hexdigest()} = run-context/AUTHORIZATION.txt")
    assert len(ref) <= 500 and "\n" not in ref and "#" not in ref
    return ref


def protected_state() -> dict:
    out = {}
    for name in ("WP8", "AUTH03", "AUTH04", "AUTH05", "AUTH06", "AUTH07"):
        d = RUNS / "evidence" / name
        out[name] = {p.relative_to(d).as_posix(): sha256(p.read_bytes()).hexdigest()
                     for p in sorted(d.rglob("*")) if p.is_file()}
    out["wp8MarkerPresent"] = a3.WP8_MARKER.is_file()
    out["markers"] = {k: p.is_file() for k, p in OTHER_MARKERS.items()}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--suite", required=True, choices=("bcbcti-rehearsal", "bcbcti-genuine"))
    ap.add_argument("--authorization-file", type=Path, help="required for --suite bcbcti-genuine; recorded verbatim")
    opt = ap.parse_args()
    authorization = write_ref = None
    if opt.commit != V5_TAG:
        raise SystemExit(f"AUTH-08 names the tag {V5_TAG}; refusing {opt.commit}")
    if MARKER.exists():
        raise SystemExit(f"refusing: the AUTH-08 genuine run was already attempted ({MARKER}); no retry")
    if opt.suite == "bcbcti-genuine":
        if opt.authorization_file is None:
            raise SystemExit("the genuine suite needs --authorization-file")
        authorization = opt.authorization_file.read_text(encoding="utf-8").rstrip("\n")
        flat = " ".join(authorization.split())  # the verbatim text wraps lines; match the phrases on one line
        if not authorization.startswith(AUTH08_PREFIX) \
                or f"--require-genuine --track-timeout {TRACK_TIMEOUT}" not in flat \
                or "Exactly ONE BCBCTI submission" not in flat or V5_TAG not in flat \
                or "BCBCTI__Ingestion__ReconciliationFrequency=00:00:05" not in flat \
                or f"RECORD dir {RECORD_REL}" not in flat \
                or "Owner reply (Hata Zeka, 12 December 2026" not in flat or '"po"' not in flat:
            raise SystemExit("the authorization file is not the AUTH-08 text with the owner's reply")
        write_ref = write_authorization_reference(authorization)
    protected_before = protected_state()
    if not (protected_before["wp8MarkerPresent"] and all(protected_before["markers"].values())):
        raise SystemExit("a WP8/AUTH-03..AUTH-07 marker is missing; stop")
    dest = CAMPAIGN_DIR / f"{opt.label}.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    commit = vr.real_git("rev-parse", opt.commit + "^{commit}").decode().strip()
    tree = RUNS / "tree"
    vr.export_tree(commit, tree)
    fixture.CHECKOUT = tree
    fixture.EVIDENCE = HARNESS
    fixture.git = vr.make_git(commit)
    tree_sha = vr.real_git("rev-parse", f"{commit}:product").decode().strip()
    if tree_sha != TESTED_PRODUCT_TREE:
        raise SystemExit(f"product tree {tree_sha} is not the tested tree {TESTED_PRODUCT_TREE}")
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
    extra.update(stage_bcbcti(commit, write_ref))
    archive, wp8_digests = a3.stage_wp8(archive, authorization, extra, prov_dirs)
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.AUTH08", "label": opt.label, "suite": opt.suite,
        "scope": ("AUTH08_GENUINE_BCBCTI_SUBMISSION_OPTION_B_LOOPBACK" if opt.suite == "bcbcti-genuine"
                  else "PRIVATE_REHEARSAL_BCBCTI_DOUBLE_WITH_GENUINE_READ_ONLY_CONTRACT_CHECK"),
        "candidateCommit": commit, "requestedRef": opt.commit, "productTree": tree_sha,
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "wp8InputDigests": wp8_digests, "provenanceClone": prov_summary,
        "bcbctiImage": {"manifest": BCBCTI_MANIFEST, "revision": BCBCTI_REVISION, "environment": bcbcti_env()},
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "toolDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(TOOLS.iterdir()) if p.is_file()},
        "authorization": authorization, "writeAuthorizationSetting": write_ref,
        "recordDir": RECORD_REL if opt.suite == "bcbcti-genuine" else "glab/record (private tmpfs)",
        "trackTimeoutSeconds": float(TRACK_TIMEOUT),
        "protectedBefore": protected_before,
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "status": "BLOCKED",
    }
    if opt.suite == "bcbcti-genuine":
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
        script = namespace["test_script"]()
        run_anchor = "code=0\ntimeout 720s python -B -m pytest"
        assert script.count(run_anchor) == 1
        script = script.replace(run_anchor, BLOCK + run_anchor)
        started = True
        fixture.run(fixture.WSL, fixture.GUARD, 45)
        after_start = fixture.resources()
        evidence["resourcesAfterStartup"] = after_start
        fixture.check_floor(after_start, 256 * 2**20)
        command = fixture.GUARD + b"exec unshare --net --pid --fork --mount --propagation private --mount-proc /bin/bash -se <<'FIXTURE'\n"
        command += b"set -euo pipefail\numask 077\n"
        command += b'run_dir=$(mktemp -d /srv/mec06/vscode.XXXXXX)\n'
        command += b'mount -t tmpfs -o size=1024m,mode=0711,nodev,nosuid tmpfs "$run_dir"\n'
        command += b"base64 -d <<'PRODUCT_TAR' | tar -xf - -C \"$run_dir\"\n" + b64encode(archive) + b"\nPRODUCT_TAR\n"
        command += b'cd "$run_dir"\nsha256sum -c product.sha256 >/dev/null\n'
        command += (f"export run_dir TARGETS='tests' LOCK_SCOPE=adopted COMPONENT_SUITE={opt.suite} "
                    f"RECORD_REL='{RECORD_REL}' TRACK_TIMEOUT={TRACK_TIMEOUT}\n").encode()
        command += script.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 2400, check=False)
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        out = next((json.loads(line) for line in lines if line.startswith("{")), None)
        evidence["versions"] = [l for l in lines if l.startswith(("Python ", "postgres ", "cryptography ", "openssl\t"))]
        evidence["exitCode"] = result.returncode
        if out is not None:
            blob = out.pop("privateArchiveB64", None)
            if blob:
                private.mkdir(parents=True, exist_ok=True)
                (private / f"{opt.label}-glab-private.tgz").write_bytes(b64decode(blob))
                evidence["privateArchiveSha256"] = sha256(b64decode(blob)).hexdigest()
        evidence["results"] = out
        evidence["status"] = ("PASS" if result.returncode == 0 else "FAIL") if out else "BLOCKED"
        if result.stderr:
            evidence["setupSummary"] = result.stderr.decode("utf-8", "replace").splitlines()[-12:]
    except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError) as error:
        evidence["blocker"] = f"{type(error).__name__}: {error}"
    finally:
        if started and f"{fixture.DISTRO} Running 2" in fixture.wsl_states():
            subprocess.run(["wsl.exe", "--terminate", fixture.DISTRO], timeout=35, check=True, capture_output=True)
        evidence["wslAfter"] = fixture.wsl_states()
        evidence["resourcesAfter"] = fixture.resources()
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        evidence["protectedAfter"] = protected_state()
        evidence["protectedUnchanged"] = evidence["protectedAfter"] == protected_before
        dest.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    res = evidence.get("results") or {}
    summary = None
    if (res.get("record") or {}).get("summary.json"):
        s = json.loads(res["record"]["summary.json"])
        summary = {"steps": s.get("steps"), "failures": s.get("failures"), "statement": s.get("statement")}
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"), "steps": res.get("steps"),
                      "blocker": evidence.get("blocker"), "setup": evidence.get("setupSummary"),
                      "openapiMatch": (res.get("openapiCompare") or {}).get("match")
                      if isinstance(res.get("openapiCompare"), dict) else res.get("openapiCompare"),
                      "chainBefore": res.get("chainBefore"), "chainAfter": res.get("chainAfter"),
                      "refusedSteps": res.get("refusedSteps"), "recordSummary": summary,
                      "protectedUnchanged": evidence.get("protectedUnchanged")}, indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
