"""IO5 runs (VSCODE_V5_PROMPT, step 2.4 and 2.6) in the network-isolated fixture, TEST DOUBLEs only.
Derived from io4_rehearsals.py (r3, 4b006307): same fixture, same capped-shadownet suite; the BCBCTI suites now start
the BCBCTI TEST DOUBLE with --registry (BCB-03), as the v5 prompt specifies.

    py -3.14 -B io5_runs.py LABEL --commit <IO5 commit> --suite capped-shadownet|bcbcti-m12|bcbcti-m12-delayed

capped-shadownet: lab/registry_double.py --chain-id 127823 --block-interval 1 --log-range-cap 500 --premine 1200 as
  the external upstream (26061/28546), scripts/lab-up.sh fresh --registry ... --rpc ... --testnet --single-tar, then
  scripts/e2e_workflow.py --tar-profile. Expected 39/0 with 5d VERIFIED (the bounded log scan under a 500-block cap).
bcbcti-m12: lab/bcbcti_double.py --port 18091 --reconcile-after 5 --registry http://127.0.0.1:26061, the runbook's
  bcbcti.env (TEST_DOUBLE), scripts/lab-up.sh fresh --double (its Registry TEST DOUBLE is 26061), then
  scripts/bcbcti_submission_run.py. Expected 10/0 with 6b VERIFIED_SIMULATED M12_REGISTRY_AND_CHAIN_VERIFIED.
bcbcti-m12-delayed: the same with --reconcile-after 300 and the driver's --track-timeout 420. Expected 10/0.

Same fixture as vscode_run.py (imported unchanged; `unshare --net --pid --mount`, loopback only, tmpfs). Evidence:
evidence/INTEGRATION_V5/<LABEL>.json, never overwritten. No genuine or external operation.
"""

import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
RUNS = TOOLS.parent.parent / "veritrace-vscode-runs"
HARNESS = RUNS / "harness"
sys.path.insert(0, str(HARNESS))
import vscode_run as vr  # noqa: E402  (pinned-input checks run on import)

fixture = vr.fixture

BLOCK = r'''if test "$COMPONENT_SUITE" = capped-shadownet || test "$COMPONENT_SUITE" = bcbcti-m12 \
        || test "$COMPONENT_SUITE" = bcbcti-m12-delayed; then
    command -v curl >/dev/null
    code=0
    R="$run_dir/io4"
    mkdir -p "$R" "$LAB_DIR"
    up_pid=""
    t0=$(date +%s)
    if test "$COMPONENT_SUITE" = capped-shadownet; then
        (cd lab && exec python3 -B registry_double.py --registry-port 26061 --rpc-port 28546 --chain-id 127823 \
            --block-interval 1 --log-range-cap 500 --premine 1200) > "$R/double.log" 2>&1 &
        up_pid=$!
        for _ in $(seq 1 300); do curl -s -o /dev/null http://127.0.0.1:26061/swagger/v1/swagger.json && break; sleep 0.1; done
        /bin/bash scripts/lab-up.sh fresh --registry http://127.0.0.1:26061 --rpc http://127.0.0.1:28546 --testnet \
            --single-tar > "$R/labup.log" 2>&1 || code=40
        grep -E '^ *(Network|Upstream)' "$R/labup.log" > "$R/network-lines.txt" 2>/dev/null || true
        if test "$code" = 0; then
            timeout 900s python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" \
                --trust "$LAB_DIR/trust.json" --out "$R/out" --tar-profile > "$R/driver.log" 2>&1 || code=61
        fi
        python3 - "$R" <<'GL' || true
import json, sys, urllib.request
r = sys.argv[1]
def rpc(m, p):
    q = urllib.request.Request("http://127.0.0.1:28546", json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
                               {"Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(q, timeout=5).read())
    except Exception as error:  # each probe is recorded on its own (r2 lost both to one dropped connection)
        return {"probeError": f"{type(error).__name__}: {error}"}
# The filter needs an address (r2 omitted it; the double then dropped the connection): the manifest TAR of step 7a.
tar = ""
for line in open(r + "/out/steps.jsonl"):
    s = json.loads(line)
    if s["step"].startswith("7a "):
        tar = str(s.get("observed") or "")
addr = tar.rsplit(":", 1)[-1].lower()
head = rpc("eth_blockNumber", [])
h = int(head["result"], 16)  # explicit block numbers: the double does not parse the "latest" tag (r1 probe)
probe = {"head": head, "manifestTar": tar}
for name, frm in (("fromZeroToHead", 0), ("window500", h - 499)):
    flt = {"address": addr, "fromBlock": hex(frm), "toBlock": hex(h)}
    probe[name] = {"filter": flt, "response": rpc("eth_getLogs", [flt])}
open(r + "/cap-probe.json", "w").write(json.dumps(probe))
GL
    else
        if test "$COMPONENT_SUITE" = bcbcti-m12; then after=5; track=(); else after=300; track=(--track-timeout 420); fi
        (cd lab && exec python3 -B bcbcti_double.py --port 18091 --reconcile-after "$after" \
            --registry http://127.0.0.1:26061) > "$R/double.log" 2>&1 &
        up_pid=$!
        for _ in $(seq 1 100); do
            python3 -c 'import socket;socket.create_connection(("127.0.0.1",18091),0.2)' 2>/dev/null && break; sleep 0.1
        done
        printf '%s\n' 'VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18091' 'VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE' \
            'VERITRACE_BCBCTI_COLLECTIONS=1e9a75e0-0a6b-412f-a445-fb050f3523b7' 'VERITRACE_BCBCTI_WRITE_ENABLED=true' \
            'VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE run (VS Code fixture, IO5); no genuine write' \
            > "$LAB_DIR/bcbcti.env"
        /bin/bash scripts/lab-up.sh fresh --double > "$R/labup.log" 2>&1 || code=40
        if test "$code" = 0; then
            t0=$(date +%s)
            PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" timeout 900s python3 scripts/bcbcti_submission_run.py \
                --credentials "$LAB_DIR/credentials.json" --upstream-collection 1e9a75e0-0a6b-412f-a445-fb050f3523b7 \
                --out "$R/out" "${track[@]}" > "$R/driver.log" 2>&1 || code=62
        fi
    fi
    elapsed=$(( $(date +%s) - t0 ))
    /bin/bash scripts/lab-up.sh stop >/dev/null 2>&1 || true
    if test -n "$up_pid"; then kill "$up_pid" 2>/dev/null || true; fi
    for _ in $(seq 1 100); do test -z "$(ss -H -ltn | grep -v ':55432 ')" && break; sleep 0.2; done
    python -B - "$R" "$code" "$elapsed" <<'RESULT'
import json
import sys
from pathlib import Path
r, code = Path(sys.argv[1]), int(sys.argv[2])
def read(p):
    return (r / p).read_text(errors="replace") if (r / p).exists() else None
steps = [json.loads(l) for l in (read("out/steps.jsonl") or "").splitlines() if l.strip()]
summary = None
try:
    summary = json.loads(read("out/summary.json") or "null")
except ValueError:
    pass
cases = {s["step"]: ("PASS" if s.get("result") == "PASS" else {"status": "FAIL", "summary": str(s.get("observed"))[:200]})
         for s in steps}
try:
    cap = json.loads(read("cap-probe.json") or "null")
except ValueError:
    cap = None
print(json.dumps({"pytestExitCode": code, "cases": cases, "steps": steps, "summary": summary,
                  "elapsedSeconds": int(sys.argv[3]), "networkLines": (read("network-lines.txt") or "").splitlines(),
                  "capProbe": cap, "driverLog": read("driver.log"),
                  "doubleLogTail": (read("double.log") or "").splitlines()[-20:]}, sort_keys=True, default=str))
RESULT
    exit "$code"
fi
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--suite", required=True, choices=("capped-shadownet", "bcbcti-m12", "bcbcti-m12-delayed"))
    opt = ap.parse_args()
    (RUNS / "evidence" / "INTEGRATION_V5").mkdir(parents=True, exist_ok=True)
    dest = RUNS / "evidence" / "INTEGRATION_V5" / f"{opt.label}.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest}")
    commit = vr.real_git("rev-parse", opt.commit + "^{commit}").decode().strip()
    tree = RUNS / "tree"
    vr.export_tree(commit, tree)
    fixture.CHECKOUT = tree
    fixture.EVIDENCE = HARNESS
    fixture.git = vr.make_git(commit)
    tree_sha = vr.real_git("rev-parse", f"{commit}:product").decode().strip()
    before, waited = fixture.resources(), 0
    while before["availablePhysicalBytes"] < 9 * 2**30 and waited < 300:
        vr.time.sleep(10)
        waited += 10
        before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory workspace.")
    archive, digests = fixture.inputs(locked=True)
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.INTEGRATION_V5", "label": opt.label, "suite": opt.suite,
        "scope": "PRIVATE_SYNTHETIC_POSTGRESQL_AND_LOOPBACK_DOUBLE",
        "candidateCommit": commit, "requestedRef": opt.commit, "productTree": tree_sha,
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "toolDigests": {"io5_runs.py": sha256(Path(__file__).read_bytes()).hexdigest()},
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "externalOperations": 0, "genuineOperations": 0,
        "status": "BLOCKED",
    }
    started = False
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
        evidence["resourcesAfterStartup"] = fixture.resources()
        fixture.check_floor(evidence["resourcesAfterStartup"], 256 * 2**20)
        command = fixture.GUARD + b"exec unshare --net --pid --fork --mount --propagation private --mount-proc /bin/bash -se <<'FIXTURE'\n"
        command += b"set -euo pipefail\numask 077\n"
        command += b'run_dir=$(mktemp -d /srv/mec06/vscode.XXXXXX)\n'
        command += b'mount -t tmpfs -o size=1024m,mode=0711,nodev,nosuid tmpfs "$run_dir"\n'
        command += b"base64 -d <<'PRODUCT_TAR' | tar -xf - -C \"$run_dir\"\n" + b64encode(archive) + b"\nPRODUCT_TAR\n"
        command += b'cd "$run_dir"\nsha256sum -c product.sha256 >/dev/null\n'
        command += f"export run_dir TARGETS='tests' LOCK_SCOPE=adopted COMPONENT_SUITE={opt.suite}\n".encode()
        command += script.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 1800, check=False)
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        out = next((json.loads(line) for line in lines if line.startswith("{")), None)
        evidence["versions"] = [l for l in lines if l.startswith(("Python ", "postgres ", "cryptography ", "openssl\t"))]
        evidence["exitCode"] = result.returncode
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
        dest.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    res = evidence.get("results") or {}
    steps = res.get("steps") or []
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"), "steps": len(steps),
                      "failures": sum(s.get("result") != "PASS" for s in steps),
                      "failed": [s.get("step") for s in steps if s.get("result") != "PASS"],
                      "elapsedSeconds": res.get("elapsedSeconds"), "network": res.get("networkLines"),
                      "blocker": evidence.get("blocker"), "setup": evidence.get("setupSummary")}, indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
