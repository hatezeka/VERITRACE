"""Disposable laboratory for the console clean-up (ui/remove-dev-annotations): one session in VERITRACE-MEC06-TEST.

    py -3.14 -B ui_lab.py <commit> <log-dir> <credentials-out>

Same fixture as vscode_run.py (imported unchanged: pinned harness inputs, `fixture.inputs(locked=True)` with the hash-
locked wheels, the fixture GUARD). Differences: `unshare --pid --mount` WITHOUT --net, so the lab's loopback API on
127.0.0.1:8780 is reachable from the Windows host (WSL localhost forwarding) for the browser screenshots; the run
directory is a private tmpfs and disappears with the session.

In the session: `scripts/lab-up.sh fresh --double` (labelled Registry/RPC TEST DOUBLE), then
`scripts/e2e_workflow.py --registry-control http://127.0.0.1:26061` (expected 42/0); the lab keeps running.
Signals (files the operator creates in the fixture):
  /srv/mec06/ui-lab.fresh  a new `lab-up.sh fresh --double` + e2e (the "after" run)
  /srv/mec06/ui-lab.stop   `lab-up.sh stop`, `lab-postgres.sh stop`, unmount, end of session
The lab credentials (synthetic, this session only) are written to <credentials-out> and never to the log.
No genuine or external operation.
"""

from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

RUNS = Path(__file__).resolve().parent
HARNESS = RUNS / "harness"
sys.path.insert(0, str(HARNESS))
import vscode_run as vr  # noqa: E402  (pinned-input checks run on import)

fixture = vr.fixture

INNER = r'''set -euo pipefail
umask 077
run_dir=$(mktemp -d /srv/mec06/ui-lab.XXXXXX)
mount -t tmpfs -o size=1536m,mode=0711,nodev,nosuid tmpfs "$run_dir"
base64 -d <<'PRODUCT_TAR' | tar -xf - -C "$run_dir"
@TAR@
PRODUCT_TAR
cd "$run_dir"
sha256sum -c product.sha256 >/dev/null
echo "RUN_DIR $run_dir"
/usr/bin/python3 -m venv "$run_dir/runtime" > "$run_dir/deps.log" 2>&1
export PATH="$run_dir/runtime/bin:/usr/sbin:/usr/bin:/bin"
python -m pip --disable-pip-version-check install --no-index --require-hashes --only-binary :all: \
    --find-links "$run_dir/support/wheels" -r "$run_dir/product/requirements.lock" >> "$run_dir/deps.log" 2>&1
python -m pip check >> "$run_dir/deps.log" 2>&1
echo "DEPS OK $(python --version)"
export LAB_DIR="$run_dir/lab" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$run_dir/product/src"
mkdir -m 0711 "$LAB_DIR"
cd "$run_dir/product"
rm -f /srv/mec06/ui-lab.fresh /srv/mec06/ui-lab.stop
cycle() {
    local tag="$1" rc=0
    /bin/bash scripts/lab-up.sh fresh --double > "$run_dir/labup-$tag.log" 2>&1 || rc=$?
    echo "LABUP $tag rc=$rc ready=$(tail -1 "$run_dir/labup-$tag.log")"
    if test "$rc" = 0; then
        timeout 600s python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" \
            --trust "$LAB_DIR/trust.json" --out "$run_dir/e2e-$tag" --registry-control http://127.0.0.1:26061 \
            > "$run_dir/e2e-$tag.log" 2>&1 || rc=$?
    fi
    echo "E2E $tag rc=$rc"
    echo "E2E_SUMMARY $tag $(tr -d '\n' < "$run_dir/e2e-$tag/summary.json" 2>/dev/null || echo null)"
    echo "E2E_STEPS_BEGIN $tag"
    cat "$run_dir/e2e-$tag/steps.jsonl" 2>/dev/null || true
    echo "E2E_STEPS_END $tag"
    echo "LOG_BEGIN $tag"
    tail -60 "$run_dir/e2e-$tag.log" 2>/dev/null || true
    echo "LOG_END $tag"
    echo "CREDS $(base64 -w0 "$LAB_DIR/credentials.json")"
    echo "LISTEN $(ss -H -ltn | awk '{print $4}' | sort | tr '\n' ' ')"
    echo "READY $tag $(date -u +%FT%TZ)"
}
cycle before
while true; do
    if test -e /srv/mec06/ui-lab.fresh; then rm -f /srv/mec06/ui-lab.fresh; cycle after; fi
    if test -e /srv/mec06/ui-lab.stop; then break; fi
    sleep 2
done
/bin/bash scripts/lab-up.sh stop > /dev/null 2>&1 || true
/bin/bash scripts/lab-postgres.sh stop || true
rm -f /srv/mec06/ui-lab.stop
echo "STOPPED listeners=$(ss -H -ltn | grep -c -E ':(55432|26061|28546|8780) ' || true) $(date -u +%FT%TZ)"
cd /
umount "$run_dir"
rmdir "$run_dir"
echo "CLEANED $run_dir"
'''


def main():
    commit_ref, log_dir, creds_out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    log_dir.mkdir(parents=True, exist_ok=True)
    commit = vr.real_git("rev-parse", commit_ref + "^{commit}").decode().strip()
    tree = RUNS / "tree"
    vr.export_tree(commit, tree)
    fixture.CHECKOUT = tree
    fixture.EVIDENCE = HARNESS
    fixture.git = vr.make_git(commit)
    before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory workspace.")
    archive, digests = fixture.inputs(locked=True)
    if f"{fixture.DISTRO} Stopped 2" not in fixture.wsl_states():
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    meta = {"commit": commit, "productTree": vr.real_git("rev-parse", f"{commit}:product").decode().strip(),
            "tool": {"ui_lab.py": sha256(Path(__file__).read_bytes()).hexdigest()},
            "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
            "resourcesBefore": before, "startedUtc": datetime.now(timezone.utc).isoformat(),
            "scope": "PRIVATE_SYNTHETIC_POSTGRESQL_AND_LOOPBACK_TEST_DOUBLE", "genuineOperations": 0}
    (log_dir / "ui-lab-session.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    fixture.run(fixture.WSL, fixture.GUARD, 45)
    command = fixture.GUARD + b"exec unshare --pid --fork --mount --propagation private --mount-proc /bin/bash -se <<'FIXTURE'\n"
    command += INNER.replace("@TAR@", b64encode(archive).decode()).encode() + b"\nFIXTURE\n"
    log = (log_dir / "ui-lab-session.log").open("w", encoding="utf-8", newline="\n")
    proc = subprocess.Popen(fixture.WSL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    proc.stdin.write(command)
    proc.stdin.close()
    block = None
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith("CREDS "):
            creds_out.write_bytes(b64decode(line[6:]))
            line = f"CREDS <written to the operator's scratch file, {len(line) - 6} base64 chars>"
        elif line.startswith(("E2E_STEPS_BEGIN ", "LOG_BEGIN ")):
            kind, tag = line.split(" ", 1)
            block = (log_dir / f"e2e-{tag}.{'steps.jsonl' if kind.startswith('E2E') else 'log.tail.txt'}").open(
                "w", encoding="utf-8", newline="\n")
        elif line.startswith(("E2E_STEPS_END ", "LOG_END ")):
            block.close()
            block = None
        elif block is not None:
            block.write(line + "\n")
            continue
        log.write(line + "\n")
        log.flush()
        print(line, flush=True)
    code = proc.wait()
    log.write(f"SESSION_EXIT {code} {datetime.now(timezone.utc).isoformat()}\n")
    log.close()
    print(f"SESSION_EXIT {code}", flush=True)
    if f"{fixture.DISTRO} Running 2" in fixture.wsl_states():
        subprocess.run(["wsl.exe", "--terminate", fixture.DISTRO], timeout=35, check=True, capture_output=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
