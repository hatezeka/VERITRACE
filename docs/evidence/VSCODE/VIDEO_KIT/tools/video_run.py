"""Video kit presenter transcript (VSCODE_VIDEO_KIT_ADDENDUM.md step 3) on Windows/WSL, outside the
network-isolated fixture, against a TEST DOUBLE laboratory.

    py -3.14 -B video_run.py LABEL --commit <merged commit>

Inside VERITRACE-MEC06-TEST (the retained VERITRACE-LAB distro is not touched) with the outbound variant of the
fixture (outbound.py: `unshare --pid --mount`, tmpfs, no `--net`), exactly the addendum's commands, from product/:

    scripts/lab-up.sh fresh --double
    python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
        --out "$LAB_DIR/video" --auto 0
    scripts/lab-up.sh stop

Scene 4 reads the committed genuine records, so docs/evidence/<record>/** of the same commit is staged next to
product/ (digest-checked inside the namespace). No genuine lab is started; the presenter's refusal of a genuine
Registry is covered by the stub tests in product/tests/test_video_demo.py (IO3 backend runs). Evidence:
evidence/VIDEO_KIT/<LABEL>.json with the raw presenter stdout; never overwritten.
"""

import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

TOOLS = Path(__file__).resolve().parent
RUNS = TOOLS.parent.parent / "veritrace-vscode-runs"
HARNESS = RUNS / "harness"
sys.path.insert(0, str(HARNESS))
sys.path.insert(0, str(TOOLS))
import vscode_run as vr  # noqa: E402  (pinned-input checks run on import)
import outbound  # noqa: E402

fixture = vr.fixture
RECORDS = ("COMPETITION_GENUINE_PROFILE", "COMPETITION_TESTNET", "BCBCTI_PRODUCT_SUBMISSION_GENUINE")

VIDEO_BLOCK = r'''if test "$COMPONENT_SUITE" = video; then
    command -v curl >/dev/null
    code=0
    V="$run_dir/video-run"
    mkdir -p "$V"
    (cd "$run_dir" && sha256sum -c records.sha256 >/dev/null) || code=10
    egress_start
    /bin/bash scripts/lab-up.sh fresh --double > "$run_dir/labup.private.log" 2>&1 || code=20
    ready=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    vexit=""
    if test "$code" = 0; then
        vexit=0
        timeout 600s python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json" \
            --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/video" --auto 0 > "$V/stdout.txt" 2> "$V/stderr.txt" || vexit=$?
        test "$vexit" = 0 || code=30
    fi
    stop_exit=0
    /bin/bash scripts/lab-up.sh stop > "$V/stop.txt" 2>&1 || stop_exit=$?
    egress_stop
    for _ in $(seq 1 100); do
        test -z "$(ss -H -ltn | awk '{print $4}' | sort -u | comm -13 "$run_dir/listeners-baseline.txt" - | grep -v ':55432$')" && break
        sleep 0.2
    done
    python -B - "$V" "$code" "$vexit" "$stop_exit" "$ready" "$run_dir" <<'RESULT'
import json
import sys
from pathlib import Path
v, run_dir = Path(sys.argv[1]), Path(sys.argv[6])
def read(p):
    return p.read_text(errors="replace") if p.exists() else None
try:
    ready = json.loads(sys.argv[5])
except ValueError:
    ready = sys.argv[5][:300]
print(json.dumps({"pytestExitCode": int(sys.argv[2]), "presenterExit": sys.argv[3], "labStopExit": int(sys.argv[4]),
                  "readiness": ready, "stdout": read(v / "stdout.txt"), "stderr": read(v / "stderr.txt"),
                  "labStop": read(v / "stop.txt"), "netLinks": (read(run_dir / "netlinks.txt") or "").split(),
                  "listenersBaseline": (read(run_dir / "listeners-baseline.txt") or "").split(),
                  "egress": (read(run_dir / "egress.txt") or "").splitlines(),
                  "egressSamples": len((read(run_dir / "egress.raw") or "").splitlines())}, sort_keys=True))
RESULT
    exit "$code"
fi
'''


def stage_records(archive: bytes, commit: str) -> tuple[bytes, dict]:
    names = []
    for rec in RECORDS:
        names += [n for n in vr.real_git("ls-tree", "-r", "--name-only", commit, "--", f"docs/evidence/{rec}")
                  .decode().splitlines() if n]
    digests = {}
    buf = io.BytesIO(archive)
    with tarfile.open(fileobj=buf, mode="a") as tar:
        for name in names:
            data = vr.real_git("cat-file", "blob", f"{commit}:{name}")
            digests[name] = sha256(data).hexdigest()
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
        manifest = "".join(f"{d}  {n}\n" for n, d in digests.items()).encode()
        info = tarfile.TarInfo("records.sha256")
        info.size, info.mode = len(manifest), 0o600
        tar.addfile(info, io.BytesIO(manifest))
    if not digests:
        raise SystemExit("no committed record to show in scene 4")
    return buf.getvalue(), digests


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    opt = ap.parse_args()
    dest = RUNS / "evidence" / "VIDEO_KIT" / f"{opt.label}.json"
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
    before, waited = fixture.resources(), 0
    while before["availablePhysicalBytes"] < 9 * 2**30 and waited < 300:
        vr.time.sleep(10)
        waited += 10
        before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory workspace.")
    archive, digests = fixture.inputs(locked=True)
    archive, record_digests = stage_records(archive, commit)
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.VIDEO_KIT", "label": opt.label, "suite": "video",
        "scope": "PRESENTER_TRANSCRIPT_TEST_DOUBLE_LAB_OUTBOUND_VARIANT",
        "networkIsolation": ("none: unshare --pid --fork --mount without --net (shares the WSL network namespace); "
                             "the addendum asks for the run outside the network-isolated fixture"),
        "candidateCommit": commit, "requestedRef": opt.commit, "productTree": tree_sha,
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "recordDigests": record_digests,
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "toolDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(TOOLS.iterdir()) if p.is_file()},
        "commands": ["scripts/lab-up.sh fresh --double",
                     'python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json" --trust '
                     '"$LAB_DIR/trust.json" --out "$LAB_DIR/video" --auto 0',
                     "scripts/lab-up.sh stop"],
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "genuineOperations": 0, "status": "BLOCKED",
    }
    started = False
    try:
        src = (HARNESS / "codex_backend_qa.reference.py").read_text(encoding="utf-8")
        namespace = {"__file__": str(HARNESS / "codex_backend_qa.reference.py"), "__name__": "codex_backend_qa"}
        exec(compile(src.split("\ndef main():")[0].replace("import run_fixture as fixture", "fixture = None"),
                     "qa", "exec"), namespace)
        namespace["fixture"] = fixture
        script = outbound.transform(namespace["test_script"]())
        run_anchor = "code=0\ntimeout 720s python -B -m pytest"
        assert script.count(run_anchor) == 1
        script = script.replace(run_anchor, VIDEO_BLOCK + run_anchor)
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
        command += b"export run_dir TARGETS='tests' LOCK_SCOPE=adopted COMPONENT_SUITE=video\n"
        command += script.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 1500, check=False)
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
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"),
                      "presenterExit": res.get("presenterExit"), "labStopExit": res.get("labStopExit"),
                      "egress": res.get("egress"), "blocker": evidence.get("blocker"),
                      "setup": evidence.get("setupSummary")}, indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
