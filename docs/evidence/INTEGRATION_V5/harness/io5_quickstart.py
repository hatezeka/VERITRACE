"""IO5 step 2.7 (VSCODE_V5_PROMPT): the clean-install reviewer quickstart on a fresh clone of the v5 candidate.

    py -3.14 -B io5_quickstart.py LABEL --commit <IO5 commit> --branch <local branch at that commit>

A git bundle of the branch (full history) is created on the host and piped into VERITRACE-MEC06-TEST on stdin; the
distro has no /mnt/c, and no GitHub credential enters it. Inside the outbound variant of the fixture (outbound.py:
fixture guard, `unshare --pid --fork --mount`, tmpfs, no `--net`, egress sampler), as root:

    git clone --branch <branch> v5.bundle repo && cd repo        # HEAD must equal the commit, tree clean
    sudo product/scripts/reviewer-quickstart.sh --with-tests     # (without sudo if the distro has none; recorded)

The quickstart creates product/.venv with the distro's CPython 3.12 and installs requirements.lock and
requirements-test.lock from PyPI (hash-checked, wheels only). It is the reviewer's environment, not the fixture's:
PATH=/usr/sbin:/usr/bin:/bin (the fixture's /srv/mec06/venv is not on it). HOME and TMPDIR point into the tmpfs, so
pip's cache and the quickstart's LAB_DIR leave nothing in the distro. The run uses umask 022, as a reviewer's shell.

Evidence: evidence/INTEGRATION_V5/<LABEL>.json with the console output; the tmpfs HOME is shown as <HOME> and the
tmpfs run directory as <RUN>. Never overwritten. No genuine Registry, BCBCTI or chain operation; the only intended
egress is PyPI (pypi.org, files.pythonhosted.org).
"""

import argparse
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
RUNS = TOOLS.parent.parent / "veritrace-vscode-runs"
HARNESS = RUNS / "harness"
sys.path.insert(0, str(HARNESS))
sys.path.insert(0, str(TOOLS))
import vscode_run as vr  # noqa: E402  (pinned-input checks run on import)
import outbound  # noqa: E402

fixture = vr.fixture

BODY = r'''set -euo pipefail
umask 022
test "$$" -eq 1
test ! -e /mnt/c/Users
run_dir=$(mktemp -d /srv/mec06/vscode.XXXXXX)
mount -t tmpfs -o size=3072m,mode=0755,nodev,nosuid tmpfs "$run_dir"
export PATH=/usr/sbin:/usr/bin:/bin HOME="$run_dir/home" TMPDIR="$run_dir/tmp"
mkdir -p "$HOME" "$TMPDIR" "$run_dir/out"
O="$run_dir/out"
ss -H -ltn | awk '{print $4}' | sort -u > "$run_dir/listeners-baseline.txt"
''' + outbound.PRELUDE + r'''
{
    echo "git=$(git --version 2>&1 || echo missing)"
    echo "python3.12=$(python3.12 --version 2>&1 || echo missing)"
    echo "postgres=$(/usr/lib/postgresql/16/bin/postgres --version 2>&1 || echo missing)"
    echo "sudo=$(command -v sudo || echo missing)"
    echo "uname=$(uname -srm)"
    echo "os=$(. /etc/os-release && echo "$PRETTY_NAME")"
} > "$O/environment.txt"
base64 -d > "$run_dir/v5.bundle" <<'BUNDLE'
@BUNDLE@
BUNDLE
echo "@BUNDLE_SHA@  $run_dir/v5.bundle" | sha256sum -c - >/dev/null
cd "$run_dir"
git clone --quiet --branch "@BRANCH@" v5.bundle repo > "$O/clone.txt" 2>&1
cd repo
head=$(git rev-parse HEAD)
dirty=$(git status --porcelain | wc -l)
egress_start
rc=0
t0=$(date +%s)
if command -v sudo >/dev/null; then
    sudo -E env PATH="$PATH" HOME="$HOME" TMPDIR="$TMPDIR" product/scripts/reviewer-quickstart.sh --with-tests \
        > "$O/console.txt" 2>&1 || rc=$?
    how="sudo product/scripts/reviewer-quickstart.sh --with-tests"
else
    product/scripts/reviewer-quickstart.sh --with-tests > "$O/console.txt" 2>&1 || rc=$?
    how="product/scripts/reviewer-quickstart.sh --with-tests (no sudo in the distro; already root)"
fi
elapsed=$(( $(date +%s) - t0 ))
egress_stop
lab=$(grep -o 'LAB_DIR=[^)]*' "$O/console.txt" | head -1 | cut -d= -f2 || true)
if test -n "$lab" && test -d "$lab"; then
    tail -n 40 "$lab/pytest.txt" > "$O/pytest-tail.txt" 2>/dev/null || true
    cp "$lab/e2e/summary.json" "$O/e2e-summary.json" 2>/dev/null || true
    cp "$lab/e2e.txt" "$O/e2e-console.txt" 2>/dev/null || true
fi
for _ in $(seq 1 100); do
    test -z "$(ss -H -ltn | awk '{print $4}' | sort -u | comm -13 "$run_dir/listeners-baseline.txt" -)" && break; sleep 0.2
done
leftover=$(ss -H -ltn | awk '{print $4}' | sort -u | comm -13 "$run_dir/listeners-baseline.txt" - | tr '\n' ' ')
pip_freeze=$(product/.venv/bin/python -m pip freeze 2>/dev/null | wc -l || echo 0)
venv_python=$(product/.venv/bin/python --version 2>&1 || echo missing)
cp "$run_dir/egress.txt" "$O/egress.txt" 2>/dev/null || true
printf '%s\n' "head=$head" "dirty=$dirty" "rc=$rc" "elapsed=$elapsed" "how=$how" "leftoverListeners=$leftover" \
    "pipFreezeLines=$pip_freeze" "venvPython=$venv_python" "home=$HOME" "runDir=$run_dir" > "$O/result.txt"
echo "OUT_TAR_BEGIN"
tar -C "$O" -czf - . | base64 -w0
echo
echo "OUT_TAR_END"
cd /
umount "$run_dir" || true
rmdir "$run_dir" || true
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--branch", required=True)
    opt = ap.parse_args()
    (RUNS / "evidence" / "INTEGRATION_V5").mkdir(parents=True, exist_ok=True)
    dest = RUNS / "evidence" / "INTEGRATION_V5" / f"{opt.label}.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest}")
    commit = vr.real_git("rev-parse", opt.commit + "^{commit}").decode().strip()
    branch_commit = vr.real_git("rev-parse", f"refs/heads/{opt.branch}^{{commit}}").decode().strip()
    if branch_commit != commit:
        raise SystemExit(f"branch {opt.branch} is at {branch_commit}, not {commit}")
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path = Path(tmp) / "v5.bundle"
        vr.real_git("bundle", "create", str(bundle_path), f"refs/heads/{opt.branch}")
        bundle = bundle_path.read_bytes()
    bundle_sha = sha256(bundle).hexdigest()
    before, waited = fixture.resources(), 0
    while before["availablePhysicalBytes"] < 9 * 2**30 and waited < 300:
        vr.time.sleep(10)
        waited += 10
        before = fixture.resources()
    fixture.check_floor(before, 3 * 2**30)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the 3 GiB tmpfs and the laboratory.")
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.INTEGRATION_V5", "label": opt.label, "suite": "reviewer-quickstart-clean-install",
        "scope": "OUTBOUND_VARIANT_PYPI_ONLY_LOOPBACK_TEST_DOUBLE_LAB",
        "candidateCommit": commit, "branch": opt.branch,
        "productTree": vr.real_git("rev-parse", f"{commit}:product").decode().strip(),
        "bundle": {"sha256": bundle_sha, "bytes": len(bundle), "refs": [f"refs/heads/{opt.branch}"]},
        "command": "sudo product/scripts/reviewer-quickstart.sh --with-tests",
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "toolDigests": {name: sha256((TOOLS / name).read_bytes()).hexdigest()
                        for name in ("io5_quickstart.py", "outbound.py")},
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "genuineOperations": 0, "status": "BLOCKED",
        "sanitization": "tmpfs HOME -> <HOME>, tmpfs run directory -> <RUN>",
    }
    started = False
    try:
        body = (BODY.replace("@BUNDLE@", b64encode(bundle).decode()).replace("@BUNDLE_SHA@", bundle_sha)
                .replace("@BRANCH@", opt.branch))
        started = True
        fixture.run(fixture.WSL, fixture.GUARD, 45)
        evidence["resourcesAfterStartup"] = fixture.resources()
        command = fixture.GUARD + outbound.UNSHARE + body.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 2400, check=False)
        text = result.stdout.decode("utf-8", "replace")
        evidence["exitCode"] = result.returncode
        if "OUT_TAR_BEGIN" in text:
            import io
            import tarfile
            blob = text.split("OUT_TAR_BEGIN", 1)[1].split("OUT_TAR_END", 1)[0].strip()
            files = {}
            with tarfile.open(fileobj=io.BytesIO(b64decode(blob)), mode="r:gz") as tar:
                for m in tar.getmembers():
                    if m.isfile():
                        files[m.name.lstrip("./")] = tar.extractfile(m).read().decode("utf-8", "replace")
            res = dict(line.split("=", 1) for line in files.get("result.txt", "").splitlines() if "=" in line)
            home, run_dir = res.get("home", "\0"), res.get("runDir", "\0")

            def clean(s):
                return s.replace(home, "<HOME>").replace(run_dir, "<RUN>")
            files = {k: clean(v) for k, v in files.items()}
            res = {k: clean(v) for k, v in res.items()}
            evidence["files"] = files
            evidence["result"] = res
            console = files.get("console.txt", "")
            evidence["passedLine"] = "REVIEWER QUICKSTART: PASSED" in console
            ok = (res.get("rc") == "0" and evidence["passedLine"] and res.get("head") == commit
                  and res.get("dirty") == "0" and not res.get("leftoverListeners", "").strip())
            evidence["status"] = "PASS" if ok else "FAIL"
        if result.stderr:
            evidence["setupSummary"] = result.stderr.decode("utf-8", "replace").splitlines()[-12:]
    except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError, ValueError) as error:
        evidence["blocker"] = f"{type(error).__name__}: {error}"
    finally:
        if started and f"{fixture.DISTRO} Running 2" in fixture.wsl_states():
            subprocess.run(["wsl.exe", "--terminate", fixture.DISTRO], timeout=35, check=True, capture_output=True)
        evidence["wslAfter"] = fixture.wsl_states()
        evidence["resourcesAfter"] = fixture.resources()
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        dest.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    files = evidence.get("files") or {}
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"),
                      "result": evidence.get("result"), "environment": files.get("environment.txt"),
                      "egress": files.get("egress.txt"), "blocker": evidence.get("blocker"),
                      "setup": evidence.get("setupSummary")}, indent=1))
    print(files.get("console.txt", ""))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
