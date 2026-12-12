"""VS Code integration-owner reproduction runs in the private synthetic fixture.

Derived from the PART 1 harness (part1_reproduce.py). It reuses the unmodified Codex fixture harness
(run_fixture.py, pinned below) and its in-namespace test script. Differences from PART 1:

* any commit of the private clone can be staged, including local probe commits for before evidence;
  the product is exported with `git archive` into a private tree, never taken from a working tree;
* the F04 companion commit is selectable (v1.0 publication 8dd8114 or the v1.1 revision);
* suite `e2e` runs the README reviewer path inside the namespace:
  `scripts/lab-up.sh fresh --double`, then `scripts/e2e_workflow.py --registry-control`.
* suite `e2e-external` (WP5) starts the labelled TEST DOUBLE as an independent "external" endpoint on
  26061/28546 (not via lab-up), then runs `scripts/lab-up.sh fresh --registry ... --rpc ...` and the same
  e2e workflow; the observer's laboratory pins record is captured.

* suite `reference` replays the pinned P26/P27/P28 reference tests (tests/soc/test_p26_missing_evidence.py,
  test_p27_cti.py, test_p28_bcbcti.py) in the fixture's own `soc` scope, with the seven files of
  SOC_REFERENCE_TEST_INTAKE.json (Codex qualification, source 0d890b0a) staged and digest-checked.

No genuine Registry, chain, STIX or package operation is performed. The fixture runs in
VERITRACE-MEC06-TEST under unshared net/pid/mount namespaces with loopback only, on a 1 GiB tmpfs.
Evidence is never overwritten.
"""

import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parent / "veritrace-part1-checkpoint-a" / "repo.git"  # private bare clone shared with the worktree
REFERENCE_CACHE = ROOT.parent / "veritrace-part1-checkpoint-a" / "tree-e72b501" / ".cache"  # pinned wheels + F04.02 refs
SOC_REFERENCE = ROOT.parent / "veritrace-total-remediation" / ".cache" / "soc-reference-qualification"  # read-only
SOC_TARGETS = "tests/soc/test_p26_missing_evidence.py tests/soc/test_p27_cti.py tests/soc/test_p28_bcbcti.py"
F04_V10 = "8dd8114a4f86de2c3372a22775e127b529de1d2e"
PINNED = {
    "run_fixture.py": "4f126b1f89601b9428dea51646da31bf9a239128e41390b114f83292a2ba92be",
    "F04_02_SOURCE_INTAKE.json": "6f84dee42f18ea8a4fe67650e450f33f17b2436b63fe004139ee914c5e010ef6",
    "MEC06_SOURCE_INTAKE.json": "b6e2757e4586f0528cf517a973cb605d358744d7b38439a0d0e6176d251bf544",
    "codex_backend_qa.reference.py": "d42b81bbe739330bc8869d3aa20ab27ca8380c0be764b1818c035b51e2f5ab4c",
}
for name, digest in PINNED.items():
    if sha256((HERE / name).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"Harness input changed: {name}")

sys.path.insert(0, str(HERE))
import run_fixture as fixture  # noqa: E402
import time  # noqa: E402

# The two preregistered EXP-05 pilot inputs read by tests/test_exp05_sensitivity.py (named in the Codex handoff).
EXP05_INPUTS = ["docs/research/EXP05_SYNTHETIC_PILOT/PREREGISTRATION.sha256",
                "docs/research/EXP05_SYNTHETIC_PILOT/TRACES.jsonl"]
# IO5: the recorded genuine P04.02 data read by tests/test_bcb03_m12_binding.py
# (test_bcb03_wrapper_check_on_the_recorded_genuine_bcbcti_tar, added in v5 9773233).
BCB03_INPUTS = ["docs/evidence/P04.02/RESULTS.json", "docs/evidence/P04.02/SYNTHETIC_FIXTURES.json"]
fixture.CANONICAL_INPUTS = fixture.CANONICAL_INPUTS + EXP05_INPUTS + BCB03_INPUTS

E2E_BLOCK = r'''if test "$COMPONENT_SUITE" = e2e || test "$COMPONENT_SUITE" = e2e-external \
        || test "$COMPONENT_SUITE" = e2e-tar-profile || test "$COMPONENT_SUITE" = bcbcti; then
    command -v curl >/dev/null
    code=0
    ext_pid=""
    bc_pid=""
    bc_code=""
    e2e_extra=()
    if test "$COMPONENT_SUITE" = e2e-tar-profile; then e2e_extra=(--tar-profile); fi
    if test "$COMPONENT_SUITE" = bcbcti; then
        # Labelled BCBCTI TEST DOUBLE on loopback and the runbook's bcbcti.env (VERITRACE_BCBCTI_* keys only).
        (cd lab && exec python3 -B bcbcti_double.py --port 18081) > "$run_dir/bcbcti-double.private.log" 2>&1 &
        bc_pid=$!
        for _ in $(seq 1 100); do
            python3 -c 'import socket;socket.create_connection(("127.0.0.1",18081),0.2)' 2>/dev/null && break; sleep 0.1
        done
        mkdir -p "$LAB_DIR"
        printf '%s\n' 'VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18081' 'VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE' \
            'VERITRACE_BCBCTI_COLLECTIONS=1e9a75e0-0a6b-412f-a445-fb050f3523b7' 'VERITRACE_BCBCTI_WRITE_ENABLED=true' \
            'VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE run (VS Code fixture, 2026-12-11); no genuine write' \
            > "$LAB_DIR/bcbcti.env"
    fi
    if test "$COMPONENT_SUITE" = e2e-external; then
        (cd lab && exec python3 -B registry_double.py --registry-port 26061 --rpc-port 28546) \
            > "$run_dir/external-double.private.log" 2>&1 &
        ext_pid=$!
        for _ in $(seq 1 100); do
            curl -s -o /dev/null http://127.0.0.1:26061/swagger/v1/swagger.json && break; sleep 0.1
        done
        /bin/bash scripts/lab-up.sh fresh --registry http://127.0.0.1:26061 --rpc http://127.0.0.1:28546 \
            > "$run_dir/labup.private.log" 2>&1 || code=$?
    else
        /bin/bash scripts/lab-up.sh fresh --double > "$run_dir/labup.private.log" 2>&1 || code=$?
    fi
    pins=$(cat "$LAB_DIR/upstream-pins.json" 2>/dev/null || echo null)
    pins_table=$(grep -A14 "LABORATORY PINS" "$run_dir/labup.private.log" 2>/dev/null | head -15 || true)
    vault_profile="keyFileLine=$(grep -c '^VERITRACE_VAULT_KEY_FILE=' "$LAB_DIR/app.env" 2>/dev/null || true)"
    vault_profile="$vault_profile requireEncryptedLine=$(grep -c '^VERITRACE_VAULT_REQUIRE_ENCRYPTED=1$' "$LAB_DIR/app.env" 2>/dev/null || true)"
    vault_profile="$vault_profile requireEncryptedMarker=$(test -f "$LAB_DIR/vault.require-encrypted" && echo 1 || echo 0)"
    ready=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    if test "$code" = 0 && test "$COMPONENT_SUITE" = bcbcti; then
        bc_code=0
        PYTHONPATH=src VERITRACE_ENV_FILE="$LAB_DIR/app.env" timeout 600s python3 scripts/bcbcti_submission_run.py \
            --credentials "$LAB_DIR/credentials.json" --upstream-collection 1e9a75e0-0a6b-412f-a445-fb050f3523b7 \
            --out "$LAB_DIR/bcbcti" > "$run_dir/bcbcti.private.log" 2>&1 || bc_code=$?
    fi
    if test "$code" = 0; then
        timeout 600s python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" \
            --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061 \
            "${e2e_extra[@]}" > "$run_dir/e2e.private.log" 2>&1 || code=$?
    fi
    if test -n "$bc_code" && test "$bc_code" != 0 && test "$code" = 0; then code=$bc_code; fi
    /bin/bash scripts/lab-up.sh stop >/dev/null 2>&1 || true
    if test -n "$ext_pid"; then kill "$ext_pid" 2>/dev/null || true; fi
    if test -n "$bc_pid"; then kill "$bc_pid" 2>/dev/null || true; fi
    python -B - "$LAB_DIR/e2e" "$code" "$ready" "$pins" "$pins_table" "$vault_profile" "$LAB_DIR/bcbcti" <<'RESULT'
import json
import sys
from pathlib import Path
out, code, ready = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
try:
    pins = json.loads(sys.argv[4])
except ValueError:
    pins = sys.argv[4][:300]
pins_table = sys.argv[5].splitlines()
vault_profile = {k: int(v) if v.isdigit() else None for k, _, v in (item.partition("=") for item in sys.argv[6].split())}
cases, summary = {}, None
if (out / "steps.jsonl").exists():
    for n, line in enumerate((out / "steps.jsonl").read_text().splitlines(), 1):
        step = json.loads(line)
        cases[f"{n:02d} {step['step']}"] = step["result"] if step["result"] == "PASS" else {
            "status": "FAIL", "summary": f"expected={step['expected']} observed={step['observed']}"[:200]}
if (out / "summary.json").exists():
    summary = json.loads((out / "summary.json").read_text())
bc_out, bc_summary = Path(sys.argv[7]), None
if (bc_out / "steps.jsonl").exists():
    for n, line in enumerate((bc_out / "steps.jsonl").read_text().splitlines(), 1):
        step = json.loads(line)
        cases[f"B{n:02d} {step['step']}"] = step["result"] if step["result"] == "PASS" else {
            "status": "FAIL", "summary": f"expected={step['expected']} observed={step['observed']}"[:200]}
if (bc_out / "summary.json").exists():
    s = json.loads((bc_out / "summary.json").read_text())
    sub = s.get("submission") or {}
    bc_summary = {"steps": s.get("steps"), "failures": s.get("failures"),
                  "submission": {k: sub.get(k) for k in ("state", "upstream_kind", "external_writes",
                                                         "write_authorization", "target_collection")}}
try:
    ready = json.loads(ready)
except ValueError:
    ready = ready[:300]
print(json.dumps({"pytestExitCode": code, "cases": cases, "e2eSummary": summary, "bcbctiSummary": bc_summary,
                  "readiness": ready,
                  "upstreamPins": pins, "upstreamPinsTable": pins_table, "vaultProfile": vault_profile},
                 sort_keys=True))
RESULT
    exit "$code"
fi
'''


def real_git(*args):
    return subprocess.check_output(["git", "-c", "safe.directory=*", "--git-dir", str(REPO), *args], timeout=120)


def make_git(commit):
    def git(*args):
        if args[:1] == ("ls-files",) and "-s" in args:
            return real_git("ls-tree", "-r", "-z", commit, "--", "product")
        if args[:1] == ("ls-files",):
            return real_git("ls-tree", "-r", "-z", "--name-only", commit, "--", "product")
        if args == ("rev-parse", "HEAD"):
            return real_git("rev-parse", commit)
        if args[:1] == ("cat-file",):
            return real_git(*args)
        raise RuntimeError(f"Unmapped git call {args}")
    return git


def export_tree(commit, tree):
    """Private export of the committed product tree (plus the pinned reference cache)."""
    if tree.exists():
        shutil.rmtree(tree)
    tree.mkdir(parents=True)
    data = real_git("archive", "--format=tar", commit, "product", *fixture.CANONICAL_INPUTS)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(tree, filter="tar")
    shutil.copytree(REFERENCE_CACHE, tree / ".cache")
    shutil.copytree(SOC_REFERENCE, tree / ".cache" / "soc-reference-qualification")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("label")
    parser.add_argument("--wp", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--targets", default="tests")
    parser.add_argument("--suite", choices=("product", "f04", "e2e", "e2e-external", "reference", "e2e-tar-profile",
                                            "bcbcti", "testnet-helper"), default="product")
    parser.add_argument("--f04-commit", default=F04_V10)
    parser.add_argument("--deselect", action="append", default=[], help="pytest node id excluded (recorded)")
    parser.add_argument("--env", action="append", default=[], help="VT_*=VALUE exported inside the namespace")
    opt = parser.parse_args()
    for item in opt.env:
        key, sep, value = item.partition("=")
        if not sep or not key.startswith("VT_") or not key.isidentifier() or not value.isalnum():
            raise SystemExit(f"Refusing environment override {item!r}")
    for item in opt.deselect:
        if not all(c.isalnum() or c in "_/.:[]-" for c in item):
            raise SystemExit(f"Refusing deselect {item!r}")
    dest = ROOT / "evidence" / opt.wp / f"{opt.label}.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    commit = real_git("rev-parse", opt.commit + "^{commit}").decode().strip()
    tree = ROOT / "tree"
    export_tree(commit, tree)
    fixture.CHECKOUT = tree
    fixture.EVIDENCE = HERE
    fixture.git = make_git(commit)
    tree_sha = real_git("rev-parse", f"{commit}:product").decode().strip()
    targets = (SOC_TARGETS if opt.suite == "reference" else opt.targets).split()

    before, waited = fixture.resources(), 0
    while before["availablePhysicalBytes"] < 9 * 2**30 and waited < 300:  # WSL returns memory after terminate
        time.sleep(10)
        waited += 10
        before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory workspace.")
    archive, digests = fixture.inputs(locked=True, soc_reference=opt.suite == "reference")
    f04_digests = {}
    if opt.suite in ("f04", "testnet-helper"):
        # F04: the pinned F04 test tree. testnet-helper: infrastructure/compellio/testnet from the candidate itself.
        f04 = real_git("rev-parse", (opt.f04_commit if opt.suite == "f04" else commit) + "^{commit}").decode().strip()
        src_dir = "security/f04/tests" if opt.suite == "f04" else "infrastructure/compellio/testnet"
        names = [n for n in real_git("ls-tree", "-r", "--name-only", f04, "--", src_dir)
                 .decode().splitlines() if n.endswith(".py")]
        buf = io.BytesIO(archive)
        with tarfile.open(fileobj=buf, mode="a") as tar:
            for name in names:
                data = real_git("cat-file", "blob", f"{f04}:{name}")
                f04_digests["support/" + name] = sha256(data).hexdigest()
                info = tarfile.TarInfo("support/" + name)
                info.size, info.mode = len(data), 0o644
                tar.addfile(info, io.BytesIO(data))
            manifest = "".join(f"{d}  {n}\n" for n, d in f04_digests.items()).encode()
            info = tarfile.TarInfo("f04.sha256")
            info.size, info.mode = len(manifest), 0o600
            tar.addfile(info, io.BytesIO(manifest))
        archive = buf.getvalue()
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    harness = {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HERE.iterdir()) if p.is_file()}
    evidence = {
        "campaign": f"VSCODE.{opt.wp}", "label": opt.label,
        "scope": "PRIVATE_SYNTHETIC_POSTGRESQL_AND_LOOPBACK_DOUBLE",
        "candidateCommit": commit, "productTree": tree_sha,
        "inventorySource": "git ls-tree of the commit; product exported with git archive (no working tree)",
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "otherInputDigests": {k: v for k, v in digests.items() if not k.startswith("product/")},
        "harnessDigests": harness, "suite": opt.suite, "environment": opt.env, "deselected": opt.deselect,
        "f04Commit": f04 if opt.suite == "f04" else None, "f04FileDigests": f04_digests,
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "canonicalInputs": fixture.CANONICAL_INPUTS,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "targets": targets,
        "externalOperations": 0, "genuineOperations": 0, "status": "BLOCKED",
    }
    started = False
    try:
        src = (HERE / "codex_backend_qa.reference.py").read_text(encoding="utf-8")
        namespace = {"__file__": str(HERE / "codex_backend_qa.reference.py"), "__name__": "codex_backend_qa"}
        exec(compile(src.split("\ndef main():")[0].replace("import run_fixture as fixture", "fixture = None"), "qa", "exec"), namespace)
        namespace["fixture"] = fixture
        script = namespace["test_script"]()
        anchor = 'if test "$COMPONENT_SUITE" = yes; then'
        assert script.count(anchor) == 1
        script = script.replace(anchor, 'if test "$COMPONENT_SUITE" = f04; then\n'
                                '    (cd "$run_dir" && sha256sum -c f04.sha256 >/dev/null)\n'
                                '    export VT_PRODUCT_ROOT="$run_dir/product" VT_F04_SRC="$run_dir/product/src"\n'
                                '    cd "$run_dir/support/security/f04"\n'
                                'fi\n'
                                'if test "$COMPONENT_SUITE" = testnet-helper; then\n'
                                '    (cd "$run_dir" && sha256sum -c f04.sha256 >/dev/null)\n'
                                '    cd "$run_dir/support/infrastructure/compellio/testnet"\n'
                                'fi\n' + anchor)
        run_anchor = "code=0\ntimeout 720s python -B -m pytest"
        assert script.count(run_anchor) == 1
        script = script.replace(run_anchor, E2E_BLOCK + run_anchor)
        if opt.deselect:
            flags = 'test_flags=()\n'
            assert script.count(flags) == 1
            script = script.replace(flags, "test_flags=(" + " ".join(f"--deselect '{d}'" for d in opt.deselect) + ")\n")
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
        command += f"export run_dir TARGETS='{' '.join(targets)}' LOCK_SCOPE={'soc' if opt.suite == 'reference' else 'adopted'} COMPONENT_SUITE={opt.suite if opt.suite not in ('product', 'reference') else 'no'}\n".encode()
        command += "".join(f"export {item}\n" for item in opt.env).encode()
        command += script.encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 1500, check=False)
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        cases = next((json.loads(line) for line in lines if line.startswith("{")), None)
        evidence["versions"] = [l for l in lines if l.startswith(("Python ", "postgres ", "cryptography ", "openssl\t", "libssl3t64\t"))]
        evidence["results"] = cases
        evidence["exitCode"] = result.returncode
        evidence["status"] = ("PASS" if result.returncode == 0 else "FAIL") if cases else "BLOCKED"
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
    cases = (evidence.get("results") or {}).get("cases", {})
    counts = {}
    for v in cases.values():
        k = v if isinstance(v, str) else v.get("status", "?")
        counts[k] = counts.get(k, 0) + 1
    print(json.dumps({"status": evidence["status"], "collected": len(cases), "counts": counts,
                      "nonPass": {k: v for k, v in cases.items() if v != "PASS"},
                      "blocker": evidence.get("blocker"), "setup": evidence.get("setupSummary"),
                      "e2eSummary": (evidence.get("results") or {}).get("e2eSummary"),
                      "versions": evidence.get("versions")}, indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
