"""AUTH-03 run A (TAR Profile) in the private fixture namespace. Derived from wp8_run.py (sha256 6abb19a9, kept
unchanged as the WP8/AUTH-02 history); the fixture, image, Anvil and namespace handling are identical.

    py -3.14 -B auth03_run.py LABEL --commit veritrace-challenge3-submission-v2 --suite genuine-rehearsal
    py -3.14 -B auth03_run.py LABEL --commit veritrace-challenge3-submission-v2 --suite genuine \
        --authorization-file AUTH03.txt

Differences from wp8_run.py:
  * campaign VSCODE.AUTH03, evidence under evidence/AUTH03/, its own marker GENUINE_RUN_ATTEMPTED_AUTH03 (a second
    genuine invocation is refused); the WP8 marker and the WP8 records are hashed before and after and must be
    present and unchanged;
  * the candidate must be the v2 tag and its product tree the tested tree d05f4a4 (INTEGRATION_OPTIONAL);
  * competition_genuine_run.sh runs with VERITRACE_GENUINE_TAR_PROFILE=1 and
    RECORD_DIR=../docs/evidence/COMPETITION_GENUINE_PROFILE (inside the fixture's tmpfs), exactly as AUTH-03 says;
  * the rehearsal runs the guarded script with the same profile setting (it must refuse at its preflight with no
    TAR post) and then the procedure with --tar-profile on the TEST DOUBLE; its TEST_DOUBLE_REHEARSAL record is
    written under the private tmpfs ($G/record), never to a COMPETITION_GENUINE* path;
  * the authorization is read from a file and recorded verbatim; it must name AUTH-03.

The retained stores (VERITRACE-LAB WSL, the Windows-native Registry, Anvil, BCBCTI and Explorer) are not touched:
the harness refuses to start unless the fixture distro is stopped and records the WSL states before and after.
Afterwards the chain is read to count contract creations (the AUTH-03 balance: at most 2).
"""

import argparse
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

TOOLS = Path(__file__).resolve().parent
WP8 = TOOLS.parent
RUNS = WP8.parent / "veritrace-vscode-runs"
HARNESS = RUNS / "harness"
sys.path.insert(0, str(HARNESS))
import vscode_run as vr  # noqa: E402  (pinned-input checks run on import)

fixture = vr.fixture
ANVIL_SHA256 = "b47362d2159aa0f2f575320e5e529bb5a91093cb62dc6bd30c0022018aa9f738"  # attested member of v1.5.1
IMAGE_MANIFEST = "sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7"
WP8_MARKER = RUNS / "evidence" / "WP8" / "GENUINE_RUN_ATTEMPTED"
CAMPAIGN_DIR = RUNS / "evidence" / "AUTH03"
MARKER = CAMPAIGN_DIR / "GENUINE_RUN_ATTEMPTED_AUTH03"
V2_TAG = "veritrace-challenge3-submission-v2"
TESTED_PRODUCT_TREE = "d05f4a488fda3ae1382c0b8762885a061d3e4125"  # INTEGRATION_OPTIONAL (IO2_*)
AUTH03_PREFIX = "AUTH-03 (owner Hata Zeka, 2026-12-11):"
RECORD_REL = "../docs/evidence/COMPETITION_GENUINE_PROFILE"

GENUINE_BLOCK = r'''if test "$COMPONENT_SUITE" = genuine || test "$COMPONENT_SUITE" = genuine-rehearsal; then
    command -v curl >/dev/null
    code=0
    G="$run_dir/glab"
    W="$run_dir/wp8"
    mkdir -p "$G"
    mount -t tmpfs -o size=900m,mode=0755 tmpfs "$G"
    upstream_pids=""
    note() { printf '%s\n' "$*" >> "$G/steps.txt"; }
    (cd "$W/registry-image" && sha256sum -c ../registry-image.sha256 >/dev/null) || code=10
    echo "$(sha256sum "$W/anvil" | cut -d' ' -f1)" > "$G/anvil.sha256"
    install -m 0755 "$W/anvil" "$G/anvil" || code=18
    "$G/anvil" --version > "$G/anvil.version" 2>&1 || code=11
    # The fixture runs under umask 077; image directories must stay traversable for the image user (1654), so the
    # layers are applied under umask 022 (members keep their own modes; implicit parents become 0755).
    (umask 022 && python -B "$W/extract_layers.py" "$W/registry-image" "$G/rootfs") > "$G/extract.json" || code=12
    mkdir -p "$G/rootfs/data" "$G/rootfs/tmp" "$G/rootfs/proc" "$G/rootfs/dev"
    chmod 0777 "$G/rootfs/data"; chmod 1777 "$G/rootfs/tmp"
    mount -t proc proc "$G/rootfs/proc" || code=16
    mount --rbind /dev "$G/rootfs/dev" || code=17
    unshare --help | grep -q -- --setuid || code=13
    reg_env=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
             DOTNET_RUNNING_IN_CONTAINER=true DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true)
    env -i "${reg_env[@]}" unshare --root="$G/rootfs" --wd=/app --setuid=1654 --setgid=1654 \
        dotnet --list-runtimes > "$G/dotnet-runtimes.txt" 2>&1 || code=14
    test -f "$G/rootfs/app/Compellio.DCAP.Web.dll" || code=15
    stat -c '%a %u:%g %F %n' "$G/rootfs" "$G/rootfs/usr" "$G/rootfs/usr/bin" "$G/rootfs/usr/bin/dotnet"         "$G/rootfs/usr/share/dotnet" "$G/rootfs/usr/share/dotnet/dotnet" "$G/rootfs/app"         "$G/rootfs/app/Compellio.DCAP.Web.dll" "$G/rootfs/data" "$G/rootfs/tmp" > "$G/permissions.txt" 2>&1 || true
    # Provenance: a shallow clone of the requested tag (staged by wp8_run.py) lets genuine_run_record.py resolve
    # `git rev-parse HEAD` / `HEAD:product` to the real commit; only the record-producing invocations get GIT_DIR.
    PROV="$W/provenance.git"
    note "provenance $(git --version 2>&1 | tr ' ' '_') head=$(GIT_DIR="$PROV" git rev-parse HEAD 2>&1 | head -1) tree=$(GIT_DIR="$PROV" git rev-parse HEAD:product 2>&1 | head -1)"
    note "static_checks code=$code"
    if test "$code" = 0 && test "$COMPONENT_SUITE" = genuine; then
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
        REGISTRY=http://127.0.0.1:26060; RPC=http://127.0.0.1:28545
    elif test "$code" = 0; then
        (cd lab && exec python3 -B registry_double.py --registry-port 26061 --rpc-port 28546) \
            > "$run_dir/external-double.private.log" 2>&1 &
        upstream_pids="$upstream_pids $!"
        python -B "$W/glab.py" wait-http http://127.0.0.1:26061/swagger/v1/swagger.json 30 || code=30
        GENESIS=$(python -B "$W/glab.py" genesis http://127.0.0.1:28546) || code=31
        REGISTRY=http://127.0.0.1:26061; RPC=http://127.0.0.1:28546
    fi
    if test "$code" = 0; then
        /bin/bash scripts/lab-up.sh fresh --registry "$REGISTRY" --rpc "$RPC" --expect-genesis "$GENESIS" \
            --single-tar > "$run_dir/labup.private.log" 2>&1 || code=40
        note "lab_up code=$code"
    fi
    ready_before=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    IID=""; TID=""; TAR=""
    REC_ABS="$G/record"
    if test "$code" = 0 && test "$COMPONENT_SUITE" = genuine; then
        REC_REL="../docs/evidence/COMPETITION_GENUINE_PROFILE"
        REC_ABS=$(realpath -m "$REC_REL")
        if test -e "$REC_ABS"; then
            code=49
        else
            VERITRACE_GENUINE_WRITE_AUTHORIZATION="$(cat "$W/AUTHORIZATION.txt")" VERITRACE_GENUINE_TAR_PROFILE=1 \
                RECORD_DIR="$REC_REL" GIT_DIR="$PROV" \
                timeout 1200s /bin/bash scripts/competition_genuine_run.sh "$G/out" > "$G/genuine-run.log" 2>&1 || code=50
        fi
        note "competition_genuine_run code=$code tar_profile=1 record_dir=$REC_REL"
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
            case "$REC_ABS" in *COMPETITION_GENUINE*) code=68 ;; esac
            test "$code" = 0 && { GIT_DIR="$PROV" python3 scripts/genuine_run_record.py --e2e "$O/e2e" \
                --verify "$O/verify_commitment.json" --verify-exit "$vexit" --out "$REC_ABS" --rehearsal \
                > "$G/record.log" 2>&1 || code=63; }
            cp "$O/e2e/steps.jsonl" "$G/rehearsal-steps.jsonl" 2>/dev/null || true
            posts2=$(python -B "$W/glab.py" double-posts "$REGISTRY") || posts2=ERR
            note "rehearsal_procedure code=$code verify_exit=$vexit tar_posts_after_workflow=$posts2"
        fi
    fi
    ready_after=$(curl -s -H "Host: 127.0.0.1" http://127.0.0.1:8780/health/ready || true)
    if test "$COMPONENT_SUITE" = genuine; then
        python -B "$W/glab.py" chain-stats http://127.0.0.1:28545 > "$G/chain-stats.json" 2>&1 || true
        python -B "$W/glab.py" storage-count "$G/rootfs/data" > "$G/registry-storage-count.txt" 2>&1 || true
    fi
    /bin/bash scripts/lab-up.sh stop >/dev/null 2>&1 || true
    for p in $upstream_pids; do kill "$p" 2>/dev/null || true; done
    for _ in $(seq 1 100); do test -z "$(ss -H -ltn | grep -v ':55432 ')" && break; sleep 0.2; done
    cp "$run_dir"/labup.private.log "$G/" 2>/dev/null || true
    tar -C "$G" --exclude=./rootfs --exclude=./anvil --exclude=./anvil-config.json -czf "$run_dir/glab-private.tgz" . 2>/dev/null || true
    umount -R "$G/rootfs/dev" 2>/dev/null || true
    umount "$G/rootfs/proc" 2>/dev/null || true
    python -B - "$G" "$code" "$ready_before" "$ready_after" "$run_dir/glab-private.tgz" "$REC_ABS" <<'RESULT'
import base64
import json
import sys
from pathlib import Path
g, code = Path(sys.argv[1]), int(sys.argv[2])
def j(text):
    try:
        return json.loads(text)
    except ValueError:
        return text[:400]
def read(p):
    p = g / p
    return p.read_text(errors="replace") if p.exists() else None
rec_dir = Path(sys.argv[6])
record = {p.name: p.read_text() for p in sorted(rec_dir.glob("*"))} if rec_dir.is_dir() else {}
rsteps = [json.loads(l) for l in (read("rehearsal-steps.jsonl") or "").splitlines() if l.strip()]
steps = (read("steps.txt") or "").splitlines()
cases = {s.split(" ")[0]: ("PASS" if " code=0" in s or s.endswith("code=0") else {"status": "INFO", "summary": s[:200]})
         for s in steps}
print(json.dumps({"pytestExitCode": code, "cases": cases, "steps": steps,
                  "readyBefore": j(sys.argv[3]), "readyAfter": j(sys.argv[4]),
                  "upstreamPins": j(read("../database/upstream-pins.json") or "null"),
                  "anvilVersion": read("anvil.version"), "anvilSha256": (read("anvil.sha256") or "").strip(),
                  "dotnetRuntimes": read("dotnet-runtimes.txt"), "extract": j(read("extract.json") or "null"),
                  "rootfsPermissions": read("permissions.txt"),
                  "chainStats": j(read("chain-stats.json") or "null"),
                  "registryStorageFiles": (read("registry-storage-count.txt") or "").strip(),
                  "competitionLog": read("genuine-run.log"), "refusedLog": read("refused-run.log"),
                  "record": record, "recordDir": str(rec_dir.relative_to(g.parent)) if rec_dir.is_relative_to(g.parent) else str(rec_dir),
                  "rehearsalSteps": [{"step": s.get("step"), "result": s.get("result")} for s in rsteps],
                  "privateArchiveB64": base64.b64encode(Path(sys.argv[5]).read_bytes()).decode()
                  if Path(sys.argv[5]).exists() else None}, sort_keys=True))
RESULT
    umount "$G" 2>/dev/null || true
    exit "$code"
fi
'''


def provenance_clone(ref: str, commit: str, tree_sha: str) -> tuple[dict, list, dict]:
    """Shallow bare clone of ``ref`` from the repository, without its host-path remote configuration.

    Returns (files, directories, summary) for staging under ``wp8/provenance.git``. Refuses unless git in the
    clone resolves HEAD and HEAD:product to the harness's commit and product tree."""
    import shutil
    import stat
    import tempfile
    work = Path(tempfile.mkdtemp(prefix="wp8-prov-"))
    clone = work / "provenance.git"
    try:
        subprocess.run(["git", "-c", "safe.directory=*", "clone", "-q", "--bare", "--no-local", "--depth", "1",
                        "--branch", ref, vr.REPO.resolve().as_uri(), str(clone)], check=True, timeout=300,
                       capture_output=True)
        g = ["git", "-c", "safe.directory=*", "--git-dir", str(clone)]
        subprocess.run(g + ["config", "--remove-section", "remote.origin"], check=True, capture_output=True)
        head = subprocess.check_output(g + ["rev-parse", "HEAD"], text=True).strip()
        tree = subprocess.check_output(g + ["rev-parse", "HEAD:product"], text=True).strip()
        if (head, tree) != (commit, tree_sha):
            raise SystemExit(f"provenance clone resolves to {head}/{tree}, not {commit}/{tree_sha}")
        files, dirs = {}, []
        for p in sorted(clone.rglob("*")):
            rel = p.relative_to(clone).as_posix()
            if rel == "hooks" or rel.startswith("hooks/"):
                continue
            if p.is_dir():
                dirs.append(f"wp8/provenance.git/{rel}")
            else:
                files[f"wp8/provenance.git/{rel}"] = (p.read_bytes(), 0o644)
        dirs.append("wp8/provenance.git")
        summary = {"ref": ref, "head": head, "productTree": tree, "depth": 1, "files": len(files),
                   "bytes": sum(len(d) for d, _ in files.values()), "remoteConfigRemoved": True}
        return files, dirs, summary
    finally:
        def _writable(func, path, _exc):
            Path(path).chmod(stat.S_IWRITE)
            func(path)
        shutil.rmtree(work, onexc=_writable)


def stage_wp8(archive: bytes, authorization: str | None, extra_files: dict | None = None,
              extra_dirs: list | None = None) -> tuple[bytes, dict]:
    files, digests = {}, {}
    anvil = (WP8 / "anvil-bin" / "anvil").read_bytes()
    if sha256(anvil).hexdigest() != ANVIL_SHA256:
        raise SystemExit("anvil binary differs from the attested v1.5.1 member")
    files["wp8/anvil"] = (anvil, 0o755)
    image = WP8 / "registry-image"
    rec = json.loads((image / "image-record.json").read_text(encoding="utf-8"))
    if rec["manifest"] != IMAGE_MANIFEST:
        raise SystemExit("registry image record is not the pinned manifest")
    sums = []
    for p in sorted((image / "blobs" / "sha256").iterdir()):
        data = p.read_bytes()
        if sha256(data).hexdigest() != p.name:
            raise SystemExit(f"blob {p.name} does not match its digest")
        files[f"wp8/registry-image/blobs/sha256/{p.name}"] = (data, 0o644)
        sums.append(f"{p.name}  blobs/sha256/{p.name}\n")
    files["wp8/registry-image/image-record.json"] = ((image / "image-record.json").read_bytes(), 0o644)
    files["wp8/registry-image.sha256"] = ("".join(sums).encode(), 0o644)
    for name in ("extract_layers.py", "glab.py"):
        files[f"wp8/{name}"] = ((TOOLS / name).read_bytes(), 0o644)
    if authorization is not None:
        files["wp8/AUTHORIZATION.txt"] = ((authorization + "\n").encode(), 0o600)
    buf = io.BytesIO(archive)
    with tarfile.open(fileobj=buf, mode="a") as tar:
        for name in sorted(extra_dirs or [], key=lambda n: n.count("/")):
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
        files.update(extra_files or {})
        for name, (data, mode) in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
            digests[name] = sha256(data).hexdigest()
    return buf.getvalue(), digests


def protected_state() -> dict:
    """Digests of the WP8 marker and every WP8 (AUTH-02) record; they must be present and unchanged."""
    wp8 = RUNS / "evidence" / "WP8"
    files = {p.relative_to(wp8).as_posix(): sha256(p.read_bytes()).hexdigest()
             for p in sorted(wp8.rglob("*")) if p.is_file()}
    return {"wp8MarkerPresent": WP8_MARKER.is_file(), "wp8Files": files}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--suite", required=True, choices=("genuine-rehearsal", "genuine"))
    ap.add_argument("--authorization-file", type=Path, help="required for --suite genuine; recorded verbatim")
    opt = ap.parse_args()
    opt.authorization = None
    if opt.commit != V2_TAG:
        raise SystemExit(f"AUTH-03 names the tag {V2_TAG}; refusing {opt.commit}")
    if MARKER.exists():
        raise SystemExit(f"refusing: the AUTH-03 genuine run was already attempted ({MARKER}); no retry")
    if opt.suite == "genuine":
        if opt.authorization_file is None:
            raise SystemExit("the genuine suite needs --authorization-file")
        opt.authorization = opt.authorization_file.read_text(encoding="utf-8").rstrip("\n")
        if not opt.authorization.startswith(AUTH03_PREFIX) or "VERITRACE_GENUINE_TAR_PROFILE=1" not in opt.authorization \
                or f"RECORD_DIR={RECORD_REL}" not in opt.authorization:
            raise SystemExit("the authorization file is not the AUTH-03 text")
    protected_before = protected_state()
    if not protected_before["wp8MarkerPresent"]:
        raise SystemExit(f"the WP8 marker {WP8_MARKER} is missing; stop")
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
    prov_files, prov_dirs, prov_summary = provenance_clone(opt.commit, commit, tree_sha)
    archive, digests = fixture.inputs(locked=True)
    archive, wp8_digests = stage_wp8(archive, opt.authorization if opt.suite == "genuine" else None,
                                     prov_files, prov_dirs)
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "campaign": "VSCODE.AUTH03", "label": opt.label, "suite": opt.suite,
        "scope": ("AUTH03_DISPOSABLE_GENUINE_LAB_LOOPBACK_TAR_PROFILE" if opt.suite == "genuine"
                  else "PRIVATE_SYNTHETIC_REHEARSAL_LOOPBACK_DOUBLE"),
        "candidateCommit": commit, "requestedRef": opt.commit, "productTree": tree_sha,
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "wp8InputDigests": wp8_digests, "provenanceClone": prov_summary,
        "harnessDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(HARNESS.iterdir()) if p.is_file()},
        "wp8ToolDigests": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(TOOLS.iterdir()) if p.is_file()},
        "authorization": opt.authorization if opt.suite == "genuine" else None,
        "tarProfile": True, "recordDir": RECORD_REL if opt.suite == "genuine" else "glab/record (private tmpfs)",
        "protectedBefore": protected_before,
        "resourcesBefore": before, "memoryWaitSeconds": waited, "wslBefore": states_before,
        "startedUtc": datetime.now(timezone.utc).isoformat(), "status": "BLOCKED",
    }
    if opt.suite == "genuine":
        MARKER.write_text(json.dumps({"label": opt.label, "commit": commit, "startedUtc": evidence["startedUtc"],
                                      "authorization": opt.authorization}) + "\n", encoding="utf-8")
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
        script = script.replace(run_anchor, GENUINE_BLOCK + run_anchor)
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
        command += f"export run_dir TARGETS='tests' LOCK_SCOPE=adopted COMPONENT_SUITE={opt.suite}\n".encode()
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
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        evidence["protectedAfter"] = protected_state()
        evidence["protectedUnchanged"] = evidence["protectedAfter"] == protected_before
        dest.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    res = evidence.get("results") or {}
    print(json.dumps({"status": evidence["status"], "exitCode": evidence.get("exitCode"), "steps": res.get("steps"),
                      "blocker": evidence.get("blocker"), "setup": evidence.get("setupSummary"),
                      "chainStats": res.get("chainStats"), "recordFiles": list((res.get("record") or {}).keys()),
                      "provenanceCheck": evidence.get("provenanceCheck"),
                      "protectedUnchanged": evidence.get("protectedUnchanged"),
                      "rehearsalSteps": res.get("rehearsalSteps")},
                     indent=1))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
