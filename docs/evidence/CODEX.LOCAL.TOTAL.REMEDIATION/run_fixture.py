"""Run remediation regressions in the retained, network-isolated synthetic fixture."""

from __future__ import annotations

import argparse
from base64 import b64encode
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile


EVIDENCE = Path(__file__).resolve().parent
CHECKOUT = EVIDENCE.parents[2]
DISTRO = "VERITRACE-MEC06-TEST"
WSL = ["wsl.exe", "--distribution", DISTRO, "--user", "root", "--cd", "/", "--exec", "/bin/bash", "-s"]
GIB = 1 << 30
TARGETS = [
    "tests/test_registry_requalification.py",
    "tests/test_mec04_binding.py",
    "tests/test_http.py",
    "tests/test_mec05_http.py",
    "tests/test_mec05_security_fixes.py",
]
CANONICAL_INPUTS = ["docs/product/ROLE_CAPABILITY_MATRIX.csv"] + [
    f"docs/evidence/{phase}/RPC_EVIDENCE.jsonl" for phase in ("P04.01", "P04.02", "P04.02.01", "P04.02.02")
]
GUARD = b"""set -euo pipefail
umask 077
test "$WSL_DISTRO_NAME" = VERITRACE-MEC06-TEST
test ! -e /mnt/c/Users
test ! -S /run/docker.sock
test -z "$(ss -H -ltn '( sport = :5432 or sport = :55432 or sport = :26060 or sport = :26061 or sport = :28546 )')"
"""
RUN_SCRIPT = """set -euo pipefail
umask 077
test "$$" -eq 1
test ! -e /mnt/c/Users
ip link set lo up
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ss -H -ltn)"
export PATH="/srv/mec06/tools/go/bin:/opt/node22/bin:/srv/mec06/venv/bin:/usr/sbin:/usr/bin:/bin"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOCACHE="$run_dir/go-cache"
export LAB_DIR="$run_dir/database" PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
export PGOPTIONS='-c log_statement=none -c log_min_error_statement=panic'
cd "$run_dir/product"
export PYTHONPATH="$PWD/src"
cleanup() {
    if test -e "$LAB_DIR/pgdata/postmaster.pid"; then
        /bin/bash "$run_dir/product/scripts/lab-postgres.sh" stop >/dev/null
    fi
    test ! -e "$LAB_DIR/pgdata/postmaster.pid"
    test -z "$(ss -H -ltn)"
}
trap cleanup EXIT
if test "$LOCK_SCOPE" != encryption && test "$LOCK_SCOPE" != soc; then
    /bin/bash scripts/lab-postgres.sh init > "$run_dir/setup.private.log" 2>&1
    test "$(ss -H -ltn | awk '{print $4}')" = 127.0.0.1:55432
    /usr/lib/postgresql/16/bin/postgres --version
fi
if test "$LOCK_SCOPE" != none; then
    /usr/bin/python3 -m venv "$run_dir/runtime" > "$run_dir/dependencies.private.log" 2>&1
    export PATH="$run_dir/runtime/bin:$PATH"
    locks="$run_dir/support/security/f04_02/locks"
    runtime_lock="$locks/product-runtime.candidate.lock"
    test_lock="$locks/product-test.candidate.lock"
    if test "$LOCK_SCOPE" = adopted; then
        runtime_lock="$run_dir/product/requirements.lock"
        test_lock="$run_dir/product/requirements-test.lock"
    fi
    python -m pip --disable-pip-version-check install --no-index --require-hashes --only-binary :all: \
        --find-links "$run_dir/support/wheels" -r "$runtime_lock" \
        -r "$test_lock" >> "$run_dir/dependencies.private.log" 2>&1
    python -m pip check >> "$run_dir/dependencies.private.log" 2>&1
    python -B - <<'VERSIONS'
import ssl
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
print("cryptography " + cryptography.__version__ + " | wheel " + backend.openssl_version_text()
      + " | stdlib " + ssl.OPENSSL_VERSION)
VERSIONS
    if test "$LOCK_SCOPE" = encryption; then
        cd "$run_dir/support/security/f04_02"
        export VT_PRODUCT_ROOT="$run_dir/product"
    fi
    if test "$LOCK_SCOPE" = soc; then cd "$run_dir/support/product"; fi
fi
python --version
test_flags=()
if test "$COMPONENT_SUITE" = yes; then
    export VT_PRODUCT_ROOT="$run_dir/product" VT_MEC06_SRC="$run_dir/product/src"
    cd "$run_dir/support/components/mec06"
    test_flags=(-k 'not test_migration_ledger_contains_only_product_migrations')
fi
if test "$LOCK_SCOPE" = adopted; then
    cp "$run_dir/support/security/f04_02/src/vt_deploy/launcher.py" "$run_dir/f04_02_launcher.py"
    export VERITRACE_QUALIFIED_F04_02_LAUNCHER="$run_dir/f04_02_launcher.py"
fi
code=0
timeout 720s python -B -m pytest -q -p no:cacheprovider --basetemp "$run_dir/pytest-tmp" \
    --junitxml "$run_dir/product.xml" "${test_flags[@]}" $TARGETS > "$run_dir/pytest.private.log" 2>&1 || code=$?
python -B - "$run_dir/product.xml" "$code" <<'RESULT'
import json
import sys
from pathlib import Path
from xml.etree import ElementTree
report, code = Path(sys.argv[1]), int(sys.argv[2])
cases = {}
if report.exists():
    for case in ElementTree.parse(report).iter("testcase"):
        case_id = case.attrib["classname"] + "::" + case.attrib["name"]
        tag = next((tag for tag in ("error", "failure", "skipped") if case.find(tag) is not None), None)
        cases[case_id] = tag.upper() if tag else "PASS"
        failure = case.find("failure")
        if failure is not None:
            cases[case_id] = {"status": "FAIL", "summary": failure.get("message", "").splitlines()[0][:160]}
print(json.dumps({"pytestExitCode": code, "cases": cases}, sort_keys=True))
RESULT
exit "$code"
"""


def resources():
    class Memory(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (name, ctypes.c_ulonglong) for name in (
                "total", "available", "page", "page_available", "virtual", "virtual_available", "extended",
            )
        ]

    info = Memory()
    info.length = ctypes.sizeof(info)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(info)):
        raise OSError("GlobalMemoryStatusEx failed")
    return {"availablePhysicalBytes": info.available, "diskCFreeBytes": shutil.disk_usage(CHECKOUT.anchor).free}


def check_floor(sample, reserve=0):
    if sample["availablePhysicalBytes"] < 5 * GIB or sample["diskCFreeBytes"] < 30 * GIB + reserve:
        raise RuntimeError("Host resource floor or operation reserve unavailable")


def wsl_states():
    result = subprocess.check_output(["wsl.exe", "--list", "--verbose"], timeout=20)
    return [" ".join(line.split()) for line in result.decode("utf-16-le").splitlines() if line.strip()]


def git(*args):
    return subprocess.check_output(["git", "-c", f"safe.directory={CHECKOUT.as_posix()}",
                                    "-C", str(CHECKOUT), *args], timeout=30)


def inputs(component_suite=False, locked=False, soc_reference=False):
    files = sorted(set(git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "product")
                       .decode().split("\0")) - {""})
    digests, stream = {}, io.BytesIO()
    indexed = git("ls-files", "-s", "-z", "--", "product").decode().split("\0")
    executable = {line.partition("\t")[2] for line in indexed if line.startswith("100755 ")}
    component = CHECKOUT / ".cache/mec06-publication"
    staged_sources = {}
    if component_suite:
        source_evidence = json.loads((EVIDENCE / "MEC06_SOURCE_INTAKE.json").read_text(encoding="utf-8"))
        staged_sources = {"support/" + name: (component / name, entry["sha256"])
                          for name, entry in source_evidence["source"].items()}
    if locked:
        deployment = CHECKOUT / ".cache/deployment-reference"
        source_evidence = json.loads((EVIDENCE / "F04_02_SOURCE_INTAKE.json").read_text(encoding="utf-8"))
        staged_sources = {"support/" + name: (deployment / name, entry["sha256"])
                          for name, entry in source_evidence["sources"].items()}
        guard_name = "product/src/vt_mec06/_vendor/vault_guard.py"
        guard = json.loads((EVIDENCE / "MEC06_SOURCE_INTAKE.json").read_text(encoding="utf-8"))
        staged_sources["support/security/f04/src/vt_f04/vault_guard.py"] = (
            CHECKOUT / guard_name, guard["importedProductFiles"][guard_name]["sha256"],
        )
        for wheel in sorted((CHECKOUT / ".cache/vendor").glob("*.whl")):
            staged_sources[f"support/wheels/{wheel.name}"] = (wheel, hashlib.sha256(wheel.read_bytes()).hexdigest())
        if len(staged_sources) < len(source_evidence["sources"]) + 20:
            raise RuntimeError("The exact runtime and test wheel inputs are incomplete")
        launcher = deployment / "security/f04_02/src/vt_deploy/launcher.py"
        if launcher.exists():
            canonical = git("cat-file", "blob",
                            "ba1e9868873c39bb41e331b5d38398b748926dfc:security/f04_02/src/vt_deploy/launcher.py")
            staged_sources["support/security/f04_02/src/vt_deploy/launcher.py"] = (
                launcher, hashlib.sha256(canonical).hexdigest(),
            )
    if soc_reference:
        root = CHECKOUT / ".cache/soc-reference-qualification"
        intake = json.loads((EVIDENCE / "SOC_REFERENCE_TEST_INTAKE.json").read_text(encoding="utf-8"))
        staged_sources.update({"support/" + name: (root / name, digest)
                               for name, digest in intake["files"].items()})
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name in sorted(set(files + CANONICAL_INPUTS)):
            if name.startswith("product/frontend/"):
                continue
            path = CHECKOUT / name
            if not path.is_file() or path.is_symlink():
                raise RuntimeError(f"Expected regular product file {name}")
            data = path.read_bytes()
            digests[name] = hashlib.sha256(data).hexdigest()
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o755 if name in executable else 0o644
            archive.addfile(item, io.BytesIO(data))
        for name, (path, expected) in staged_sources.items():
            data = path.read_bytes()
            assert hashlib.sha256(data).hexdigest() == expected, name
            digests[name] = expected
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o644
            archive.addfile(item, io.BytesIO(data))
        manifest = "".join(f"{digest}  {name}\n" for name, digest in digests.items()).encode()
        item = tarfile.TarInfo("product.sha256")
        item.size, item.mode = len(manifest), 0o600
        archive.addfile(item, io.BytesIO(manifest))
    return stream.getvalue(), digests


def run(path, payload, timeout, *, check=True):
    return subprocess.run(path, input=payload, capture_output=True, timeout=timeout, check=check)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("label", choices=("r01-r02-before", "r01-r02-after", "r03-before", "r03-after",
                                          "core-regression", "core-keccak", "mec06-component", "mec06-integrated",
                                          "locked-product-regression", "locked-product-regression-retry",
                                          "encryption-mechanism-regression", "encryption-mechanism-followup",
                                          "locked-application-qa", "locked-final-regression",
                                          "locked-final-regression-retry", "soc-reference-replay",
                                          "provenance-receipt-scope-before", "provenance-receipt-scope-after",
                                          "f05-audit-admission-before", "f05-audit-admission-after"))
    args = parser.parse_args()
    output = EVIDENCE / (args.label.upper().replace("-", "_") + ".json")
    if output.exists():
        raise SystemExit(f"Preserved observation already exists: {output.name}")
    scope = {
        "core-regression": ["tests"],
        "core-keccak": ["tests/engines/test_keccak_qualification.py"],
        "mec06-component": ["tests"],
        "mec06-integrated": ["tests"],
        "locked-product-regression": ["tests"],
        "locked-product-regression-retry": ["tests"],
        "encryption-mechanism-regression": ["tests/test_keyprovider.py"],
        "encryption-mechanism-followup": ["tests/test_keyprovider.py::test_review_vte1_envelope_does_not_identify_its_kek"],
        "locked-application-qa": ["tests/test_mec05_http.py", "tests/test_mec05_forensics.py",
                                  "tests/test_mec05_custody.py", "tests/test_http.py", "tests/test_soc_persistence.py",
                                  "tests/test_proxy_configuration.py"],
        "locked-final-regression": ["tests"],
        "locked-final-regression-retry": ["tests"],
        "provenance-receipt-scope-before": [
            "tests/test_mec05_http.py::test_provenance_receipt_scope_applies_before_traversal",
        ],
        "provenance-receipt-scope-after": ["tests"],
        "f05-audit-admission-before": [
            "tests/test_mec05_http.py::test_authenticated_package_approval_refusals_are_audited_without_disclosing_scope",
            "tests/test_mec06_integration.py::test_forensic_json_admission_preserves_route_contract",
        ],
        "f05-audit-admission-after": ["tests"],
        "soc-reference-replay": ["tests/soc/test_p26_missing_evidence.py", "tests/soc/test_p27_cti.py",
                                 "tests/soc/test_p28_bcbcti.py"],
        "r03-before": ["tests/test_mec05_security_fixes.py::test_producer_signs_in_each_tenant_with_its_own_registered_keys"],
        "r03-after": [
            "tests/test_mec05_security_fixes.py", "tests/test_mec05_database.py", "tests/test_mec04_binding.py",
            "tests/test_security_db.py", "tests/test_workflow_services.py", "tests/test_http.py",
        ],
    }.get(args.label, TARGETS)
    component_suite = args.label == "mec06-component"
    lock_scope = {
        "locked-product-regression": "product",
        "locked-product-regression-retry": "product",
        "encryption-mechanism-regression": "encryption",
        "encryption-mechanism-followup": "encryption",
        "locked-application-qa": "adopted",
        "locked-final-regression": "adopted",
        "locked-final-regression-retry": "adopted",
        "provenance-receipt-scope-before": "adopted",
        "provenance-receipt-scope-after": "adopted",
        "f05-audit-admission-before": "adopted",
        "f05-audit-admission-after": "adopted",
        "soc-reference-replay": "soc",
    }.get(args.label, "none")
    archive, digests = inputs(component_suite, lock_scope != "none", lock_scope == "soc")
    product_digests = {name: digest for name, digest in digests.items() if name.startswith("product/")}
    evidence = {
        "schema": "veritrace.total-remediation.fixture/v1",
        "scope": "NETWORK_ISOLATED_TEST_DOUBLE",
        "targets": scope,
        "baseCommit": git("rev-parse", "HEAD").decode().strip(),
        "productFingerprintSha256": hashlib.sha256(
            json.dumps(product_digests, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "productFileDigests": product_digests,
        "canonicalTestInputDigests": {name: digests[name] for name in CANONICAL_INPUTS},
        "publicationTestInputDigests": {name: digest for name, digest in digests.items() if name.startswith("support/")},
        "runnerSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "startedUtc": datetime.now(timezone.utc).isoformat(),
        "resources": {"before": resources()},
        "wslBefore": wsl_states(),
        "genuineExternalWritesByHarness": 0,
        "status": "BLOCKED",
    }
    was_stopped = any(line.startswith(DISTRO + " Stopped ") for line in evidence["wslBefore"])
    code = 8
    fixture_accessed = False
    try:
        check_floor(evidence["resources"]["before"], reserve=max(len(archive) * 3, 768 * 2**20))
        fixture_accessed = True
        run(WSL, GUARD, 40)
        evidence["resources"]["afterFixtureStartup"] = resources()
        check_floor(evidence["resources"]["afterFixtureStartup"], reserve=768 * 2**20)
        prepare = GUARD + b'run_dir=$(mktemp -d /srv/mec06/total-remediation.XXXXXX)\nchmod 0711 "$run_dir"\n'
        prepare += b'base64 -d <<\'PRODUCT_TAR\' | tar -xf - -C "$run_dir"\n'
        prepare += b64encode(archive) + b'\nPRODUCT_TAR\n'
        prepare += b'cd "$run_dir"\nsha256sum -c product.sha256 >/dev/null\nprintf "%s\\n" "$run_dir"\n'
        setup = run(WSL, prepare, 120)
        directory = setup.stdout.decode().strip()
        prefix = "/srv/mec06/total-remediation."
        if not directory.startswith(prefix) or not directory.removeprefix(prefix).isalnum():
            raise RuntimeError("Unexpected fixture staging directory")
        evidence["fixtureRunDirectory"] = directory
        mode = "yes" if component_suite else "no"
        body = GUARD + f"export run_dir='{directory}' TARGETS='{' '.join(scope)}' COMPONENT_SUITE={mode} ".encode()
        body += f"LOCK_SCOPE={lock_scope}\n".encode()
        body += b"exec unshare --net --pid --fork --mount-proc /bin/bash -se <<'FIXTURE'\n"
        body += RUN_SCRIPT.encode() + b"\nFIXTURE\n"
        result = run(WSL, body, 820, check=False)
        code = result.returncode
        stdout = result.stdout.decode("utf-8", "replace").splitlines()
        evidence["versions"] = [line for line in stdout if line.startswith(("Python ", "postgres ", "cryptography "))]
        evidence["results"] = next((json.loads(line) for line in stdout if line.startswith("{")), None)
        evidence["exitCode"] = code
        evidence["status"] = ("PASS" if code == 0 else "FAIL") if evidence["results"] else "BLOCKED"
        if not evidence["results"]:
            evidence["blocker"] = "Fixture exited before pytest returned a result. Private logs stay in the fixture."
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        evidence["blocker"] = f"{type(error).__name__}: {error}"
    finally:
        if fixture_accessed and was_stopped and any(line.startswith(DISTRO + " Running ") for line in wsl_states()):
            subprocess.run(["wsl.exe", "--terminate", DISTRO], timeout=35, check=True, capture_output=True)
        evidence["wslAfter"] = wsl_states()
        evidence["resources"]["after"] = resources()
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        results = (evidence.get("results") or {}).get("cases", {})
        print(json.dumps({
            "status": evidence["status"], "caseCount": len(results), "blocker": evidence.get("blocker"),
            "nonPassCases": {k: v for k, v in results.items() if v != "PASS"}, "resources": evidence["resources"],
        }))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
