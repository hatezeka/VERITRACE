"""Run PostgreSQL qualification in the existing private synthetic distribution."""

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


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("CODEX.LOCAL.TOTAL.REMEDIATION")))
import run_fixture as fixture
fixture.CHECKOUT = HERE.parents[2].with_name("veritrace-c0")


def baseline_inputs(**kwargs):
    archive, digests = fixture.inputs(**kwargs)
    paths = ("product/src/veritrace/api.py",)
    baseline = {path: fixture.git("show", f"ed86ac3:{path}") for path in paths}
    digests.update({path: sha256(contents).hexdigest() for path, contents in baseline.items()})
    baseline["product.sha256"] = "".join(f"{digest}  {path}\n" for path, digest in digests.items()).encode()
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(archive)) as source, tarfile.open(fileobj=result, mode="w") as target:
        for member in source:
            contents = baseline.get(member.name)
            if contents is None:
                target.addfile(member, source.extractfile(member))
            else:
                member.size = len(contents)
                target.addfile(member, io.BytesIO(contents))
    return result.getvalue(), digests


def p18_inputs(**kwargs):
    archive, digests = fixture.inputs(**kwargs)
    test_path = "product/tests/test_p18_staging_observation.py"
    data = (HERE / "p18_staging_observation.py").read_bytes()
    digests[test_path] = sha256(data).hexdigest()
    manifest = "".join(f"{digest}  {path}\n" for path, digest in digests.items()).encode()
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(archive)) as source, tarfile.open(fileobj=result, mode="w") as target:
        for member in source:
            if member.name != "product.sha256":
                target.addfile(member, source.extractfile(member))
        for path, contents in ((test_path, data), ("product.sha256", manifest)):
            member = tarfile.TarInfo(path)
            member.size = len(contents)
            member.mode = 0o644
            target.addfile(member, io.BytesIO(contents))
    return result.getvalue(), digests


def test_script():
    runner = fixture.RUN_SCRIPT.replace("--junitxml", "-o junit_logging=log --junitxml")
    runner = runner.replace("python --version\n", "python --version\ndpkg-query -W openssl libssl3t64\n")
    runner = runner.replace("from pathlib import Path\nfrom xml", "from pathlib import Path\nimport re\nfrom xml")
    old = '            cases[case_id] = {"status": "FAIL", "summary": failure.get("message", "").splitlines()[0][:160]}'
    new = '''            message = failure.get("message", "").splitlines()[0][:160]
            traceback = (failure.text or "") + (case.findtext("system-out") or "")
            locations = re.findall(r"(?m)^(?:tests|src/veritrace)/[\\w./]+\\.py:\\d+(?::[ \\w]+)?", traceback)
            errors = re.findall(r"(?m)^(?:veritrace\\.db\\.pgwire\\.)?(?:DatabaseError|TypeError|AttributeError|KeyError|ValueError|InterfaceError):[^\\n]{1,150}", traceback)
            cases[case_id] = {"status": "FAIL", "summary": message, "locations": locations[:12], "fixtureErrors": errors[:8]}'''
    assert runner.count(old) == 1
    runner = runner.replace(old, new)
    runner = runner.replace('        failure = case.find("failure")',
                          '        failure = case.find("failure")\n'
                          '        if failure is None:\n'
                          '            failure = case.find("error")')
    runner = runner.replace('cases = {}', 'cases = {}\np18 = None')
    runner = runner.replace('        case_id = case.attrib', '''        observation = case.find("properties/property[@name='p18_observation']")
        if observation is not None:
            p18 = json.loads(observation.attrib["value"])
        case_id = case.attrib''')
    return runner.replace('"cases": cases}', '"cases": cases, "p18": p18}')


def main():
    args = argparse.ArgumentParser()
    args.add_argument("run_id", choices=("continue-full", "continue-retry", "continue-final",
                                       "continue-before", "continue-confirm", "continue-integrated", "continue-scoped",
                                       "continue-isolation", "p35-before", "p35-targeted", "p35-full", "p35-retry",
                                       "p18-before", "p35-final-check", "p33-before", "p33-full", "p33-retry", "reference"))
    opt = args.parse_args()
    dest = HERE / ("PG_" + opt.run_id.upper().replace("-", "_") + "_OBSERVATION.json")
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest.name}")

    targets = ["tests/test_soc_persistence.py", "tests/test_durable_soc_gaps.py"] if opt.run_id.startswith("soc") else ["tests"]
    if opt.run_id in {"continue-retry", "continue-confirm", "continue-scoped", "continue-isolation"}:
        targets = ["tests/test_admission_supervisor.py", "tests/test_nlp_worker_binding.py",
                   "tests/test_admission_persistence.py", "tests/test_durable_ai_execution.py",
                   "tests/test_ai_vault_binding.py", "tests/test_login_accounting.py", "tests/test_http.py"]
    if opt.run_id in {"continue-scoped", "continue-isolation"}:
        targets.extend(("tests/test_mec05_custody.py::test_concurrent_recording_never_yields_two_successors",
                        "tests/test_security_db.py::test_admin_lookup_does_not_bypass_the_tenant_boundary"))
    if opt.run_id == "continue-before":
        targets = [
            "tests/test_login_accounting.py::test_independent_login_processes_share_accounting_and_tenant_scope",
            "tests/test_nlp_worker_binding.py::test_real_child_waits_for_postgresql_lease",
        ]
    if opt.run_id.startswith("soc-ai"):
        targets.extend(("tests/test_admission_persistence.py", "tests/test_durable_ai_execution.py"))
    if opt.run_id == "p33-before":
        targets = ["tests/test_incident_lifecycle.py::test_api_advertises_the_canonical_incident_permissions"]
    if opt.run_id == "p33-retry":
        targets = ["tests/test_incident_lifecycle.py", "tests/test_http.py"]
    if opt.run_id == "p35-before":
        targets = ["tests/test_api_quota.py::test_two_independent_api_processes_share_caller_quota"]
    if opt.run_id in {"p35-targeted", "p35-retry", "p35-final-check"}:
        targets = ["tests/test_api_quota.py", "tests/test_admission_persistence.py",
                   "tests/test_c0_migrations.py", "tests/test_login_accounting.py",
                   "tests/test_nlp_worker_binding.py", "tests/test_http.py"]
    if opt.run_id == "p18-before":
        fixture.CHECKOUT = fixture.CHECKOUT.with_name("veritrace-c0-readonly")
        targets = ["tests/test_p18_staging_observation.py"]
    reference = opt.run_id == "reference"
    if reference:
        targets = ["tests/soc/test_p26_missing_evidence.py", "tests/soc/test_p27_cti.py", "tests/soc/test_p28_bcbcti.py"]
    before = fixture.resources()
    fixture.check_floor(before, 384 * 2**20)
    if before["availablePhysicalBytes"] < 9 * 2**30:
        raise SystemExit("Preserve 5 GiB RAM after the private database and in-memory build workspace.")
    inputs = baseline_inputs if opt.run_id in {"continue-before", "p35-before", "p33-before"} else fixture.inputs
    if opt.run_id == "p18-before":
        inputs = p18_inputs
    archive, digests = inputs(locked=True, soc_reference=reference)
    started = datetime.now(timezone.utc).isoformat()
    states_before = fixture.wsl_states()
    if f"{fixture.DISTRO} Stopped 2" not in states_before:
        raise SystemExit("The fixture already has an owner. Leave its current process undisturbed.")
    evidence = {
        "scope": "PINNED_ENGINE_H_CTI_BCBCTI_REFERENCE_FIXTURES" if reference else
                 "PRIVATE_SYNTHETIC_POSTGRESQL_AND_LOOPBACK_DOUBLE",
        "baseCommit": fixture.git("rev-parse", "HEAD").decode().strip(),
        "productFileDigests": {k: v for k, v in digests.items() if k.startswith("product/")},
        "otherInputDigests": {k: v for k, v in digests.items() if not k.startswith("product/")},
        "resourcesBefore": before, "wslBefore": states_before, "startedUtc": started, "targets": targets,
        "externalOperations": 0, "status": "BLOCKED", "workspace": "private 1 GiB tmpfs",
        "runnerSha256": sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    fixture_started = False
    try:
        fixture_started = True
        fixture.run(fixture.WSL, fixture.GUARD, 45)
        after_start = fixture.resources()
        evidence["resourcesAfterStartup"] = after_start
        fixture.check_floor(after_start, 256 * 2**20)
        if after_start["availablePhysicalBytes"] < 8 * 2**30:
            raise RuntimeError("Insufficient physical memory for the private test workspace.")
        command = fixture.GUARD + b"exec unshare --net --pid --fork --mount --propagation private --mount-proc /bin/bash -se <<'FIXTURE'\n"
        command += b"set -euo pipefail\numask 077\n"
        command += b'run_dir=$(mktemp -d /srv/mec06/remediation-p33.XXXXXX)\n'
        command += b'mount -t tmpfs -o size=1024m,mode=0711,nodev,nosuid tmpfs "$run_dir"\n'
        command += b'base64 -d <<\'PRODUCT_TAR\' | tar -xf - -C "$run_dir"\n'
        command += b64encode(archive) + b"\nPRODUCT_TAR\n"
        command += b'cd "$run_dir"\nsha256sum -c product.sha256 >/dev/null\n'
        lock = "soc" if reference else "adopted"
        command += f"export run_dir TARGETS='{' '.join(targets)}' LOCK_SCOPE={lock} COMPONENT_SUITE=no\n".encode()
        command += test_script().encode() + b"\nFIXTURE\n"
        result = fixture.run(fixture.WSL, command, 850, check=False)
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        cases = next((json.loads(line) for line in lines if line.startswith("{")), None)
        evidence["versions"] = [line for line in lines if line.startswith(
            ("Python ", "postgres ", "cryptography ", "openssl\t", "libssl3t64\t")
        )]
        evidence["results"] = cases
        evidence["exitCode"] = result.returncode
        evidence["status"] = ("PASS" if result.returncode == 0 else "FAIL") if cases else "BLOCKED"
        if result.stderr:
            evidence["setupSummary"] = result.stderr.decode("utf-8", "replace").splitlines()[:4]
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        evidence["blocker"] = f"{type(error).__name__}: {error}"
    finally:
        if fixture_started and f"{fixture.DISTRO} Running 2" in fixture.wsl_states():
            subprocess.run(["wsl.exe", "--terminate", fixture.DISTRO], timeout=35, check=True, capture_output=True)
        evidence["wslAfter"] = fixture.wsl_states()
        evidence["resourcesAfter"] = fixture.resources()
        evidence["completedUtc"] = datetime.now(timezone.utc).isoformat()
        dest.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    cases = (evidence.get("results") or {}).get("cases", {})
    print(json.dumps({"status": evidence["status"], "cases": len(cases),
                      "other": {key: result for key, result in cases.items() if result != "PASS"},
                      "blocker": evidence.get("blocker"), "setupSummary": evidence.get("setupSummary"),
                      "resourcesAfter": evidence["resourcesAfter"]}))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
