"""Build the isolated BCBCTI correction with the verified SDK and locked inputs."""

import difflib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

from build import budgeted_command, read_package_inventory
from integrated_build import MANIFEST, SDK, check_executable, native_environment, open_source
from prepare import ROOT, digest, save_json


WORK = ROOT / ".cache/veritrace-p040201"
SOURCE = WORK / "source"
EVIDENCE = ROOT / "docs/evidence/P04.02.01"
PUBLICATION = WORK / "publish"
CHECKS = WORK / "checks-publish"
RUNNER = Path(__file__).with_name("p040201")
SDK_ENV = native_environment()


def run(label, args, cwd=SOURCE):
    return budgeted_command(label, [SDK, *args], SDK_ENV, 180, cwd=cwd, evidence_dir=EVIDENCE, pageable=True)


def source_diff():
    original, names, identity = open_source("bcbcti")
    prior = json.loads((EVIDENCE / "ORIGINAL_SOURCE.json").read_bytes())
    if identity["commit"] != prior["commit"] or any(
        digest(original / name, "sha256") != prior["files"][name] for name in names
    ):
        raise RuntimeError("Original upstream source differs from the verified pre-patch snapshot")
    expected = set(names)
    actual = {p.relative_to(SOURCE).as_posix() for p in SOURCE.rglob("*") if p.is_file()}
    if not expected <= actual:
        raise RuntimeError("A pinned source file is missing in the compatibility copy")
    changed = []
    patches = []
    for key in sorted(actual - {"packages.lock.json"}):
        before = (original / key).read_bytes() if key in expected else b""
        after = (SOURCE / key).read_bytes()
        if before == after:
            continue
        changed.append(key)
        delta = difflib.unified_diff(
            before.decode("utf-8").splitlines(keepends=True),
            after.decode("utf-8").splitlines(keepends=True),
            fromfile="a/" + key if key in expected else "/dev/null", tofile="b/" + key,
        )
        for line in delta:
            patches.append(line)
            if not line.endswith("\n"):
                patches.append("\n\\ No newline at end of file\n")
    patch = EVIDENCE / "BCBCTI_COMPATIBILITY_PATCH.diff"
    patch.write_bytes("".join(patches).encode("utf-8"))
    return {"sourceCommit": identity["commit"], "upstreamFilesVerified": len(names),
            "changedFiles": changed, "patchSha256": digest(patch, "sha256"),
            "sourceFiles": {key: digest(SOURCE / key, "sha256") for key in sorted(actual)}}


def publish():
    check_executable(SDK, "sdk10")
    version = run("sdk-version", ["--version"])
    lock = SOURCE / "packages.lock.json"
    if digest(lock, "sha256") != digest(RUNNER.parent / "bcbcti-packages.lock.json", "sha256"):
        raise RuntimeError("Copied dependency lock differs from the verified build")
    config = WORK / "NuGet.Config"
    config.write_text(
        '<configuration><packageSources><clear/><add key="nuget.org" value="'
        + MANIFEST["nuget"] + '"/></packageSources><auditSources><clear/><add key="nuget.org" value="'
        + MANIFEST["nuget"] + '"/></auditSources></configuration>\n', encoding="utf-8",
    )
    common = [SOURCE / "BCBCTI.csproj", "-r", "win-x64", "--artifacts-path", WORK / "build",
              f"-p:NuGetLockFilePath={lock}"]
    restored = run("locked-restore-audit", ["restore", *common, "--locked-mode", "--disable-parallel",
                   "--disable-build-servers", "--no-http-cache", "--configfile", config,
                   "-p:NuGetAudit=true", "-p:NuGetAuditMode=all",
                   "-p:WarningsAsErrors=NU1900%3BNU1901%3BNU1902%3BNU1903%3BNU1904%3BNU1905"])
    if any(re.search(r"\bNU190[0-5]\b", row) for row in restored["diagnostics"]):
        raise RuntimeError("NuGet audit requires review")
    inventory, archives = read_package_inventory(lock, Path(SDK_ENV["NUGET_PACKAGES"]))
    signatures = run("locked-package-signatures", ["nuget", "verify", "--all", *archives])
    if any(re.search(r"\bNU30\d{2}\b", row) for row in signatures["diagnostics"]):
        raise RuntimeError("NuGet signature verification requires review")
    build = run("compatibility-publish", ["publish", *common, "-c", "Release", "--no-restore",
                "--self-contained", "false", "-m:1", "-p:UseSharedCompilation=false",
                "-p:UseAppHost=false", "--disable-build-servers", "-o", PUBLICATION])
    identity = source_diff()
    files = {f.relative_to(PUBLICATION).as_posix(): digest(f, "sha256")
             for f in PUBLICATION.rglob("*") if f.is_file()}
    save_json(EVIDENCE / "BUILD.json", {**identity, "sdkVersion": MANIFEST["tools"]["sdk10"]["version"],
              "sdkVersionExit": version["exitCode"], "assembly": "BCBCTI.dll",
              "assemblySha256": files["BCBCTI.dll"], "artifacts": files, "lockSha256": digest(lock, "sha256"),
              "dependencies": inventory, "signaturesVerified": len(archives), "audit": "PASS",
              "auditDiagnostics": restored["diagnostics"], "publishExit": build["exitCode"]})


def build_checks():
    build = json.loads((EVIDENCE / "BUILD.json").read_bytes())
    if build["assemblySha256"] != digest(PUBLICATION / "BCBCTI.dll", "sha256"):
        raise RuntimeError("Published assembly changed before regression compilation")
    test_src = WORK / "checks"
    test_src.mkdir(exist_ok=True)
    for name in ("CompatChecks.csproj", "CompatChecks.cs"):
        shutil.copyfile(RUNNER / name, test_src / name)
    config = test_src / "NuGet.Config"
    config.write_text("<configuration><packageSources><clear/></packageSources></configuration>\n", encoding="utf-8")
    common = [test_src / "CompatChecks.csproj", "--artifacts-path", WORK / "checks-build",
              f"-p:BcbctiPublish={PUBLICATION}"]
    run("checks-restore", ["restore", *common, "--configfile", config, "--disable-parallel",
                           "--disable-build-servers"], cwd=test_src)
    run("checks-publish", ["publish", *common, "--no-restore", "-c", "Release", "-m:1", "--disable-build-servers",
                           "-p:UseSharedCompilation=false", "-o", CHECKS], cwd=test_src)
    save_json(EVIDENCE / "CHECKS_BUILD.json", {"assemblySha256": digest(CHECKS / "CompatChecks.dll", "sha256"),
              "bcbctiAssemblySha256": digest(CHECKS / "BCBCTI.dll", "sha256"),
              "sourceSha256": digest(RUNNER / "CompatChecks.cs", "sha256")})


def replay_patch():
    original, names, info = open_source("bcbcti")
    build = json.loads((EVIDENCE / "BUILD.json").read_bytes())
    validated_source = source_diff()
    if validated_source["sourceFiles"] != build["sourceFiles"]:
        raise RuntimeError("Current source differs from the compiled file fingerprints")
    if validated_source["patchSha256"] != build["patchSha256"]:
        build.setdefault("initialDiffSha256", build["patchSha256"])
        build["patchSha256"] = validated_source["patchSha256"]
    patch = EVIDENCE / "BCBCTI_COMPATIBILITY_PATCH.diff"
    if info["commit"] != build["sourceCommit"] or digest(patch, "sha256") != build["patchSha256"]:
        raise RuntimeError("Patch or official source identity differs")
    replay = WORK / ("patch-replay-" + uuid.uuid4().hex[:8])
    replay.mkdir(exist_ok=False)
    for name in names:
        target = replay / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original / name, target)
    shutil.copyfile(RUNNER.parent / "bcbcti-packages.lock.json", replay / "packages.lock.json")
    commands = []
    for flags in (["--check"], []):
        command = ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-c", "core.autocrlf=false",
                   "-c", "core.eol=lf", "--no-optional-locks", "apply", *flags,
                   f"--directory={replay.relative_to(ROOT).as_posix()}", str(patch)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
        commands.append({"command": command, "exitCode": result.returncode, "diagnostics": result.stderr})
        if result.returncode:
            raise RuntimeError(f"Patch replay failed: {result.stderr}")
    hashes = {file.relative_to(replay).as_posix(): digest(file, "sha256")
              for file in replay.rglob("*") if file.is_file()}
    if hashes != build["sourceFiles"]:
        raise RuntimeError("Replay files differ from the actual compiled source inputs")
    save_json(EVIDENCE / "BUILD.json", build)
    save_json(EVIDENCE / "PATCH_REPLAY.json", {"status": "PASS", "verifiedFiles": len(hashes),
              "sourceCommit": info["commit"], "patchSha256": build["patchSha256"], "commands": commands})
    print(json.dumps({"replay": "PASS", "verifiedFiles": len(hashes)}))


if __name__ == "__main__":
    action = {"publish": publish, "build-checks": build_checks, "replay-patch": replay_patch}[sys.argv[1]]
    action()
