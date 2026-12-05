"""Verify, restore, and build the genuine pinned Registry on Windows."""

import argparse
import base64
import ctypes
from ctypes import wintypes
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from prepare import MANIFEST, ROOT, WORK, digest, disk_reserve, lab_path, save_json


MIB = 1024**2
MEMORY_FLOOR = MANIFEST["thresholds"]["memoryGiB"] * 1024**3
EVIDENCE = WORK / "evidence"
SOURCE = WORK / "source" / "registry"
PROJECT = SOURCE / MANIFEST["registry"]["project"]
BUILD = WORK / "build"
OUTPUT = WORK / "publish" / "registry"
TOOLS = WORK / "sdk8" / "dotnet.exe"
ANVIL = WORK / "foundry" / "anvil.exe"


class MemoryStatus(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
        (name, ctypes.c_uint64) for name in (
            "totalPhysical", "availablePhysical", "totalPageFile", "availablePageFile",
            "totalVirtual", "availableVirtual", "availableExtendedVirtual"
        )
    ]


class BasicLimits(ctypes.Structure):
    _fields_ = [
        ("perProcessUserTime", ctypes.c_int64), ("perJobUserTime", ctypes.c_int64),
        ("flags", wintypes.DWORD), ("minimumWorkingSet", ctypes.c_size_t),
        ("maximumWorkingSet", ctypes.c_size_t), ("activeProcessLimit", wintypes.DWORD),
        ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD),
    ]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("basic", BasicLimits), ("ioCounters", ctypes.c_uint64 * 6),
        ("processMemoryLimit", ctypes.c_size_t), ("jobMemoryLimit", ctypes.c_size_t),
        ("peakProcessMemory", ctypes.c_size_t), ("peakJobMemory", ctypes.c_size_t),
    ]


KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
KERNEL.CreateJobObjectW.restype = wintypes.HANDLE
KERNEL.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
KERNEL.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
KERNEL.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
KERNEL.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
KERNEL.K32EmptyWorkingSet.argtypes = [wintypes.HANDLE]


class JobProcessList(ctypes.Structure):
    _fields_ = [("assigned", wintypes.DWORD), ("returned", wintypes.DWORD),
                ("pids", ctypes.c_size_t * 32)]


def trim_job_working_sets(job):
    processes = JobProcessList()
    if not KERNEL.QueryInformationJobObject(job, 3, ctypes.byref(processes), ctypes.sizeof(processes), None):
        return 0
    trimmed = 0
    for pid in processes.pids[:processes.returned]:
        handle = KERNEL.OpenProcess(0x0400 | 0x0100, False, pid)
        if not handle:
            continue
        try:
            belongs = wintypes.BOOL()
            if KERNEL.IsProcessInJob(handle, job, ctypes.byref(belongs)) and belongs.value:
                trimmed += bool(KERNEL.K32EmptyWorkingSet(handle))
        finally:
            KERNEL.CloseHandle(handle)
    return trimmed


def memory_status():
    status = MemoryStatus()
    status.length = ctypes.sizeof(status)
    if not KERNEL.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise ctypes.WinError(ctypes.get_last_error())
    return status


def available_memory():
    return memory_status().availablePhysical


def measure_resources():
    return {"availablePhysicalBytes": available_memory(), "diskFreeBytes": disk_reserve(0)}


def dotnet_environment():
    environment = {
        name: value for name, value in os.environ.items()
        if not name.upper().startswith(("DOTNET_", "MSBUILD", "NUGET_", "ASPNETCORE_", "DCAP__"))
    }
    for name, suffix in {
        "DOTNET_CLI_HOME": "dotnet-home", "NUGET_PACKAGES": "nuget-packages",
        "NUGET_HTTP_CACHE_PATH": "nuget-http-cache", "NUGET_PLUGINS_CACHE_PATH": "nuget-plugin-cache",
        "TEMP": "temp", "TMP": "temp",
    }.items():
        directory = lab_path(WORK / suffix)
        directory.mkdir(parents=True, exist_ok=True)
        environment[name] = str(directory)
    environment.update({
        "DOTNET_ROOT": str(TOOLS.parent), "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1", "DOTNET_PROCESSOR_COUNT": "1",
        "MSBUILDDISABLENODEREUSE": "1",
    })
    return environment


def verified_tools():
    evidence = json.loads(lab_path(EVIDENCE / "tools.json").read_text(encoding="utf-8"))
    for executable, key in ((TOOLS, "sdkSha256"), (ANVIL, "anvilSha256")):
        if digest(lab_path(executable), "sha256") != evidence[key]:
            raise RuntimeError(f"Executable changed after intake: {executable.name}")
    return evidence


def verify_tools():
    attestation = json.loads(lab_path(EVIDENCE / "foundry-attestation.json").read_text(encoding="utf-8"))
    if attestation["exitCode"] or attestation.get("verifiedAttestations", 0) < 1:
        raise RuntimeError("The published Foundry attestation has not passed verification")
    anvil_sha256 = digest(lab_path(ANVIL), "sha256")
    if anvil_sha256 != attestation["memberSha256"]["anvil.exe"]:
        raise RuntimeError("The extracted native Anvil differs from the signed release subject")
    environment = dotnet_environment()
    signatures = []
    runtime = MANIFEST["tools"]["sdk8"]["runtime"]
    for executable in (TOOLS, TOOLS.parent / "host" / "fxr" / runtime / "hostfxr.dll"):
        quoted = str(lab_path(executable)).replace("'", "''")
        script = (
            f"$s = Get-AuthenticodeSignature -LiteralPath '{quoted}'\n"
            "[pscustomobject]@{status=[string]$s.Status;subject=$s.SignerCertificate.Subject;"
            "thumbprint=$s.SignerCertificate.Thumbprint} | ConvertTo-Json -Compress"
        )
        output = subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], text=True, timeout=25
        )
        signature = json.loads(output)
        if signature["status"] != "Valid" or "Microsoft Corporation" not in signature["subject"]:
            raise RuntimeError(f"Microsoft Authenticode check failed for {executable.name}: {signature['status']}")
        signatures.append({"file": executable.name, **signature})
    version = subprocess.check_output([TOOLS, "--version"], env=environment, text=True, timeout=20).strip()
    runtimes = subprocess.check_output([TOOLS, "--list-runtimes"], env=environment, text=True, timeout=20).splitlines()
    anvil_version = subprocess.check_output([ANVIL, "--version"], text=True, timeout=20).strip()
    if version != MANIFEST["tools"]["sdk8"]["version"] or not all(
        any(line.startswith(f"{framework} {runtime} ") for line in runtimes)
        for framework in ("Microsoft.NETCore.App", "Microsoft.AspNetCore.App")
    ):
        raise RuntimeError("The project-local .NET SDK or shared runtime version does not match the pin")
    if not re.search(r"\b1\.5\.1\b", anvil_version):
        raise RuntimeError("The native Anvil version does not match the pin")
    evidence = {"sdkVersion": version, "runtimes": runtimes, "sdkSha256": digest(TOOLS, "sha256"),
                "anvilVersion": anvil_version, "anvilSha256": anvil_sha256,
                "microsoftAuthenticode": signatures}
    save_json(EVIDENCE / "tools.json", evidence)
    print(json.dumps(evidence), flush=True)


def git(args, checkout=SOURCE):
    git_exe = shutil.which("git.exe")
    if not git_exe:
        raise RuntimeError("Git for Windows is required to verify the pinned source tree")
    command = [git_exe, "-c", f"safe.directory={checkout.as_posix()}",
               "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-C", str(checkout), *args]
    result = subprocess.run(command, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"git {args[0]} exited {result.returncode}: {result.stderr.decode('utf-8','replace').strip()}")
    return result.stdout


def source_changes():
    return (git(["diff", "--no-ext-diff", "--name-only", "HEAD", "--"]) or
            git(["ls-files", "--others", "--exclude-standard", "-z"]))


def verify_source(materialize_text=False):
    pin = MANIFEST["registry"]
    if git(["rev-parse", "HEAD"]).decode().strip() != pin["commit"]:
        raise RuntimeError("The Registry checkout does not match the approved pin")
    if source_changes():
        raise RuntimeError("The Registry checkout is not clean")
    tree = [entry for entry in git(["ls-tree", "-rz", "HEAD"]).split(b"\x00") if entry]
    materialized = 0
    for entry in tree:
        attributes, name = entry.decode("utf-8").split("\t", 1)
        mode, object_type, object_id = attributes.split()
        if mode not in {"100644", "100755"} or object_type != "blob":
            raise RuntimeError("Unexpected link or submodule in Registry source")
        path = lab_path(SOURCE / name)
        data = path.read_bytes()
        if hashlib.sha1(f"blob {len(data)}\x00".encode() + data).hexdigest() == object_id:
            continue
        converted = data.replace(b"\r\n", b"\n")
        if not materialize_text or hashlib.sha1(f"blob {len(converted)}\x00".encode() + converted).hexdigest() != object_id:
            raise RuntimeError(f"Working file differs from the pinned Git object: {name}")
        path.write_bytes(converted)
        materialized += 1
    registry = json.loads((ROOT / "docs/integrations/UPSTREAM_SOURCE_REGISTER.json").read_text(encoding="utf-8-sig"))
    files = {}
    for item in registry["files"]:
        if item["repository_id"] == "R0":
            name = item["path"]
            blob = git(["show", f"HEAD:{name}"])
            if hashlib.sha256(blob).hexdigest() != item["sha256"]:
                raise RuntimeError(f"Pinned Git blob hash mismatch: {name}")
            if lab_path(SOURCE / name).read_bytes() != blob:
                raise RuntimeError(f"Source baseline hash mismatch: {name}")
            files[name] = item["sha256"]
    project = ET.parse(PROJECT).getroot()
    target = project.findtext("./PropertyGroup/TargetFramework")
    if target != pin["framework"]:
        raise RuntimeError("Unexpected upstream TargetFramework")
    dependencies = {element.attrib["Include"]: element.attrib["Version"]
                    for element in project.findall("./ItemGroup/PackageReference")}
    config_keys = {}
    for filename in ("appsettings.json", "appsettings.Development.json"):
        app_config = json.loads(re.sub(r"(?m)^\s*//[^\n]*", "", (SOURCE / filename).read_text(encoding="utf-8-sig")))
        if any(key.lower() in {"kestrel", "urls", "http_ports", "https_ports"} for key in app_config):
            raise RuntimeError(f"Upstream {filename} contains a binding override")
        config_keys[filename] = sorted(app_config)
    return {"repository": pin["repository"], "commit": pin["commit"],
            "tree": git(["rev-parse", "HEAD^{tree}"]).decode().strip(), "trackedFiles": len(tree),
            "checkoutLineEndingsMaterialized": materialized,
            "checkedFiles": files, "targetFramework": target, "directDependencies": dependencies,
            "appsettingsKeys": config_keys, "sourceClean": True}


def checkout():
    pin = MANIFEST["registry"]
    checkout_dir = lab_path(SOURCE)
    checkout_dir.mkdir(parents=True, exist_ok=True)
    if not (checkout_dir / ".git").exists():
        git(["init", "--quiet"])
    already_present = subprocess.run(
        [shutil.which("git.exe"), "-c", f"safe.directory={SOURCE.as_posix()}", "-C", SOURCE,
         "rev-parse", "--verify", "HEAD"], capture_output=True, timeout=8
    )
    if already_present.returncode:
        disk_reserve(128 * MIB)
        git(["fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", pin["repository"], pin["commit"]])
        git(["checkout", "--detach", pin["commit"]])
    if git(["rev-parse", "HEAD"]).decode().strip() != pin["commit"] or source_changes():
        raise RuntimeError("Only the clean pinned checkout can be materialized")
    git(["config", "--local", "core.autocrlf", "false"])
    git(["config", "--local", "core.eol", "lf"])
    git(["fsck", "--full", "--strict", "--no-reflogs"])
    result = verify_source(materialize_text=True)
    result["gitFsckExitCode"] = 0
    save_json(EVIDENCE / "source.json", result)
    print(json.dumps(result), flush=True)


def budgeted_command(label, arguments, environment, timeout=240, *, cwd=SOURCE, evidence_dir=EVIDENCE, accepted_exit_codes=(0,), pageable=False):
    """Bound the entire build process tree's commit and record host pressure."""
    resources = measure_resources()
    spare = resources["availablePhysicalBytes"] - MEMORY_FLOOR
    limit = min(896 * MIB, spare - 64 * MIB)
    if limit <= 0:
        raise RuntimeError(f"No measurable RAM headroom for {label} while preserving the 5 GiB floor")
    job = KERNEL.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    info = ExtendedLimits()
    info.basic.flags = 0x00000200 | 0x00002000  # Job memory limit, kill on close.
    if pageable:
        # Use the existing virtual commit headroom and reclaim only this job's idle resident pages.
        commit_headroom = memory_status().availablePageFile
        limit = min(896 * MIB, commit_headroom - 128 * MIB)
        if limit <= 0:
            KERNEL.CloseHandle(job)
            raise RuntimeError(f"No virtual commit headroom for the bounded build: {label}")
    info.jobMemoryLimit = limit
    log_path = lab_path(evidence_dir / f"{label}.log")
    record = {
        "step": label, "command": [str(part) for part in arguments], "jobCommitBudgetBytes": limit,
        "started": datetime.now().astimezone().isoformat(), "resourceStart": resources,
        "minimumAvailablePhysicalBytes": resources["availablePhysicalBytes"],
        "minimumDiskFreeBytes": resources["diskFreeBytes"],
    }
    if pageable:
        record["availableVirtualCommitAtStartBytes"] = commit_headroom
        record["processWorkingSetTrims"] = 0
    started = time.perf_counter()
    try:
        if not KERNEL.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(arguments, cwd=cwd, env=environment, stdout=log,
                                       stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            if not KERNEL.AssignProcessToJobObject(job, int(process._handle)):
                error = ctypes.get_last_error()
                process.terminate()
                process.wait(timeout=10)
                raise ctypes.WinError(error)
            while process.poll() is None:
                ram = available_memory()
                free = shutil.disk_usage(ROOT).free
                record["minimumAvailablePhysicalBytes"] = min(ram, record["minimumAvailablePhysicalBytes"])
                record["minimumDiskFreeBytes"] = min(free, record["minimumDiskFreeBytes"])
                if ram < MEMORY_FLOOR or free < MANIFEST["thresholds"]["diskGiB"] * 1024**3:
                    record["stoppedFor"] = "Host deployment floor"
                elif time.perf_counter() - started > timeout:
                    record["stoppedFor"] = "Bounded operation timeout"
                elif pageable and ram < MEMORY_FLOOR + 192 * MIB:
                    record["processWorkingSetTrims"] += trim_job_working_sets(job)
                if "stoppedFor" in record:
                    KERNEL.TerminateJobObject(job, 1)
                    process.wait(timeout=10)
                    break
                time.sleep(0.2)
            record["exitCode"] = process.wait()
            if KERNEL.QueryInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info), None):
                record["peakJobCommitBytes"] = info.peakJobMemory
                record["peakProcessCommitBytes"] = info.peakProcessMemory
    finally:
        KERNEL.CloseHandle(job)
        record["elapsedSeconds"] = round(time.perf_counter() - started, 3)
        log_text = log_path.read_text(encoding="utf-8-sig", errors="replace") if log_path.is_file() else ""
        record["diagnostics"] = list(dict.fromkeys(line.strip() for line in log_text.splitlines()
                                  if re.search(r"\b(warning|error)\b", line, re.I)))
        save_json(evidence_dir / f"{label}.json", record)
        summary = {key: value for key, value in record.items() if key not in ("command", "diagnostics")}
        print(json.dumps({**summary, "diagnosticCount": len(record["diagnostics"]), "log": log_path.name}),
              flush=True)
    if record.get("exitCode") not in accepted_exit_codes or "stoppedFor" in record:
        raise RuntimeError(f"{label} did not succeed. See {log_path.name} and the resource record")
    return record


def read_package_inventory(lock_path, cache):
    lock = json.loads(lock_path.read_text(encoding="utf-8-sig"))
    checked = {}
    archives = []
    for target, packages in lock["dependencies"].items():
        for package, info in packages.items():
            name = package.lower()
            version = info["resolved"].lower()
            key = (name, version)
            if key in checked:
                checked[key]["targets"].append(target)
                continue
            folder = lab_path(cache / name / version)
            package_file = folder / f"{name}.{version}.nupkg"
            with package_file.open("rb") as stream:
                hashed = base64.b64encode(hashlib.file_digest(stream, "sha512").digest()).decode()
            # NuGet records the signed ZIP hash and the package content hash separately.
            archive_hash = package_file.with_suffix(".nupkg.sha512").read_text(encoding="utf-8").strip()
            metadata = json.loads((folder / ".nupkg.metadata").read_text(encoding="utf-8"))
            if hashed != archive_hash or metadata["contentHash"] != info["contentHash"]:
                raise RuntimeError(f"Package checksum or lock metadata mismatch: {package} {version}")
            if metadata.get("source") != MANIFEST["nuget"]:
                raise RuntimeError(f"Unexpected package source for {package} {version}")
            archives.append(package_file)
            checked[key] = {"id": package, "version": version, "type": info["type"],
                            "contentHash": info["contentHash"], "archiveSha512": hashed, "targets": [target]}
    return list(checked.values()), archives


def build():
    verified_tools()
    source = verify_source()
    environment = dotnet_environment()
    config = lab_path(BUILD / "NuGet.Config")
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('<?xml version="1.0" encoding="utf-8"?>\n'
                      '<configuration><packageSources><clear />'
                      f'<add key="nuget.org" value="{MANIFEST["nuget"]}" />'
                      '</packageSources></configuration>\n', encoding="utf-8")
    lock = lab_path(BUILD / "packages.lock.json")
    if (SOURCE / "packages.lock.json").is_file():
        raise RuntimeError("The pinned upstream lock layout changed")
    published_lock = Path(__file__).with_name("registry-packages.lock.json")
    if published_lock.is_file():
        if lock.is_file() and digest(lock, "sha256") != digest(published_lock, "sha256"):
            raise RuntimeError("The local dependency lock differs from the verified lab lock")
        if not lock.is_file():
            shutil.copyfile(published_lock, lock)
    common = [PROJECT, "-r", "win-x64", "--artifacts-path", BUILD, f"-p:NuGetLockFilePath={lock}"]
    restore = [TOOLS, "restore", *common, "--disable-parallel", "--configfile", config,
               "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "--disable-build-servers"]
    already_locked = lock.is_file()
    first_mode = "--locked-mode" if already_locked else "--use-lock-file"
    first = budgeted_command("restore-locked" if already_locked else "restore", [*restore, first_mode], environment)
    audit = [line for line in first["diagnostics"] if re.search(r"\bNU190[0-5]\b", line)]
    inventory, archives = read_package_inventory(lock, Path(environment["NUGET_PACKAGES"]))
    package_record = {
        "gitCommit": source["commit"], "authorizedSource": MANIFEST["nuget"],
        "auditEnabled": True, "auditMode": "all", "auditDiagnostics": audit,
        "upstreamLockPresent": False, "lockSha256": digest(lock, "sha256"), "packages": inventory,
    }
    save_json(EVIDENCE / "packages.json", package_record)
    if audit:
        raise RuntimeError("NuGet reported advisory or audit diagnostics. Review packages.json before building")
    locked = first if already_locked else budgeted_command("restore-locked", [*restore, "--locked-mode"], environment)
    if any(re.search(r"\bNU190[0-5]\b", line) for line in locked["diagnostics"]):
        raise RuntimeError("NuGet audit reported changed results on the locked restore")
    if digest(lock, "sha256") != package_record["lockSha256"]:
        raise RuntimeError("The lock changed during locked restore")
    checks = budgeted_command("nuget-signatures", [TOOLS, "nuget", "verify", "--all", *archives], environment)
    if any(re.search(r"\bNU30\d{2}\b", line) for line in checks["diagnostics"]):
        raise RuntimeError("NuGet signature verification reported diagnostics requiring review")
    package_record["signatureVerification"] = {"exitCode": checks["exitCode"], "packagesChecked": len(archives)}
    save_json(EVIDENCE / "packages.json", package_record)
    budgeted_command("publish", [TOOLS, "publish", *common, "-c", "Debug", "--self-contained", "false",
                                  "--no-restore", "--disable-build-servers", "-m:1", "-p:UseSharedCompilation=false",
                                  "-o", OUTPUT], environment)
    verify_source()
    assembly = OUTPUT / MANIFEST["registry"]["assembly"]
    artifacts = {path.relative_to(OUTPUT).as_posix(): digest(path, "sha256")
                 for path in OUTPUT.rglob("*") if path.is_file()}
    if not assembly.is_file():
        raise RuntimeError("Expected Registry assembly was not published")
    output = {"gitCommit": source["commit"], "assembly": assembly.name,
              "assemblySha256": artifacts[assembly.name], "artifactCount": len(artifacts),
              "hashAlgorithm": "SHA-256", "artifacts": artifacts}
    save_json(EVIDENCE / "publish-artifacts.json", output)
    print(json.dumps({key: value for key, value in output.items() if key != "artifacts"}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify-tools", "source", "build", "resources"))
    command = parser.parse_args().action
    actions = {"verify-tools": verify_tools, "source": checkout, "build": build,
               "resources": lambda: print(json.dumps(measure_resources()))}
    try:
        actions[command]()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Native lab stage stopped: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
