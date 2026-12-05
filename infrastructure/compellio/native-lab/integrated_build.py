"""Prepare verified BCBCTI and Asset Explorer inputs without changing either upstream checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

from build import available_memory, budgeted_command, git, read_package_inventory
from prepare import ROOT, digest, disk_reserve, download, extract_checked, lab_path, save_json


MANIFEST = json.loads(Path(__file__).with_name("integrated-toolchain.json").read_text(encoding="utf-8"))
HOME_LAB = ROOT / MANIFEST["workspace"]
EVIDENCE = HOME_LAB / "evidence"
SDK = HOME_LAB / "sdk10" / "dotnet.exe"
NODE = HOME_LAB / "node" / f"node-{MANIFEST['tools']['node']['version']}-win-x64" / "node.exe"
NPM = NODE.parent / "node_modules/npm/bin/npm-cli.js"
BCBCTI_SOURCE = HOME_LAB / "source" / "bcbcti"
EXPLORER_SOURCE = HOME_LAB / "source" / "explorer"
BCBCTI_PUBLISH = HOME_LAB / "publish" / "bcbcti"
EXPLORER_PATCHED = HOME_LAB / "explorer-patched"
MIB = 1024**2
GIB = 1024**3


def floor_checkpoint():
    ram = available_memory()
    disk = disk_reserve(0)
    if ram < MANIFEST["thresholds"]["memoryGiB"] * GIB:
        raise RuntimeError(f"Available physical RAM is below the 5 GiB floor: {ram} bytes")
    return {"availablePhysicalBytes": ram, "freeDiskBytes": disk}


def native_environment():
    prefixes = ("DOTNET_", "NUGET_", "MSBUILD", "ASPNETCORE_", "BCBCTI__", "REGISTRYAPI__", "NEXT_", "NPM_", "NODE_")
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith(prefixes)}
    folders = {
        "DOTNET_CLI_HOME": HOME_LAB / "dotnet-home",
        "NUGET_PACKAGES": ROOT / ".cache/veritrace-p0307/nuget-packages",
        "NUGET_HTTP_CACHE_PATH": HOME_LAB / "nuget-http-cache",
        "NUGET_PLUGINS_CACHE_PATH": HOME_LAB / "nuget-plugin-cache",
        "NPM_CONFIG_CACHE": HOME_LAB / "npm-cache",
        "TEMP": HOME_LAB / "temp",
        "TMP": HOME_LAB / "temp",
    }
    for key, value in folders.items():
        lab_path(value).mkdir(parents=True, exist_ok=True)
        environment[key] = str(value)
    environment.update({
        "DOTNET_ROOT": str(SDK.parent), "DOTNET_NOLOGO": "1", "DOTNET_PROCESSOR_COUNT": "1",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "MSBUILDDISABLENODEREUSE": "1",
        "NEXT_TELEMETRY_DISABLED": "1", "NPM_CONFIG_REGISTRY": MANIFEST["npm"],
        "NPM_CONFIG_USERCONFIG": str(HOME_LAB / "npmrc"),
        "NPM_CONFIG_GLOBALCONFIG": str(HOME_LAB / "npmrc-global"),
    })
    environment["PATH"] = str(NODE.parent) + os.pathsep + environment.get("PATH", "")
    return environment


def authenticode(executable, publisher):
    path = str(lab_path(executable)).replace("'", "''")
    command = (
        f"$s = Get-AuthenticodeSignature -LiteralPath '{path}'\n"
        "[pscustomobject]@{status=[string]$s.Status;subject=$s.SignerCertificate.Subject;"
        "thumbprint=$s.SignerCertificate.Thumbprint} | ConvertTo-Json -Compress"
    )
    output = subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        text=True, timeout=25,
    )
    signature = json.loads(output)
    if signature["status"] != "Valid" or not re.search(publisher, signature["subject"] or "", re.I):
        raise RuntimeError(f"Publisher Authenticode check failed for {executable.name}: {signature}")
    return {"path": str(executable), "sha256": digest(executable, "sha256"), **signature}


def acquire(key):
    tool = MANIFEST["tools"][key]
    floor_checkpoint()
    disk_reserve(int((MANIFEST["storageBudgetGiB"]["bcbcti"] if key == "sdk10" else
                      MANIFEST["storageBudgetGiB"]["explorer"]) * GIB))
    archive, result = download(tool, HOME_LAB / "downloads")
    unpacked = extract_checked(archive, HOME_LAB / key)
    environment = native_environment()
    if key == "sdk10":
        fxr = SDK.parent / "host/fxr" / tool["runtime"] / "hostfxr.dll"
        signatures = [authenticode(executable, "Microsoft Corporation") for executable in (SDK, fxr)]
        version = subprocess.check_output([SDK, "--version"], env=environment, text=True, timeout=15).strip()
        versions = subprocess.check_output([SDK, "--list-runtimes"], env=environment, text=True, timeout=15).splitlines()
        if version != tool["version"] or not all(
            any(line.startswith(f"{framework} {tool['runtime']} ") for line in versions)
            for framework in ("Microsoft.NETCore.App", "Microsoft.AspNetCore.App")
        ):
            raise RuntimeError("The .NET 10 SDK/runtime version did not match its pin")
    else:
        signatures = [authenticode(NODE, "OpenJS Foundation|Node\\.js Foundation")]
        version = subprocess.check_output([NODE, "--version"], env=environment, text=True, timeout=10).strip()
        npm_version = json.loads((NPM.parent.parent / "package.json").read_text(encoding="utf-8"))["version"]
        versions = [f"npm {npm_version}"]
        if version != tool["version"] or npm_version != tool["npm"]:
            raise RuntimeError("Node.js or bundled npm version did not match the publisher metadata")
    record = {"archive": result, "extraction": unpacked, "version": version, "sharedVersions": versions,
              "authenticode": signatures, "resources": floor_checkpoint()}
    save_json(EVIDENCE / f"{key}-tool.json", record)
    print(json.dumps(record), flush=True)


def check_executable(executable, key):
    record = json.loads(lab_path(EVIDENCE / f"{key}-tool.json").read_text(encoding="utf-8"))
    if record["authenticode"][0]["sha256"] != digest(lab_path(executable), "sha256"):
        raise RuntimeError(f"{key} executable changed after verification")
    return record


def open_source(name, materialize=False):
    target = MANIFEST[name]
    folder = BCBCTI_SOURCE if name == "bcbcti" else EXPLORER_SOURCE
    if materialize:
        lab_path(folder).mkdir(parents=True, exist_ok=True)
        if not (folder / ".git").is_dir():
            git(["init", "--quiet"], folder)
            git(["config", "--local", "core.autocrlf", "false"], folder)
            git(["config", "--local", "core.eol", "lf"], folder)
            git(["fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", target["repo"], target["commit"]], folder)
            git(["checkout", "--detach", target["commit"]], folder)
        git(["fsck", "--full", "--strict", "--no-reflogs"], folder)
    if git(["rev-parse", "HEAD"], folder).decode().strip() != target["commit"]:
        raise RuntimeError(f"{name} does not match the official pinned Git commit")
    if git(["ls-files", "--others", "--exclude-standard", "-z"], folder):
        raise RuntimeError(f"Unexpected extra tracked-input files in {name}")
    names = []
    documented_links = {}
    for row in [part for part in git(["ls-tree", "-rz", "HEAD"], folder).split(b"\x00") if part]:
        attributes, path = row.decode("utf-8").split("\t", 1)
        mode, kind, object_id = attributes.split()
        if name == "bcbcti" and mode == "120000" and kind == "blob" and path == "compose.yaml":
            link = git(["show", "HEAD:compose.yaml"], folder)
            if link != b"docs/examples/docker-compose.dcap.yaml" or lab_path(folder / path).read_bytes() != link:
                raise RuntimeError("The Windows checkout of the pinned Compose pointer changed")
            documented_links[path] = link.decode("utf-8")
            names.append(path)
            continue
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise RuntimeError(f"Unexpected link or submodule in {name}")
        source = lab_path(folder / path)
        raw = source.read_bytes()

        def object_hash(blob):
            return hashlib.sha1(f"blob {len(blob)}\x00".encode() + blob).hexdigest()

        if object_hash(raw) != object_id:
            fixed = raw.replace(b"\r\n", b"\n")
            if not materialize or object_hash(fixed) != object_id:
                raise RuntimeError(f"Working file does not match the pinned object: {path}")
            source.write_bytes(fixed)
        names.append(path)
    register = json.loads((ROOT / "docs/integrations/UPSTREAM_SOURCE_REGISTER.json").read_text(encoding="utf-8-sig"))
    matches = {}
    for item in register["files"]:
        if item["repository_id"] == target["register"]:
            expected = item["sha256"]
            actual = digest(lab_path(folder / item["path"]), "sha256")
            if actual != expected:
                raise RuntimeError(f"Canonical source register differs for {item['path']}")
            matches[item["path"]] = actual
    record = {"repo": target["repo"], "commit": target["commit"],
              "tree": git(["rev-parse", "HEAD^{tree}"], folder).decode().strip(),
              "trackedFiles": len(names), "sourceRegisterMatches": matches, "unusedComposeLinks": documented_links}
    if name == "explorer":
        record["originalLockSha256"] = digest(folder / "package-lock.json", "sha256")
    save_json(EVIDENCE / f"{name}-source.json", record)
    return folder, names, record


def build_bcbcti():
    tool = check_executable(SDK, "sdk10")
    folder, names, source = open_source("bcbcti")
    project = folder / MANIFEST["bcbcti"]["project"]
    root = ET.parse(project).getroot()
    framework = root.findtext("./PropertyGroup/TargetFramework")
    if framework != "net10.0" or any(path.endswith("global.json") for path in names):
        raise RuntimeError("The upstream BCBCTI SDK requirement needs review")
    direct = {item.attrib["Include"]: item.attrib["Version"] for item in root.findall("./ItemGroup/PackageReference")}
    if root.findall("./ItemGroup/ProjectReference"):
        raise RuntimeError("The pinned source gained an extra ProjectReference")
    environment = native_environment()
    build_dir = lab_path(HOME_LAB / "build" / "bcbcti")
    build_dir.mkdir(parents=True, exist_ok=True)
    lock = build_dir / "packages.lock.json"
    config = build_dir / "NuGet.Config"
    config.write_text('<?xml version="1.0" encoding="utf-8"?>\n'
                      '<configuration><packageSources><clear />'
                      f'<add key="nuget.org" value="{MANIFEST["nuget"]}" />'
                      '</packageSources></configuration>\n', encoding="utf-8")
    reproducible_lock = Path(__file__).with_name("bcbcti-packages.lock.json")
    upstream_lock = folder / "packages.lock.json"
    for candidate in (upstream_lock, reproducible_lock):
        if candidate.is_file():
            if lock.is_file() and digest(lock, "sha256") != digest(candidate, "sha256"):
                raise RuntimeError("The BCBCTI dependency lock differs from the verified input")
            if not lock.is_file():
                shutil.copyfile(candidate, lock)
    common = [project, "-r", "win-x64", "--artifacts-path", build_dir, f"-p:NuGetLockFilePath={lock}"]
    restore = [SDK, "restore", *common, "--disable-parallel", "--configfile", config, "-p:NuGetAudit=true",
               "-p:NuGetAuditMode=all", "--disable-build-servers"]
    already_locked = lock.is_file()
    def run(label, arguments):
        return budgeted_command(label, arguments, environment, cwd=folder, evidence_dir=EVIDENCE)
    initial = run("bcbcti-restore-locked" if already_locked else "bcbcti-restore",
                  [*restore, "--locked-mode" if already_locked else "--use-lock-file"])
    inventory, archives = read_package_inventory(lock, Path(environment["NUGET_PACKAGES"]))
    audit = [line for line in initial["diagnostics"] if re.search(r"\bNU190[0-5]\b", line)]
    record = {"sdk":tool["version"],"framework":framework,"projectReferences":0,"upstreamLock":upstream_lock.is_file(),
              "sourceCommit":source["commit"],"lockSha256":digest(lock,"sha256"),"dependencies":inventory,
              "directDependencies":direct,"auditEnabled":True,"auditMode":"all","auditDiagnostics":audit}
    save_json(EVIDENCE/"bcbcti-dependencies.json",record)
    if audit:
        raise RuntimeError("BCBCTI NuGet audit reported a finding that requires review")
    if not already_locked:
        locked = run("bcbcti-restore-locked", [*restore, "--locked-mode"])
        if any(re.search(r"\bNU190[0-5]\b", line) for line in locked["diagnostics"]):
            raise RuntimeError("BCBCTI audit findings changed on the locked restore")
    if digest(lock,"sha256")!=record["lockSha256"]:
        raise RuntimeError("The BCBCTI locked restore changed the dependency lock")
    signed = run("bcbcti-nuget-signatures", [SDK, "nuget", "verify", "--all", *archives])
    if any(re.search(r"\bNU30\d{2}\b", line) for line in signed["diagnostics"]):
        raise RuntimeError("NuGet BCBCTI signatures require review")
    record["signaturesVerified"]=len(archives)
    save_json(EVIDENCE/"bcbcti-dependencies.json",record)
    result=run("bcbcti-publish", [SDK,"publish",*common,"-c","Release","--self-contained","false","--no-restore",
                                 "--disable-build-servers","-m:1","-p:UseSharedCompilation=false",
                                 "-p:UseAppHost=false","-o",BCBCTI_PUBLISH])
    open_source("bcbcti")
    files={file.relative_to(BCBCTI_PUBLISH).as_posix():digest(file,"sha256")
           for file in BCBCTI_PUBLISH.rglob("*") if file.is_file()}
    assembly=MANIFEST["bcbcti"]["assembly"]
    publication={"assembly":assembly,"sha256":files[assembly],"sourceCommit":source["commit"],
                 "files":files,"elapsedSeconds":result["elapsedSeconds"]}
    save_json(EVIDENCE/"bcbcti-publication.json",publication)
    print(json.dumps({"assembly":assembly,"sha256":files[assembly],"artifacts":len(files),
                      "signedDependencies":len(archives)}),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("sdk10","node","bcbcti-source","explorer-source","bcbcti-build","resources"))
    action=parser.parse_args().action
    try:
        if action in ("sdk10","node"):
            acquire(action)
        elif action.endswith("-source"):
            _,_,summary=open_source(action.split("-")[0],materialize=True)
            print(json.dumps(summary),flush=True)
        elif action=="bcbcti-build":
            build_bcbcti()
        else:
            print(json.dumps(floor_checkpoint()),flush=True)
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as error:
        print(f"Integrated build stopped: {error}",file=sys.stderr,flush=True)
        raise SystemExit(1)


if __name__=="__main__":
    main()
