"""Audit and build a separate security-updated copy of the pinned Asset Explorer."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

from build import budgeted_command
from integrated_build import (
    EVIDENCE, EXPLORER_PATCHED, EXPLORER_SOURCE, MANIFEST, NODE, NPM,
    check_executable, native_environment, open_source,
)
from prepare import digest, lab_path, save_json


PATCH_FILE = Path(__file__).with_name("explorer-patch.json")
BASELINE_LOCK = Path(__file__).with_name("explorer-packages.lock.json")


def configuration():
    return {"NEXT_PUBLIC_API_BASE_URL":MANIFEST["registry"]}


def run(label, arguments, timeout=240, accepted=(0,)):
    environment = native_environment()
    environment.update(configuration())
    pageable = label in {"explorer-compile","explorer-generate","explorer-types","explorer-lint"}
    heap = "384" if pageable else "448"
    environment.update(NPM_CONFIG_STRICT_SSL="true",NODE_USE_SYSTEM_CA="1",
                       NODE_OPTIONS=f"--max-old-space-size={heap} --max-semi-space-size=4",
                       UV_THREADPOOL_SIZE="2",RAYON_NUM_THREADS="1")
    return budgeted_command(label,[NODE,*arguments],environment,timeout,cwd=EXPLORER_PATCHED,
                            evidence_dir=EVIDENCE,accepted_exit_codes=accepted,pageable=pageable)


def npm(label,args,timeout=240,accepted=(0,)):
    return run(label,[NPM,*args],timeout,accepted)


def audit(label, omit_development=False):
    arguments=["audit","--json","--package-lock-only","--ignore-scripts"]
    if omit_development:
        arguments.append("--omit=dev")
    npm(label,arguments,accepted=(0,1))
    raw=(EVIDENCE/f"{label}.log").read_text(encoding="utf-8-sig")
    lines=raw.splitlines(keepends=True)
    start=next((index for index,line in enumerate(lines) if line.lstrip().startswith("{")),None)
    if start is None:
        raise RuntimeError(f"Audit did not return a registry report: {label}")
    payload=json.JSONDecoder().raw_decode("".join(lines[start:]).lstrip())[0]
    if "error" in payload or "metadata" not in payload:
        raise RuntimeError(f"The npm registry audit is unavailable: {payload.get('error',label)}")
    summary=payload["metadata"]["vulnerabilities"]
    advisories=[]
    for name,row in payload["vulnerabilities"].items():
        entries=[{key:item[key] for key in ("source","title","severity","url","range") if key in item}
                 if isinstance(item,dict) else item for item in row["via"]]
        advisories.append({"package":name,"severity":row["severity"],"range":row["range"],
                           "via":entries,"fixAvailable":row["fixAvailable"]})
    result={"scope":"production" if omit_development else "all","totals":summary,"advisories":advisories}
    save_json(EVIDENCE/f"{label}-summary.json",result)
    print(json.dumps({"step":label,"totals":summary,"packageFindings":len(advisories)}),flush=True)
    return result


def create_copy():
    folder, names, source = open_source("explorer")
    target=lab_path(EXPLORER_PATCHED)
    if target.exists():
        raise RuntimeError("The isolated security build copy already exists. Use lock, audit or build")
    target.mkdir(parents=True)
    for name in names:
        dest=lab_path(target/name)
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(lab_path(folder/name),dest)
    if digest(target/"package-lock.json","sha256") != source["originalLockSha256"]:
        raise RuntimeError("The initial copy no longer matches the pinned dependency lock")
    audit("explorer-original-audit")
    apply_patch()


def replace_once(file, before, after):
    text=file.read_text(encoding="utf-8")
    if text.count(before)!=1:
        raise RuntimeError(f"Security patch no longer applies exactly to {file.name}")
    file.write_text(text.replace(before,after,1),encoding="utf-8")


def apply_patch():
    plan=json.loads(PATCH_FILE.read_text(encoding="utf-8"))
    if plan["upstreamCommit"] != MANIFEST["explorer"]["commit"]:
        raise RuntimeError("The dependency patch is for a different source commit")
    original=json.loads((EXPLORER_SOURCE/"package.json").read_text(encoding="utf-8"))
    package=json.loads((EXPLORER_PATCHED/"package.json").read_text(encoding="utf-8"))
    if package.get("scripts")!=original.get("scripts") or package["scripts"].get("build")!="next build":
        raise RuntimeError("The upstream build script changed")
    for group in ("dependencies","devDependencies"):
        for name,version in plan.get(group,{}).items():
            if name not in original[group]:
                raise RuntimeError(f"Dependency update is not part of the pinned {group}: {name}")
            package[group][name]=version
    if "overrides" in plan:
        package["overrides"]=plan["overrides"]
    save_json(EXPLORER_PATCHED/"package.json",package)
    config=EXPLORER_PATCHED/"next.config.ts"
    if "webpackMemoryOptimizations:" not in config.read_text(encoding="utf-8"):
        replace_once(config,"const nextConfig: NextConfig = {",
                     "const nextConfig: NextConfig = {\n  experimental: { cpus: 1, webpackMemoryOptimizations: true },")
        replace_once(config,"dangerouslyAllowSVG: true,",
                     "dangerouslyAllowSVG: true,\n    contentDispositionType: 'attachment',\n"
                     "    contentSecurityPolicy: \"default-src 'none'; script-src 'none'; sandbox;\",")
    if "webpackBuildWorker:" not in config.read_text(encoding="utf-8"):
        replace_once(config, "cpus: 1, webpackMemoryOptimizations: true",
                     "cpus: 1, webpackBuildWorker: false, webpackMemoryOptimizations: true")
    proxy=EXPLORER_PATCHED/"app/api/proxy/[...path]/route.ts"
    if "Object.fromEntries(headers.entries())" in proxy.read_text(encoding="utf-8"):
        replace_once(proxy,"console.log(\x60Making POST request to: \x24{apiUrl} with headers:\x60, Object.fromEntries(headers.entries()));",
                     "console.log(\x60Making POST request to: \x24{apiUrl}\x60);")


def verify_lock():
    path=lab_path(EXPLORER_PATCHED/"package-lock.json")
    lock=json.loads(path.read_text(encoding="utf-8"))
    counts={"sha512":0,"other":0}
    for name,record in lock["packages"].items():
        if not name:
            continue
        if not record.get("resolved","").startswith(MANIFEST["npm"]):
            raise RuntimeError(f"Package did not resolve from the authorized registry: {name}")
        if not record.get("integrity","").startswith("sha512-"):
            counts["other"]+=1
        else:
            counts["sha512"]+=1
    if counts["other"]:
        raise RuntimeError(f"Npm lock has {counts['other']} package entries without SHA-512 integrity")
    return path,lock,counts


def lock_and_audit():
    apply_patch()
    lock_path=EXPLORER_PATCHED/"package-lock.json"
    if BASELINE_LOCK.is_file():
        shutil.copyfile(BASELINE_LOCK,lock_path)
    else:
        plan=json.loads(PATCH_FILE.read_text(encoding="utf-8"))
        if lock_path.is_file() and plan.get("reResolveLockedVersions"):
            locked=json.loads(lock_path.read_text(encoding="utf-8"))
            for location,version in plan["reResolveLockedVersions"].items():
                if locked["packages"].get(location,{}).get("version")==version:
                    del locked["packages"][location]
            save_json(lock_path,locked)
        npm("explorer-resolve",["install","--package-lock-only","--ignore-scripts","--no-fund"],360)
    path,_,counts=verify_lock()
    full=audit("explorer-audit-full")
    production=audit("explorer-audit-production",True)
    summary={"lockSha256":digest(path,"sha256"),"integrityEntries":counts,
             "fullAuditClean":full["totals"]["total"]==0,
             "productionAuditClean":production["totals"]["total"]==0}
    save_json(EVIDENCE/"explorer-security.json",summary)


def verified_existing_install(lock):
    receipt = EVIDENCE / "explorer-ci.json"
    local_lock = EXPLORER_PATCHED / "node_modules/.package-lock.json"
    if not receipt.is_file() or not local_lock.is_file():
        return False
    if json.loads(receipt.read_text(encoding="utf-8"))["exitCode"] != 0:
        return False
    installed=json.loads(local_lock.read_text(encoding="utf-8"))["packages"]
    if not all("node_modules/"+name in installed for name in ("next","react","react-dom","postcss")):
        return False
    for path,pin in installed.items():
        expected=lock["packages"].get(path,{})
        if (pin["version"],pin.get("integrity")) != (expected.get("version"),expected.get("integrity")):
            return False
        if not lab_path(EXPLORER_PATCHED/path).is_dir():
            return False
    return True


def build():
    apply_patch()
    lock_path,lock,counts=verify_lock()
    evidence=json.loads((EVIDENCE/"explorer-security.json").read_text(encoding="utf-8"))
    if not evidence["fullAuditClean"] or not evidence["productionAuditClean"]:
        raise RuntimeError("Resolve the applicable npm audit findings before installing or executing dependencies")
    if digest(lock_path,"sha256")!=evidence["lockSha256"]:
        raise RuntimeError("The audited Asset Explorer lock changed")
    if not verified_existing_install(lock):
        npm("explorer-ci",["ci","--ignore-scripts","--no-fund"],480)
    else:
        print(json.dumps({"stage":"explorer-ci","reusedVerifiedLockInstall":True}),flush=True)
    if digest(lock_path,"sha256")!=evidence["lockSha256"]:
        raise RuntimeError("npm ci changed the audited dependency lock")
    next_entry=lab_path(EXPLORER_PATCHED/"node_modules/next/dist/bin/next")
    typescript=lab_path(EXPLORER_PATCHED/"node_modules/typescript/bin/tsc")
    eslint=lab_path(EXPLORER_PATCHED/"node_modules/eslint/bin/eslint.js")
    run("explorer-compile",[next_entry,"build","--experimental-build-mode","compile"],720)
    run("explorer-types",[typescript,"--noEmit","--incremental","false"],240)
    run("explorer-lint",[eslint,"."],240)
    run("explorer-generate",[next_entry,"build","--experimental-build-mode","generate"],720)
    build_id=(EXPLORER_PATCHED/".next/BUILD_ID").read_text(encoding="utf-8").strip()
    folder=EXPLORER_PATCHED/".next"
    files={file.relative_to(EXPLORER_PATCHED).as_posix():digest(file,"sha256")
           for file in folder.rglob("*") if file.is_file() and "cache" not in file.relative_to(folder).parts}
    for filename in ("package.json","package-lock.json","next.config.ts"):
        files[filename]=digest(EXPLORER_PATCHED/filename,"sha256")
    publication={"buildId":build_id,"sourceCommit":MANIFEST["explorer"]["commit"],"files":files,
                 "configuration":configuration(),"nextVersion":lock["packages"]["node_modules/next"]["version"],
                 "integrityEntries":counts,**evidence}
    save_json(EVIDENCE/"explorer-publication.json",publication)
    print(json.dumps({"buildId":build_id,"files":len(files),"nextVersion":publication["nextVersion"]}),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","lock","build"))
    action=parser.parse_args().action
    try:
        check_executable(NODE,"node")
        {"prepare":create_copy,"lock":lock_and_audit,"build":build}[action]()
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as error:
        print(f"Asset Explorer stage stopped: {error}",file=sys.stderr,flush=True)
        raise SystemExit(1)


if __name__=="__main__":
    main()
