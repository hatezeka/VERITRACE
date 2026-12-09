"""Execute the repository's standard frontend gates and an independent locked install."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--diagnostic-contract", action="store_true")
    mode.add_argument("--format-only", action="store_true")
    mode.add_argument("--backend-contract", action="store_true")
    mode.add_argument("--live-scope", action="store_true")
    mode.add_argument("--live-scope-retry", action="store_true")
    args = parser.parse_args()
    target = CHECKOUT / "product/frontend"
    previous = CHECKOUT.parents[1] / ".cache/veritrace-phase-validation01"
    prior_frontend = EVIDENCE / "FRONTEND_QUALIFICATION.json"
    output = EVIDENCE / "FRONTEND_FINAL_QUALIFICATION.json" if args.diagnostic_contract else prior_frontend
    if args.format_only:
        prior_frontend = EVIDENCE / "FRONTEND_FINAL_QUALIFICATION.json"
        output = EVIDENCE / "FRONTEND_NORMALIZED_QUALIFICATION.json"
    if args.backend_contract:
        prior_frontend = EVIDENCE / "FRONTEND_NORMALIZED_QUALIFICATION.json"
        output = EVIDENCE / "FRONTEND_BACKEND_CONTRACT_QUALIFICATION.json"
    if args.live_scope or args.live_scope_retry:
        prior_frontend = EVIDENCE / "FRONTEND_BACKEND_CONTRACT_QUALIFICATION.json"
        output = EVIDENCE / ("FRONTEND_LIVE_SCOPE_RETRY.json" if args.live_scope_retry else
                             "FRONTEND_LIVE_SCOPE_QUALIFICATION.json")
    if output.exists():
        raise SystemExit("Frontend observations already exist.")
    before = resources()
    check_floor(before, 780 << 20)
    if before["availablePhysicalBytes"] < 7 << 30:
        raise SystemExit("Available memory cannot cover the frontend workload and the host floor.")
    scratch = CHECKOUT / ".cache"
    scratch.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="frontend-qa-", dir=scratch))
    env = {key: value for key, value in os.environ.items()
           if not re.search(r"TOKEN|PASSWORD|SECRET|API_KEY|PROXY|^NPM_CONFIG_", key, re.I)}
    npmrc = stage / "npmrc"
    npmrc.write_text("registry=https://registry.npmjs.org/\naudit=false\nfund=false\n", encoding="utf-8")
    env.update({"NPM_CONFIG_USERCONFIG": str(npmrc), "NPM_CONFIG_GLOBALCONFIG": os.devnull,
                "NPM_CONFIG_CACHE": str(stage / "cache"), "CI": "true", "NO_COLOR": "1"})
    npm = shutil.which("npm.cmd")
    node = shutil.which("node.exe")
    if not npm or not node:
        raise SystemExit("The qualified npm and Node executables are unavailable.")
    ran = {}

    def execute(label, arguments, timeout, directory=target):
        check_floor(resources())
        try:
            result = subprocess.run(arguments, cwd=directory, env=env, capture_output=True, timeout=timeout)
            out = result.stdout.decode("utf-8", "replace").replace(CHECKOUT.as_posix(), "<candidate>")
            err = result.stderr.decode("utf-8", "replace").replace(str(CHECKOUT), "<candidate>")
            ran[label] = {"arguments": [Path(arguments[0]).name, *arguments[1:]],
                          "status": "PASS" if result.returncode == 0 else "FAIL", "exitCode": result.returncode,
                          "stdoutTail": out.splitlines()[-38:], "stderrTail": err.splitlines()[-10:]}
        except subprocess.TimeoutExpired:
            ran[label] = {"status": "TIMED_OUT", "exitCode": None}
        print(json.dumps({"gate": label, "status": ran[label]["status"], "exitCode": ran[label]["exitCode"]}), flush=True)

    lock = target / "package-lock.json"
    lock_sha = sha256(lock.read_bytes()).hexdigest()
    file_names = set(git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
                         "product/frontend").decode().split("\0")) - {""}
    source = {name: sha256((CHECKOUT / name).read_bytes()).hexdigest() for name in sorted(file_names)}
    start = datetime.now(timezone.utc).isoformat()
    execute("typescript", [npm, "run", "typecheck"], 120)
    execute("productionBuild", [npm, "run", "build"], 150)
    execute("vitest", [npm, "test"], 165)
    execute("playwrightDiscovery", [node, "node_modules/@playwright/test/cli.js", "test", "--list"], 90)
    if args.diagnostic_contract or args.format_only or args.backend_contract or args.live_scope or args.live_scope_retry:
        prior_record = json.loads(prior_frontend.read_text(encoding="utf-8"))
        assert prior_record["lockSha256"] == lock_sha
        assert prior_record["frontendFileDigests"]["product/frontend/package.json"] == source["product/frontend/package.json"]
        ran["npmCi"] = prior_record["gates"]["npmCi"] | {"reusedFrom": prior_frontend.name}
    else:
        standalone = stage / "clean-lock-install"
        standalone.mkdir()
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(target / name, standalone / name)
        cached = previous / "frontend-npm-cache/_cacache"
        shutil.copytree(cached, stage / "cache/_cacache")
        execute("npmCi", [npm, "ci", "--offline", "--no-audit", "--no-fund"], 150, standalone)
        if ran["npmCi"]["exitCode"] == 0:
            def installed_lock(directory):
                fn = directory / "node_modules/.package-lock.json"
                return json.loads(fn.read_text(encoding="utf-8"))["packages"]
            same = installed_lock(target) == installed_lock(standalone)
            ran["npmCi"]["installedMetadataMatchesBuildEnvironment"] = same
            if not same:
                ran["npmCi"]["status"] = "DIFFERENT_ENVIRONMENT"
    assert sha256(lock.read_bytes()).hexdigest() == lock_sha
    assert all(sha256((CHECKOUT / name).read_bytes()).hexdigest() == value for name, value in source.items())
    report = {"scope": "F03.01 React source integrated with the local product checkout",
              "basePublication": "1b69c647fa0841c7b9f53a198a1f6b909a59bf08",
              "lockSha256": lock_sha, "frontendFileDigests": source,
              "startedUtc": start, "finishedUtc": datetime.now(timezone.utc).isoformat(),
              "resources": {"before": before, "after": resources()}, "gates": ran,
              "node": subprocess.check_output([node, "--version"], env=env, text=True).strip(),
              "npm": subprocess.check_output([npm, "--version"], env=env, text=True).strip(),
              "browserRuntime": "SEPARATE_GATE"}
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if all(row["status"] == "PASS" for row in ran.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
