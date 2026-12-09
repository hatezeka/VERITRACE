"""Run the retained standard lint configuration and the normal frontend toolchain."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("CODEX.LOCAL.TOTAL.REMEDIATION")
FRONTEND = ROOT / "product/frontend"
sys.path.insert(0, str(PRIOR))
from run_fixture import check_floor, git, resources


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def tracked_files():
    names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "product/frontend")
    return [name.removeprefix("product/frontend/") for name in sorted(set(names.decode().split("\0")) - {""})]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run_id", choices=("first", "retry", "final", "publication"))
    parser.add_argument("--lint-only", action="store_true")
    args = parser.parse_args()
    dest = HERE / f"FRONTEND_{args.run_id.upper()}_OBSERVATION.json"
    if dest.exists():
        raise SystemExit(f"Preserve existing evidence {dest.name}")
    before = resources()
    check_floor(before, 384 * 2**20)
    assert before["availablePhysicalBytes"] >= 7 * 2**30
    baseline = json.loads((PRIOR / "FRONTEND_LINT_DIAGNOSTIC.json").read_text(encoding="utf-8"))
    lint_root = next(directory for directory in (ROOT / ".cache").glob("frontend-lint-*")
                     if (directory / "node_modules/eslint/bin/eslint.js").is_file()
                     and digest(directory / "package-lock.json") == baseline["diagnosticLockSha256"])
    assert digest(lint_root / "eslint.config.mjs") == baseline["configurationSha256"]
    assert digest(FRONTEND / "package-lock.json") == baseline["originalFrontendLock"]
    files = tracked_files()
    sources = {f"product/frontend/{name}": digest(FRONTEND / name) for name in files}
    env = {k: v for k, v in os.environ.items()
           if not re.search(r"AUTH|TOKEN|PASSWORD|SECRET|API_KEY|PROXY|^NPM_CONFIG_", k, re.I)}
    env.update({"NPM_CONFIG_USERCONFIG": str(lint_root / "npmrc"), "NPM_CONFIG_GLOBALCONFIG": os.devnull,
                "NPM_CONFIG_CACHE": str(lint_root / "npm-cache"), "NPM_CONFIG_OFFLINE": "true",
                "CI": "true", "NO_COLOR": "1"})
    node, npm = shutil.which("node.exe"), shutil.which("npm.cmd")
    assert node and npm

    syntax = (".ts", ".tsx", ".js", ".mjs")
    lint = subprocess.run(
        [node, str(lint_root / "node_modules/eslint/bin/eslint.js"), "--config", str(lint_root / "eslint.config.mjs"),
         "--format", "json", *(file for file in files if file.endswith(syntax))],
        cwd=FRONTEND, env=env, capture_output=True, timeout=120,
    )
    if lint.returncode not in (0, 1):
        raise RuntimeError(lint.stderr.decode(errors="replace")[-2000:])
    entries = json.loads(lint.stdout)
    findings = [
        {"file": Path(row["filePath"]).relative_to(FRONTEND).as_posix(), "line": message["line"],
         "rule": message["ruleId"], "severity": message["severity"], "message": message["message"].splitlines()[0]}
        for row in entries for message in row["messages"]
    ]
    lint_result = {"exitCode": lint.returncode, "files": len(entries),
                   "errors": sum(row["errorCount"] for row in entries),
                   "warnings": sum(row["warningCount"] for row in entries),
                   "rules": Counter(message["rule"] or "configuration" for message in findings), "findings": findings,
                   "configSha256": baseline["configurationSha256"], "lockSha256": baseline["diagnosticLockSha256"]}
    gates = {}
    if not args.lint_only:
        dist = ROOT / ".cache" / f"remediation02-frontend-{args.run_id}"
        assert not dist.exists()
        for name, command in (
            ("typescript", [npm, "run", "typecheck"]),
            ("productionBuild", [npm, "run", "build", "--", "--outDir", str(dist)]),
            ("vitest", [npm, "test"]),
            ("playwrightDiscovery", [node, "node_modules/@playwright/test/cli.js", "test", "--list"]),
        ):
            check_floor(resources())
            run = subprocess.run(command, cwd=FRONTEND, env=env, capture_output=True, timeout=180)
            gates[name] = {"exitCode": run.returncode, "status": "PASS" if run.returncode == 0 else "FAIL",
                           "stdoutTail": run.stdout.decode(errors="replace").splitlines()[-38:],
                           "stderrTail": run.stderr.decode(errors="replace").splitlines()[-20:]}
    assert all(digest(ROOT / name) == sha for name, sha in sources.items())
    report = {"observedUtc": datetime.now(timezone.utc).isoformat(), "resourcesBefore": before,
              "resourcesAfter": resources(), "frontendFileDigests": sources, "lockSha256": baseline["originalFrontendLock"],
              "node": subprocess.check_output([node, "--version"], text=True, env=env).strip(),
              "lint": lint_result, "gates": gates}
    dest.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"errors": lint_result["errors"], "warnings": lint_result["warnings"], "findings": findings,
                      "gates": {name: data["status"] for name, data in gates.items()}}))
    return int(bool(lint_result["errors"] + lint_result["warnings"]) or any(g["exitCode"] for g in gates.values()))


if __name__ == "__main__":
    raise SystemExit(main())
