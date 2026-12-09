"""Qualify ESLint in a clean diagnostic workspace with its own Node tooling."""

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import quote
from urllib.request import urlopen

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


PACKAGES = ("eslint", "@eslint/js", "typescript-eslint", "eslint-plugin-react-hooks", "globals")
REGISTRY = "https://registry.npmjs.org/"
CONFIG = """import js from '@eslint/js';
import hooks from 'eslint-plugin-react-hooks';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default [
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{js,mjs,ts,tsx}'],
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
  },
  { ...hooks.configs.flat.recommended, files: ['**/*.{ts,tsx}'] },
];
"""


def main():
    before = resources()
    check_floor(before, 512 << 20)
    output = EVIDENCE / "FRONTEND_LINT_DIAGNOSTIC.json"
    if output.exists():
        raise SystemExit("Keep the prior ESLint diagnostic observation.")
    frontend = CHECKOUT / "product/frontend"
    stage = Path(tempfile.mkdtemp(prefix="frontend-lint-", dir=CHECKOUT / ".cache"))
    user_config = stage / "npmrc"
    user_config.write_text("fund=false\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items()
           if not re.search(r"AUTH|TOKEN|PASSWORD|SECRET|API_KEY|PROXY|^NPM_CONFIG_", key, re.I)}
    env.update({"NPM_CONFIG_USERCONFIG": str(user_config), "NPM_CONFIG_GLOBALCONFIG": os.devnull,
                "NPM_CONFIG_CACHE": str(stage / "npm-cache"), "NPM_CONFIG_FETCH_RETRIES": "0", "NO_COLOR": "1"})
    npm = shutil.which("npm.cmd")
    node = shutil.which("node")
    assert npm and node
    tracked = git("ls-files", "-z", "--", "product/frontend").decode().split("\0")
    sources = {}
    for name in tracked:
        rel = name.removeprefix("product/frontend/")
        if Path(rel).suffix not in {".ts", ".tsx", ".js", ".mjs"}:
            continue
        dest = stage / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = (frontend / rel).read_bytes()
        dest.write_bytes(payload)
        sources[rel] = sha256(payload).hexdigest()
    packages = {}
    for name in PACKAGES:
        url = f"{REGISTRY}{quote(name, safe='@')}/latest"
        with urlopen(url, timeout=25) as response:
            package = json.load(response)
        assert package["name"] == name
        assert re.fullmatch(r"\d+\.\d+\.\d+", package["version"])
        assert package["dist"]["integrity"].startswith("sha512-")
        packages[name] = {key: package[key] for key in ("version", "license", "engines") if key in package}
    root = json.loads((frontend / "package.json").read_text(encoding="utf-8"))
    deps = {name: package["version"] for name, package in packages.items()} | {
        "typescript": root["devDependencies"]["typescript"],
    }
    (stage / "package.json").write_text(json.dumps({"private": True, "devDependencies": deps}) + "\n", encoding="utf-8")
    config = stage / "eslint.config.mjs"
    config.write_text(CONFIG, encoding="utf-8", newline="\n")
    options = ["--ignore-scripts", f"--registry={REGISTRY}"]
    install = subprocess.run([npm, "install", "--package-lock-only", "--no-audit", *options],
                             cwd=stage, env=env, capture_output=True, timeout=120)
    audit_exit = install.returncode
    lock = stage / "package-lock.json"
    report = {"observedUtc": datetime.now(timezone.utc).isoformat(), "packages": packages,
              "declaredFrontendNode": root["engines"]["node"], "originalFrontendLock": sha256(
                  (frontend / "package-lock.json").read_bytes()).hexdigest(), "resourcesBefore": before,
              "node": subprocess.check_output([node, "--version"], env=env, text=True).strip(),
              "configurationSha256": sha256(config.read_bytes()).hexdigest(), "sourceDigests": sources,
              "lockGenerationExitCode": install.returncode, "scope": "Isolated frontend lint diagnostic"}
    if install.returncode == 0:
        report["diagnosticLockSha256"] = sha256(lock.read_bytes()).hexdigest()
        ci = subprocess.run([npm, "ci", "--no-audit", *options], cwd=stage, env=env, capture_output=True, timeout=150)
        report["cleanInstallExitCode"] = ci.returncode
        audit = subprocess.run([npm, "audit", "--json", *options], cwd=stage, env=env, capture_output=True, timeout=60)
        audit_exit = audit.returncode
        try:
            report["advisories"] = json.loads(audit.stdout).get("metadata", {}).get("vulnerabilities")
        except ValueError:
            report["advisories"] = None
        if ci.returncode == 0:
            lint = subprocess.run([node, str(stage / "node_modules/eslint/bin/eslint.js"), "--format", "json", "."],
                                  cwd=stage, env=env, capture_output=True, timeout=180)
            report["lintExitCode"] = lint.returncode
            try:
                records = json.loads(lint.stdout)
            except ValueError:
                records = []
            report.update({"filesChecked": len(records), "errors": sum(r["errorCount"] for r in records),
                           "warnings": sum(r["warningCount"] for r in records),
                           "rules": Counter(m["ruleId"] or "parse" for r in records for m in r["messages"])})
    report["auditExitCode"] = audit_exit
    report["resourcesAfter"] = resources()
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in report.items() if k != "sourceDigests"}))


if __name__ == "__main__":
    main()
