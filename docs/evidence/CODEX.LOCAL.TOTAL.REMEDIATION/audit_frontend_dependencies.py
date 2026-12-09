"""Query npm's official advisory service for the qualified frontend lock."""

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from run_fixture import CHECKOUT, EVIDENCE, check_floor, resources


def main():
    frontend = CHECKOUT / "product/frontend"
    lock = frontend / "package-lock.json"
    evidence = EVIDENCE / "FRONTEND_DEPENDENCY_ADVISORIES.json"
    if evidence.exists():
        raise SystemExit("Keep the existing advisory observation.")
    before = resources()
    check_floor(before, 32 << 20)
    scratch = tempfile.mkdtemp(prefix="frontend-audit-", dir=CHECKOUT / ".cache")
    user_config = Path(scratch) / "npmrc"
    user_config.write_text("fund=false\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items()
           if not re.search(r"AUTH|TOKEN|PASSWORD|SECRET|API_KEY|PROXY|^NPM_CONFIG_", key, re.I)}
    env.update({"NPM_CONFIG_USERCONFIG": str(user_config), "NPM_CONFIG_GLOBALCONFIG": os.devnull,
                "NPM_CONFIG_CACHE": scratch, "NPM_CONFIG_FETCH_RETRIES": "0", "NO_COLOR": "1"})
    npm = shutil.which("npm.cmd")
    if npm is None:
        raise SystemExit("npm.cmd unavailable.")
    expected = sha256(lock.read_bytes()).hexdigest()
    observation = {"lockSha256": expected, "registry": "https://registry.npmjs.org/",
                   "startedUtc": datetime.now(timezone.utc).isoformat(), "resourcesBefore": before}
    result = subprocess.run([npm, "audit", "--json", "--ignore-scripts", "--registry=https://registry.npmjs.org/"],
                            cwd=frontend, env=env, capture_output=True, timeout=60)
    assert sha256(lock.read_bytes()).hexdigest() == expected
    try:
        body = json.loads(result.stdout)
    except ValueError:
        body = {}
    record = body.get("metadata")
    provider_error = body.get("error") or {}
    observation.update({
        "exitCode": result.returncode, "status": "COMPLETE" if isinstance(record, dict) else "UNAVAILABLE",
        "metadata": record, "advisories": body.get("vulnerabilities"),
        "errorCode": provider_error.get("code"), "errorSummary": provider_error.get("summary"),
        "completedUtc": datetime.now(timezone.utc).isoformat(), "resourcesAfter": resources(),
    })
    if observation["status"] == "COMPLETE":
        evidence.write_text(json.dumps(observation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: observation[k] for k in ("exitCode", "status", "metadata", "errorCode", "errorSummary")}))
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
