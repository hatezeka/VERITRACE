"""Run affected fixture accessibility behavior against the new production build."""

import importlib.util
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

from frontend_qa import FRONTEND, HERE, PRIOR, ROOT, check_floor, digest, resources


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication", action="store_true")
    final = parser.parse_args().publication
    dest = HERE / ("ACCESSIBILITY_PUBLICATION_REPLAY.json" if final else "ACCESSIBILITY_REPLAY.json")
    if dest.exists():
        raise SystemExit("Preserve the prior browser observation.")
    before = resources()
    check_floor(before, 256 * 2**20)
    assert before["availablePhysicalBytes"] >= 8 * 2**30
    dist = ROOT / (".cache/remediation02-frontend-publication" if final else ".cache/remediation02-frontend-final")
    assert (dist / "fixture.html").is_file()
    chrome = Path("C:/Program Files/Google/Chrome/Application/chrome.exe")
    assert chrome.is_file()
    for port in (4173, 48781):
        with socket.socket() as connection:
            assert connection.connect_ex(("127.0.0.1", port)) != 0
    stage = Path(tempfile.mkdtemp(prefix="remediation02-browser-", dir=FRONTEND / "test-results"))
    options = stage / "playwright.config.ts"
    options.write_text(
        "import base from '../../playwright.config';\n"
        f"export default {{...base, testDir: {json.dumps((FRONTEND / 'e2e').as_posix())}, "
        f"outputDir: {json.dumps((stage / 'cases').as_posix())}, webServer: undefined, "
        f"use: {{...base.use, launchOptions: {{executablePath: {json.dumps(chrome.as_posix())}}}}}}};\n",
        encoding="utf-8",
    )
    node = shutil.which("node.exe")
    assert node
    env = {key: value for key, value in os.environ.items() if not re.search(r"AUTH|TOKEN|PROXY|SECRET|PASSWORD", key, re.I)}
    env.update({"NO_PROXY": "127.0.0.1,localhost", "NO_COLOR": "1"})
    command = [node, "node_modules/@playwright/test/cli.js", "test", "--config", str(options),
               "--project", "desktop", "--workers", "1", "--global-timeout", "180000", "--reporter", "json",
               "a02-a11y.spec.ts", "a04-a11y.spec.ts", "a11y.spec.ts"]
    command += ["--grep", "dialog keeps focus|graph alternatives|accessible|verification|audit"]
    args = [node, "tools/preview-server.mjs", "--port", "4173", "--root", "fixture",
            "--dist", str(dist), "--api", "http://127.0.0.1:48781"]
    report = {"resourcesBefore": before, "scope": "CONTROLLED_FIXTURE_DESKTOP", "fixtureHtmlSha256": digest(dist / "fixture.html"),
              "buildEvidenceSha256": digest(HERE / ("FRONTEND_PUBLICATION_OBSERVATION.json" if final else
                                                    "FRONTEND_FINAL_OBSERVATION.json")), "status": "BLOCKED"}
    server = subprocess.Popen(args, cwd=FRONTEND, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                with urlopen("http://127.0.0.1:4173/fixture.html", timeout=1) as response:
                    assert response.status == 200
                break
            except OSError:
                if time.monotonic() >= deadline or server.poll() is not None:
                    raise
                time.sleep(.2)
        spec = importlib.util.spec_from_file_location("fixture_browsing", PRIOR / "run_remaining_accessibility.py")
        prior = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(PRIOR))
        spec.loader.exec_module(prior)
        listing = subprocess.run(command + ["--list"], cwd=FRONTEND, env=env, capture_output=True, timeout=45, check=True)
        expected = set(prior.case_ids(json.loads(listing.stdout)))
        assert expected
        run = subprocess.run(command, cwd=FRONTEND, env=env, capture_output=True, timeout=200)
        cases = prior.case_ids(json.loads(run.stdout))
        report.update({"expectedCases": sorted(expected), "observedCases": [
            {"identity": case, **observed} for case, observed in sorted(cases.items())
        ], "missingCases": sorted(expected - cases.keys()), "exitCode": run.returncode,
                       "status": "PASS" if run.returncode == 0 and expected == cases.keys() else "FAIL"})
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait(timeout=20)
        report["resourcesAfter"] = resources()
        report["previewStopped"] = server.poll() is not None
        dest.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
