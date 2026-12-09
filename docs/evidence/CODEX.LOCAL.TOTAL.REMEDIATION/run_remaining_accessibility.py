"""Replay the previously unexecuted accessibility cases against the qualified fixture build."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.request import urlopen

from run_fixture import CHECKOUT, EVIDENCE, check_floor, resources


def case_ids(report):
    def visit(suite):
        for spec in suite.get("specs", []):
            for test in spec["tests"]:
                yield (test["projectName"], spec["file"], spec["title"]), {
                    "status": test["status"], "attempts": [attempt["status"] for attempt in test["results"]],
                }
        for child in suite.get("suites", []):
            yield from visit(child)

    return dict(visit(report))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--followup", action="store_true")
    args = parser.parse_args()
    before = resources()
    check_floor(before, 320 << 20)
    if before["availablePhysicalBytes"] < 8 << 30:
        raise SystemExit("Available memory cannot cover the browser workload and the host floor.")
    prior = CHECKOUT.parents[1] / "docs/evidence/CODEX.LOCAL.PHASE.VALIDATION.01"
    managed = prior / "FRONTEND_ACCESSIBILITY_MANAGED.json"
    previous = json.loads(managed.read_text(encoding="utf-8"))
    old_tests = CHECKOUT.parents[1] / ".cache/veritrace-phase-validation01/f03-repository/product/frontend/e2e"
    frontend = CHECKOUT / "product/frontend"
    qualification = json.loads((EVIDENCE / "FRONTEND_QUALIFICATION.json").read_text(encoding="utf-8"))
    assert qualification["gates"]["productionBuild"]["status"] == "PASS"
    assert all(sha256((CHECKOUT / path).read_bytes()).hexdigest() == digest
               for path, digest in qualification["frontendFileDigests"].items())
    assert (frontend / "dist/fixture.html").is_file()
    expected = {(r["project"], c["file"], c["title"]) for c in previous["cases"] for r in c["results"]
                if r["status"] == "skipped" and not r["actual"]}
    scoped_out = {(r["project"], c["file"], c["title"]) for c in previous["cases"] for r in c["results"]
                  if r["status"] == "skipped" and r["actual"] == ["skipped"]}
    assert len(expected) == 93 and len(scoped_out) == 8
    evidence_input = EVIDENCE / "FRONTEND_ACCESSIBILITY_REMAINING.json"
    output = evidence_input
    if args.followup:
        observations = json.loads(evidence_input.read_text(encoding="utf-8"))
        historical_skips = expected | scoped_out
        checked = {tuple(case["identity"]) for case in observations["cases"] if case["status"] == "expected"}
        source_scoped = {
            (project, file, title) for project, file, title in historical_skips
            if project != "desktop" and file in ("a03-a11y.spec.ts", "a04-a11y.spec.ts")
            and (title.startswith(("A03 keyboard:", "A04 keyboard:")) or "dialog" in title)
        }
        assert len(source_scoped) == 8 and len(checked) == 89
        expected = historical_skips - checked - source_scoped
        scoped_out = source_scoped
        assert len(expected) == 4
        output = EVIDENCE / "FRONTEND_ACCESSIBILITY_FOLLOWUP.json"
    identity = {}
    for file in {case[1] for case in expected}:
        data = (frontend / "e2e" / file).read_bytes()
        assert data == (old_tests / file).read_bytes(), file
        identity[file] = sha256(data).hexdigest()
    if output.exists():
        raise SystemExit("The remaining-case observation already exists.")
    chrome = Path("C:/Program Files/Google/Chrome/Application/chrome.exe")
    assert chrome.is_file()
    for port in (4173, 48781):
        with socket.socket() as connection:
            assert connection.connect_ex(("127.0.0.1", port)) != 0, port
    temporary = frontend / "test-results"
    temporary.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="remaining-accessibility-", dir=temporary))
    config = stage / "playwright.config.ts"
    config.write_text(
        "import base from '../../playwright.config';\n"
        f"export default {{...base, testDir: {json.dumps((frontend / 'e2e').as_posix())}, "
        f"outputDir: {json.dumps((stage / 'cases').as_posix())}, webServer: undefined, "
        f"use: {{...base.use, launchOptions: {{executablePath: {json.dumps(chrome.as_posix())}}}}}}};\n",
        encoding="utf-8",
    )
    test_list = stage / "cases.txt"
    test_list.write_text("".join(f"[{project}] › {file} › {title}\n" for project, file, title in sorted(expected)),
                         encoding="utf-8")
    node = shutil.which("node.exe")
    assert node
    command = [node, "node_modules/@playwright/test/cli.js", "test", "--config", str(config),
               "--test-list", str(test_list), "--workers", "3", "--global-timeout", "240000", "--reporter", "json"]
    report = {
        "scope": "Controlled fixture browser replay. The previously passed 217 cases retain their prior identity.",
        "historicalSourceSha256": sha256(managed.read_bytes()).hexdigest(),
        "historicalPassed": 217,
        "historicalUnexecuted": 101,
        "publishedProjectScopeSkips": sorted(scoped_out),
        "currentTestSourceDigests": identity,
        "expectedCaseIds": sorted(expected),
        "testListSha256": sha256(test_list.read_bytes()).hexdigest(),
        "fixtureDistSha256": sha256((frontend / "dist/fixture.html").read_bytes()).hexdigest(),
        "builtSourceQualificationSha256": sha256((EVIDENCE / "FRONTEND_QUALIFICATION.json").read_bytes()).hexdigest(),
        "startedUtc": datetime.now(timezone.utc).isoformat(),
        "resources": {"before": before},
        "status": "BLOCKED",
    }
    if args.followup:
        report["precedingReplaySha256"] = sha256(evidence_input.read_bytes()).hexdigest()
    process = None
    try:
        collected = subprocess.run(command + ["--list"], cwd=frontend, capture_output=True, timeout=50, check=True)
        assert case_ids(json.loads(collected.stdout)).keys() == expected
        process = subprocess.Popen([node, "tools/preview-server.mjs", "--port", "4173", "--root", "fixture",
                                    "--dist", "dist", "--api", "http://127.0.0.1:48781"],
                                   cwd=frontend, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        until = time.monotonic() + 10
        while True:
            try:
                with urlopen("http://127.0.0.1:4173/fixture.html", timeout=1) as response:
                    assert response.status == 200
                break
            except OSError:
                if time.monotonic() > until or process.poll() is not None:
                    raise
                time.sleep(0.2)
        result = subprocess.run(command, cwd=frontend, capture_output=True, timeout=260)
        report["exitCode"] = result.returncode
        observed = case_ids(json.loads(result.stdout))
        report["cases"] = [{"identity": key, **observed[key]} for key in sorted(observed)]
        report["unexecutedCaseIds"] = sorted(expected - observed.keys())
        report["unexpectedCaseIds"] = sorted(observed.keys() - expected)
        report["passed"] = sum(case["status"] == "expected" and case["attempts"] == ["passed"]
                               for case in observed.values())
        report["status"] = ("PASS" if result.returncode == 0 and observed.keys() == expected
                            and report["passed"] == len(expected) else "FAIL")
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        report["blocker"] = str(error)
    finally:
        if process is not None:
            process.terminate()
            process.communicate(timeout=10)
            report["previewStopped"] = process.poll() is not None
        report["resources"]["after"] = resources()
        report["completedUtc"] = datetime.now(timezone.utc).isoformat()
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({k: report.get(k) for k in ("status", "exitCode", "passed", "blocker")}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
