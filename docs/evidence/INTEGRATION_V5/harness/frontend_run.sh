#!/usr/bin/env bash
# Frontend gates on the Windows host for one worktree: ESLint (tracked files, Codex's pinned external config, used
# read-only), build, Vitest, Playwright incidents and standard configurations with host Chrome (fresh profiles).
#   bash frontend_run.sh <worktree> <WP> <label>
set -u
WT="$1"; WP="$2"; LABEL="$3"
RUNS="<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs"
LINT_WS="<HOST_HOME>/VERITRACE/.cache/veritrace-total-remediation/.cache/frontend-lint-gejouwb4"
OUT="$RUNS/evidence/$WP/$LABEL"
[ -e "$OUT" ] && { echo "refusing: $OUT exists"; exit 64; }
mkdir -p "$OUT"
export F03_CHROME="C:/Program Files/Google/Chrome/Application/chrome.exe"
cd "$WT/product/frontend" || exit 1
{
  echo "commit=$(git -c safe.directory=* rev-parse HEAD)"
  echo "frontendTree=$(git -c safe.directory=* rev-parse HEAD:product/frontend)"
  echo "node=$(node --version) npm=$(npm --version)"
  echo "chrome=$("$F03_CHROME" --version 2>/dev/null || echo unknown)"
  echo "eslintConfigSha256=$(sha256sum "$LINT_WS/eslint.config.mjs" | cut -d' ' -f1)"
  echo "eslintVersion=$(node "$LINT_WS/node_modules/eslint/bin/eslint.js" --version)"
  echo "lockSha256=$(sha256sum package-lock.json | cut -d' ' -f1)"
  echo "started=$(date -u +%FT%TZ)"
} > "$OUT/environment.txt"
step() { local name="$1"; shift; local t0=$(date +%s); "$@"; local rc=$?; echo "$name exit=$rc seconds=$(( $(date +%s) - t0 ))" | tee -a "$OUT/steps.txt"; }
git -c safe.directory=* ls-files | grep -E '\.(js|mjs|ts|tsx)$' > "$OUT/eslint-files.txt"
step eslint bash -c "node '$LINT_WS/node_modules/eslint/bin/eslint.js' -c '$LINT_WS/eslint.config.mjs' --format json \$(cat '$OUT/eslint-files.txt') > '$OUT/eslint.json' 2> '$OUT/eslint.stderr.txt'"
step build bash -c "npm run build > '$OUT/build.log' 2>&1"
step vitest bash -c "npx vitest run --maxWorkers=2 --reporter=json --outputFile='$OUT/vitest.json' > '$OUT/vitest.log' 2>&1"
step playwright_incidents bash -c "npx playwright test -c playwright.incidents.config.ts --reporter=json > '$OUT/playwright-incidents.json' 2> '$OUT/playwright-incidents.stderr.txt'"
step playwright_standard bash -c "npx playwright test --reporter=json > '$OUT/playwright-standard.json' 2> '$OUT/playwright-standard.stderr.txt'"
echo "completed=$(date -u +%FT%TZ)" >> "$OUT/environment.txt"
py -3.14 - "$OUT" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
s = {}
try:
    e = json.loads((out / "eslint.json").read_text(encoding="utf-8"))
    s["eslint"] = {"files": len(e), "errors": sum(f["errorCount"] for f in e), "warnings": sum(f["warningCount"] for f in e)}
except Exception as x:
    s["eslint"] = {"error": str(x)[:200]}
try:
    v = json.loads((out / "vitest.json").read_text(encoding="utf-8"))
    s["vitest"] = {k: v.get(k) for k in ("numTotalTests", "numPassedTests", "numFailedTests", "numPendingTests", "numTodoTests", "success")}
except Exception as x:
    s["vitest"] = {"error": str(x)[:200]}
for name in ("incidents", "standard"):
    try:
        p = json.loads((out / f"playwright-{name}.json").read_text(encoding="utf-8"))
        st = p.get("stats", {})
        statuses = {}
        def walk(suite):
            for spec in suite.get("specs", []):
                for t in spec.get("tests", []):
                    r = t.get("status")
                    statuses[r] = statuses.get(r, 0) + 1
            for sub in suite.get("suites", []):
                walk(sub)
        for su in p.get("suites", []):
            walk(su)
        s["playwright_" + name] = {"stats": st, "testStatuses": statuses, "errors": [str(e)[:200] for e in p.get("errors", [])][:5]}
    except Exception as x:
        s["playwright_" + name] = {"error": str(x)[:200]}
s["steps"] = (out / "steps.txt").read_text().splitlines()
(out / "frontend-summary.json").write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8", newline="\n")
print(json.dumps(s, indent=1))
PY
