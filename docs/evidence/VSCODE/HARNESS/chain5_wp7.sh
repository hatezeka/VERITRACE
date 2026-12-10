#!/usr/bin/env bash
# WP7 full regression on the merged integration commit given as $1. Sequential; one evidence file per run.
#   bash chain5_wp7.sh <merged-commit>
set -u
M="$1"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -4; }
echo "=== WP7 regression on $M $(date -u +%H:%M:%S)"
sha256sum harness/vscode_run.py harness/run_fixture.py harness/codex_backend_qa.reference.py harness/SOC_REFERENCE_TEST_INTAKE.json
run WP7_BACKEND_DEFAULT --wp WP7 --commit "$M"
run WP7_BACKEND_ENCRYPTED --wp WP7 --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
run WP7_F04_V10_DEFAULT --wp WP7 --commit "$M" --suite f04
run WP7_F04_V10_ENCRYPTED --wp WP7 --commit "$M" --suite f04 --env VT_TEST_VAULT_ENCRYPTION=1
run WP7_F04_V11_DEFAULT --wp WP7 --commit "$M" --suite f04 --f04-commit 3f9c1ce
run WP7_F04_V11_ENCRYPTED --wp WP7 --commit "$M" --suite f04 --f04-commit 3f9c1ce --env VT_TEST_VAULT_ENCRYPTION=1
run WP7_E2E_BUNDLED_DOUBLE --wp WP7 --commit "$M" --suite e2e
run WP7_E2E_EXTERNAL_DOUBLE --wp WP7 --commit "$M" --suite e2e-external
run WP7_REFERENCE_P26_P27_P28 --wp WP7 --commit "$M" --suite reference
echo "=== WP7_FRONTEND $(date -u +%H:%M:%S)"
INT="<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int"
test "$(git -c safe.directory=* -C "$INT" rev-parse HEAD)" = "$(git -c safe.directory=* -C "$INT" rev-parse "$M^{commit}")" \
  || { echo "frontend worktree is not at $M"; exit 1; }
bash frontend_run.sh "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int" WP7 WP7_FRONTEND 2>&1 | grep "exit="
echo "=== WP7_DONE $(date -u +%H:%M:%S)"
