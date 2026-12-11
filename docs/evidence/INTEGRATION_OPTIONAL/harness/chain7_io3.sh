#!/usr/bin/env bash
# IO3 regression on the merge of cloud/optional-completion a095912 and cloud/video-kit 3da9309 (commit given as $1).
#   bash chain7_io3.sh <merged-commit>
set -u
M="$1"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
W=INTEGRATION_OPTIONAL
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -4; }
echo "=== IO3 regression on $M $(date -u +%H:%M:%S)"
sha256sum harness/vscode_run.py harness/run_fixture.py harness/codex_backend_qa.reference.py
run IO3_BACKEND_DEFAULT --wp $W --commit "$M"
run IO3_BACKEND_ENCRYPTED --wp $W --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
run IO3_E2E_BUNDLED_DOUBLE --wp $W --commit "$M" --suite e2e
echo "=== IO3_DONE $(date -u +%H:%M:%S)"
