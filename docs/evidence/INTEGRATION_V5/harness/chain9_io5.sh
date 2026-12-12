#!/usr/bin/env bash
# IO5 regression on the v5 candidate (VSCODE_V5_PROMPT step 2): origin/cloud/v5-bcb03-testnet 9773233, a
# fast-forward of integration 80a6450 through e6ab267 (commit given as $1).
# Sequential; one evidence file per run; each fixture run starts a fresh PostgreSQL cluster on tmpfs (so the role
# vt_ml_qualification_worker left by one backend run cannot reach the next); TEST DOUBLEs only.
#   bash chain9_io5.sh <merged-commit>
set -u
M="$1"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
R=../veritrace-vscode-wp8/tools/io5_runs.py
W=INTEGRATION_V5
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -4; }
reh() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $R "$@" 2>&1 | tail -14; }
echo "=== IO5 regression on $M $(date -u +%H:%M:%S)"
sha256sum harness/vscode_run.py harness/run_fixture.py harness/codex_backend_qa.reference.py $R
run IO5_INFRA_TESTNET --wp $W --commit "$M" --suite testnet-helper --targets "test_receipt_relay.py test_registry_testnet.py"
reh IO5_BCBCTI_M12 --commit "$M" --suite bcbcti-m12
run IO5_E2E_TAR_PROFILE --wp $W --commit "$M" --suite e2e-tar-profile
run IO5_E2E_BUNDLED_DOUBLE --wp $W --commit "$M" --suite e2e
run IO5_BACKEND_DEFAULT --wp $W --commit "$M"
run IO5_BACKEND_ENCRYPTED --wp $W --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
reh IO5_REHEARSAL_CAPPED_SHADOWNET --commit "$M" --suite capped-shadownet
reh IO5_BCBCTI_M12_DELAYED --commit "$M" --suite bcbcti-m12-delayed
echo "=== IO5_FRONTEND $(date -u +%H:%M:%S)"
INT="<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int"
test "$(git -c safe.directory=* -C "$INT" rev-parse HEAD)" = "$(git -c safe.directory=* -C "$INT" rev-parse "$M^{commit}")" \
  || { echo "frontend worktree is not at $M"; exit 1; }
bash frontend_run.sh "$INT" $W IO5_FRONTEND 2>&1 | grep "exit="
echo "=== IO5_DONE $(date -u +%H:%M:%S)"
