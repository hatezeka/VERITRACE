#!/usr/bin/env bash
# IO4 regression on the v4 candidate: merges of cloud/bounded-getlogs 56327a3, cloud/bcbcti-reconcile-wait 9d1f815,
# cloud/video-kit e4a49a8 and cloud/owner-fields 22c2e11 into f06cf3f (commit given as $1).
# Sequential; one evidence file per run; each fixture run starts a fresh PostgreSQL cluster; TEST DOUBLEs only.
#   bash chain8_io4.sh <merged-commit>
set -u
M="$1"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
R=../veritrace-vscode-wp8/tools/io4_rehearsals.py
W=INTEGRATION_OPTIONAL
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -4; }
reh() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $R "$@" 2>&1 | tail -14; }
echo "=== IO4 regression on $M $(date -u +%H:%M:%S)"
sha256sum harness/vscode_run.py harness/run_fixture.py harness/codex_backend_qa.reference.py $R
run IO4_TESTNET_HELPER --wp $W --commit "$M" --suite testnet-helper --targets test_registry_testnet.py
run IO4_BCBCTI_DOUBLE --wp $W --commit "$M" --suite bcbcti
run IO4_E2E_TAR_PROFILE --wp $W --commit "$M" --suite e2e-tar-profile
run IO4_E2E_BUNDLED_DOUBLE --wp $W --commit "$M" --suite e2e
run IO4_BACKEND_DEFAULT --wp $W --commit "$M"
run IO4_BACKEND_ENCRYPTED --wp $W --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
reh IO4_REHEARSAL_CAPPED_SHADOWNET --commit "$M" --suite capped-shadownet
reh IO4_REHEARSAL_BCBCTI_DELAYED --commit "$M" --suite bcbcti-delayed
echo "=== IO4_FRONTEND $(date -u +%H:%M:%S)"
INT="<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int"
test "$(git -c safe.directory=* -C "$INT" rev-parse HEAD)" = "$(git -c safe.directory=* -C "$INT" rev-parse "$M^{commit}")" \
  || { echo "frontend worktree is not at $M"; exit 1; }
bash frontend_run.sh "$INT" $W IO4_FRONTEND 2>&1 | grep "exit="
echo "=== IO4_DONE $(date -u +%H:%M:%S)"
