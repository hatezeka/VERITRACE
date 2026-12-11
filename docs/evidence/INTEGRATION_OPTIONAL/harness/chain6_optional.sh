#!/usr/bin/env bash
# INTEGRATION_OPTIONAL regression on the local merge of cloud/optional-completion (commit given as $1).
# Sequential; one evidence file per run; TEST DOUBLEs only, no genuine or external operation.
#   bash chain6_optional.sh <merged-commit> [label-prefix, default IO]
set -u
M="$1"; P="${2:-IO}"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
W=INTEGRATION_OPTIONAL
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -4; }
echo "=== $W regression on $M $(date -u +%H:%M:%S)"
sha256sum harness/vscode_run.py harness/run_fixture.py harness/codex_backend_qa.reference.py
run ${P}_TESTNET_HELPER --wp $W --commit "$M" --suite testnet-helper --targets test_registry_testnet.py
run ${P}_BCBCTI_DOUBLE --wp $W --commit "$M" --suite bcbcti
run ${P}_E2E_TAR_PROFILE --wp $W --commit "$M" --suite e2e-tar-profile
run ${P}_E2E_BUNDLED_DOUBLE --wp $W --commit "$M" --suite e2e
run ${P}_BACKEND_DEFAULT --wp $W --commit "$M"
run ${P}_BACKEND_ENCRYPTED --wp $W --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
run ${P}_F04_V10_DEFAULT --wp $W --commit "$M" --suite f04
run ${P}_F04_V10_ENCRYPTED --wp $W --commit "$M" --suite f04 --env VT_TEST_VAULT_ENCRYPTION=1
run ${P}_F04_V11_DEFAULT --wp $W --commit "$M" --suite f04 --f04-commit 3f9c1ce
run ${P}_F04_V11_ENCRYPTED --wp $W --commit "$M" --suite f04 --f04-commit 3f9c1ce --env VT_TEST_VAULT_ENCRYPTION=1
echo "=== ${P}_FRONTEND $(date -u +%H:%M:%S)"
INT="<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int"
test "$(git -c safe.directory=* -C "$INT" rev-parse HEAD)" = "$(git -c safe.directory=* -C "$INT" rev-parse "$M^{commit}")" \
  || { echo "frontend worktree is not at $M"; exit 1; }
bash frontend_run.sh "$INT" $W ${P}_FRONTEND 2>&1 | grep "exit="
echo "=== ${P}_DONE $(date -u +%H:%M:%S)"
