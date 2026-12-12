#!/usr/bin/env bash
# IO5 backend reruns after the harness input fix (vscode_run.py stages docs/evidence/P04.02/RESULTS.json and
# SYNTHETIC_FIXTURES.json, read by the v5 test test_bcb03_wrapper_check_on_the_recorded_genuine_bcbcti_tar).
# The first runs (IO5_BACKEND_DEFAULT / _ENCRYPTED, 742/1, FileNotFoundError) are kept unchanged.
set -u
M="$1"
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
W=INTEGRATION_V5
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -12; }
sha256sum harness/vscode_run.py harness/vscode_run.io4.py.bak
run IO5_BACKEND_DEFAULT_R2 --wp $W --commit "$M"
run IO5_BACKEND_ENCRYPTED_R2 --wp $W --commit "$M" --env VT_TEST_VAULT_ENCRYPTION=1
echo "=== IO5B_DONE $(date -u +%H:%M:%S)"
