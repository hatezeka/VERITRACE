#!/usr/bin/env bash
# Chain 2: WP3 F04 v1.1, WP4 single-flight, WP5 reviewer bring-up. Sequential; each run gets its own evidence file.
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
H=harness/vscode_run.py
B=89182dd264ca0de735746c98a05c89a930bd5db1
F11=3f9c1ce
W4=685a046
W5T=0124d36
W5=fe87a2e
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -12; }
# WP0 frontend baseline on the base commit itself (the first frontend run used the WP1 worktree, whose backend
# sources differ; the frontend digest guard reads backend sources).
echo "=== WP0_FRONTEND_BASE $(date -u +%H:%M:%S)"
bash frontend_run.sh "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-int" WP0 WP0_FRONTEND_BASE 2>&1 | tail -40
run WP3_F04_V11_ON_BASE --wp WP3 --commit $B --suite f04 --f04-commit $F11
run WP2_E2E_BUNDLED_DOUBLE --wp WP2 --commit 8c940c7 --suite e2e
run WP4_BEFORE_TARGETED --wp WP4 --commit $W4 --targets tests/test_registry_single_flight.py
run WP4_TARGETED_ENCRYPTED --wp WP4 --commit $W4 --targets tests/test_registry_single_flight.py --env VT_TEST_VAULT_ENCRYPTION=1
run WP5_BEFORE_TARGETED --wp WP5 --commit $W5T --targets tests/test_reviewer_registry_setup.py
run WP5_AFTER_TARGETED --wp WP5 --commit $W5 --targets tests/test_reviewer_registry_setup.py
run WP5_E2E_EXTERNAL_DOUBLE --wp WP5 --commit $W5 --suite e2e-external
run WP5_E2E_BUNDLED_DOUBLE --wp WP5 --commit $W5 --suite e2e
run WP4_FULL_DEFAULT --wp WP4 --commit $W4
run WP4_FULL_ENCRYPTED --wp WP4 --commit $W4 --env VT_TEST_VAULT_ENCRYPTION=1
run WP5_AFTER_DEFAULT --wp WP5 --commit $W5
run WP5_AFTER_ENCRYPTED --wp WP5 --commit $W5 --env VT_TEST_VAULT_ENCRYPTION=1
echo "=== CHAIN2_DONE $(date -u +%H:%M:%S)"
