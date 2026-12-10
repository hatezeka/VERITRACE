#!/usr/bin/env bash
# Chain 3 (after chain 2): harness additions, WP1/WP2 frontend gates, WP4 corrected test, WP2 step-5 test,
# WP5 single-TAR probe, WP3 encrypted profile. Sequential; each run gets its own evidence file.
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
OUTPUT="<HOST_HOME>/AppData/Local/Temp/claude/3e93b425d3de5c63/05a0870e-0497-4060-b2c0-170595ae83c0/tasks/b6p39bvcs.output"
until grep -q "^=== CHAIN2_DONE" "$OUTPUT"; do sleep 15; done
sleep 20
echo "=== chain2 done seen $(date -u +%H:%M:%S)"
SP="<HOST_HOME>/AppData/Local/Temp/claude/s/406159410837/scratchpad"
cp harness/vscode_run.py harness/vscode_run.chain2.py.bak
py -3.14 -B "$SP/harness_reference_suite.py" harness/vscode_run.py || exit 1
py -3.14 -B "$SP/harness_vault_profile.py" harness/vscode_run.py || exit 1
sha256sum harness/vscode_run.chain2.py.bak harness/vscode_run.py harness/SOC_REFERENCE_TEST_INTAKE.json
H=harness/vscode_run.py
B=89182dd264ca0de735746c98a05c89a930bd5db1
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -6; }
echo "=== WP1_FRONTEND_AFTER_CURSOR_FIX $(date -u +%H:%M:%S)"
bash frontend_run.sh "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-integration" WP1 WP1_FRONTEND_AFTER_CURSOR_FIX 2>&1 | grep "exit="
echo "=== WP2_FRONTEND_AFTER $(date -u +%H:%M:%S)"
bash frontend_run.sh "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-wp2" WP2 WP2_FRONTEND_AFTER 2>&1 | grep "exit="
run WP4_CORRECTED_TARGETED --wp WP4 --commit 3ace1dc --targets tests/test_registry_single_flight.py
run WP4_CORRECTED_TARGETED_ENCRYPTED --wp WP4 --commit 3ace1dc --targets tests/test_registry_single_flight.py --env VT_TEST_VAULT_ENCRYPTION=1
run WP2_STEP5_BEFORE_TARGETED --wp WP2 --commit d01e4ab --targets tests/test_vault_hardening.py::test_prb_cl_30_require_encrypted_is_switched_on_only_for_a_store_created_with_the_key
run WP5_SINGLE_TAR_BEFORE_PROBE --wp WP5 --commit fd30289 --targets tests/test_reviewer_registry_setup.py::test_wp5_single_tar_is_recorded_as_an_operator_decision_not_an_observation
run WP2_STEP5_AFTER_DEFAULT --wp WP2 --commit b785961
run WP2_STEP5_AFTER_ENCRYPTED --wp WP2 --commit b785961 --env VT_TEST_VAULT_ENCRYPTION=1
run WP2_E2E_REQUIRE_ENCRYPTED --wp WP2 --commit b785961 --suite e2e
run WP4_CORRECTED_FULL_DEFAULT --wp WP4 --commit 3ace1dc
run WP4_CORRECTED_FULL_ENCRYPTED --wp WP4 --commit 3ace1dc --env VT_TEST_VAULT_ENCRYPTION=1
run WP3_F04_V11_ENCRYPTED --wp WP3 --commit $B --suite f04 --f04-commit 3f9c1ce --env VT_TEST_VAULT_ENCRYPTION=1
run WP3_F04_V10_ENCRYPTED --wp WP3 --commit $B --suite f04 --env VT_TEST_VAULT_ENCRYPTION=1
echo "=== CHAIN3_DONE $(date -u +%H:%M:%S)"
