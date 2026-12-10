#!/usr/bin/env bash
# Chain 4 (after chain 3): WP4 with the double's in-flight maximum kept readable (4624471).
cd "<HOST_HOME>/VERITRACE/.cache/veritrace-vscode-runs" || exit 1
OUTPUT="<HOST_HOME>/AppData/Local/Temp/claude/3e93b425d3de5c63/05a0870e-0497-4060-b2c0-170595ae83c0/tasks/b9bv07r5q.output"
until grep -q "^=== CHAIN3_DONE" "$OUTPUT"; do sleep 15; done
sleep 20
echo "=== chain3 done seen $(date -u +%H:%M:%S)"
H=harness/vscode_run.py
W4=4624471
run() { echo "=== $1 $(date -u +%H:%M:%S)"; py -3.14 -B $H "$@" 2>&1 | tail -6; }
run WP4_FIXED_TARGETED --wp WP4 --commit $W4 --targets tests/test_registry_single_flight.py
run WP4_FIXED_TARGETED_ENCRYPTED --wp WP4 --commit $W4 --targets tests/test_registry_single_flight.py --env VT_TEST_VAULT_ENCRYPTION=1
run WP4_FIXED_FULL_DEFAULT --wp WP4 --commit $W4
run WP4_FIXED_FULL_ENCRYPTED --wp WP4 --commit $W4 --env VT_TEST_VAULT_ENCRYPTION=1
echo "=== CHAIN4_DONE $(date -u +%H:%M:%S)"
