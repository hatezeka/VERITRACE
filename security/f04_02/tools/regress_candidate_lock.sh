#!/usr/bin/env bash
# Reproducible regression of the F04.02 hash-pinned runtime lock CANDIDATE.
# NOT EXECUTED in the F04.02 cloud workspace (package network refused). Run it where PyPI is reachable.
#
# Usage: security/f04_02/tools/regress_candidate_lock.sh <repo-root> <product-tree> <out-dir>
#   <product-tree>  the product directory under test (e.g. an integration checkout with F04-INT-01 applied)
# Requires: python3.13, the isolated lab cluster (product/scripts/lab-postgres.sh init), root for the F04.02
#           runtime suite. Never points at a shared database.
set -euo pipefail
REPO="$(cd "$1" && pwd)"; PRODUCT="$(cd "$2" && pwd)"; OUT="$3"
mkdir -p "$OUT"; umask 077
VENV="$(mktemp -d)/venv"
python3.13 -m venv --without-pip "$VENV"            # isolated: no system site-packages
"$VENV/bin/python" -m ensurepip --upgrade >/dev/null
LOCK="$REPO/security/f04_02/locks/product-runtime.candidate.lock"
TLOCK="$REPO/security/f04_02/locks/product-test.candidate.lock"
sha256sum "$LOCK" "$TLOCK" | tee "$OUT/locks.sha256"
"$VENV/bin/python" -m pip install --no-deps --require-hashes --only-binary :all: -r "$LOCK" 2>&1 | tee "$OUT/install_runtime.txt"
"$VENV/bin/python" -m pip install --no-deps --require-hashes --only-binary :all: -r "$TLOCK" 2>&1 | tee "$OUT/install_test.txt"
"$VENV/bin/python" -m pip check | tee "$OUT/pip_check.txt"
"$VENV/bin/python" -c "import cryptography, ssl; from cryptography.hazmat.backends.openssl import backend as b; print('cryptography', cryptography.__version__, b.openssl_version_text())" | tee "$OUT/openssl_in_wheel.txt"
"$VENV/bin/python" -m pip list --format=json > "$OUT/installed.json"
export LAB_DIR="${LAB_DIR:-/var/tmp/veritrace-lab}"
( cd "$PRODUCT" && PYTHONPATH=src "$VENV/bin/python" -m pytest -q -p no:cacheprovider tests \
    --junitxml="$OUT/product.junit.xml" ) 2>&1 | tee "$OUT/product.txt"
( cd "$REPO/security/f04" && VT_PRODUCT_ROOT="$PRODUCT" "$VENV/bin/python" -m pytest -q -p no:cacheprovider tests \
    --junitxml="$OUT/f04.junit.xml" ) 2>&1 | tee "$OUT/f04.txt"
( cd "$REPO/security/f04_02" && VT_PRODUCT_ROOT="$PRODUCT" "$VENV/bin/python" -m pytest -q -p no:cacheprovider tests \
    --junitxml="$OUT/f0402.junit.xml" ) 2>&1 | tee "$OUT/f0402.txt"
echo "done: compare product/F04/F04.02 counts with docs/security/F04.02/F04.02_REGRESSION_RESULTS.json"
