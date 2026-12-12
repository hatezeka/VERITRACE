#!/usr/bin/env bash
# One-command reviewer path (REVIEWERS.md section 1): install the locked dependencies, start a fresh isolated
# laboratory with the labelled Registry TEST DOUBLE, run the 42-step workflow, print a summary and stop everything.
#
#   sudo product/scripts/reviewer-quickstart.sh [--with-tests] [--no-install]
#
#   --with-tests   also run the product regression suite against the laboratory (about 5 minutes)
#   --no-install   use the current python3 and its packages instead of product/.venv (no PyPI access needed)
#
# Requirements: Linux x86-64, root, PostgreSQL 16 server binaries in /usr/lib/postgresql/16/bin, CPython 3.12 with
# venv, and PyPI access once (hash-checked, wheels only). Everything runs on 127.0.0.1 with synthetic data; nothing
# is sent to any genuine Registry, BCBCTI or chain. Every commitment is labelled SIMULATED_COMMITMENT_TEST_DOUBLE.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
WITH_TESTS=0; INSTALL=1
for a in "$@"; do
  case "$a" in
    --with-tests) WITH_TESTS=1 ;;
    --no-install) INSTALL=0 ;;
    *) echo "usage: $0 [--with-tests] [--no-install]" >&2; exit 64 ;;
  esac
done

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nREVIEWER QUICKSTART: FAILED - %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run as root (the lab switches to the postgres user)"
[ -x /usr/lib/postgresql/16/bin/postgres ] || fail "PostgreSQL 16 not found in /usr/lib/postgresql/16/bin"
cd "$HERE"

if [ "$INSTALL" = 1 ]; then
  PY="$(command -v python3.12 || true)"
  [ -n "$PY" ] || fail "python3.12 not found (or pass --no-install to use the current python3)"
  if [ ! -x .venv/bin/python ]; then
    say "Creating product/.venv with $($PY --version)"
    "$PY" -m venv .venv
  fi
  # shellcheck disable=SC1091
  . .venv/bin/activate
  say "Installing the hash-locked dependencies (wheels only)"
  python -m pip install -q --require-hashes --only-binary :all: -r requirements.lock -r requirements-test.lock
fi
say "Python: $(python3 --version)"

LAB_DIR="$(mktemp -d)"; export LAB_DIR
cleanup() {
  scripts/lab-up.sh stop >/dev/null 2>&1 || true
  scripts/lab-postgres.sh stop >/dev/null 2>&1 || true
}
trap cleanup EXIT

say "Starting the isolated laboratory with the labelled Registry TEST DOUBLE (LAB_DIR=$LAB_DIR)"
scripts/lab-up.sh fresh --double > "$LAB_DIR/lab-up.log" 2>&1 || { tail -n 20 "$LAB_DIR/lab-up.log"; fail "lab-up"; }

say "Running the 42-step workflow (includes tamper -> FAILED and chain unavailable -> INCONCLUSIVE)"
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061 > "$LAB_DIR/e2e.txt" 2>&1 || true
STEPS="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["steps"], d["failures"])' \
  "$LAB_DIR/e2e/summary.json" 2>/dev/null || echo "? ?")"
read -r N F <<< "$STEPS"

TESTS="not run (add --with-tests)"
if [ "$WITH_TESTS" = 1 ]; then
  say "Running the product regression suite against the laboratory"
  PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests > "$LAB_DIR/pytest.txt" 2>&1 || true
  TESTS="$(tail -n 1 "$LAB_DIR/pytest.txt")"
fi

say "Verifier outputs of the workflow"
for f in verify_original_simulated verify_tampered_evidence verify_rpc_unavailable; do
  [ -f "$LAB_DIR/e2e/$f.json" ] && python3 - "$LAB_DIR/e2e/$f.json" "$f" <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1]))
print("  %-28s disposition=%s exit_code=%s" % (sys.argv[2], d.get("disposition"), d.get("exit_code")))
PY
done
echo "  (VERIFIED_SIMULATED: every check passed against the TEST DOUBLE; one changed byte gives FAILED;"
echo "   an unreachable chain gives INCONCLUSIVE)"

cat <<EOF

REVIEWER QUICKSTART SUMMARY
  workflow steps:   ${N}   failures: ${F}   (expected 42 and 0)
  regression suite: ${TESTS}
  upstream:         labelled Registry TEST DOUBLE (genuine_compellio: false), synthetic data, 127.0.0.1 only
  outputs:          $LAB_DIR/e2e (package, manifest, verifier reports)
EOF
[ "$N" = 42 ] && [ "$F" = 0 ] || fail "the workflow did not pass 42/0 (see $LAB_DIR/e2e.txt)"
echo "REVIEWER QUICKSTART: PASSED"
