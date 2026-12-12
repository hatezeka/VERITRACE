#!/usr/bin/env bash
# Follow REVIEWERS.md section 1 literally on a fresh clone of the v4 tag.
set -u
OUT=/home/claude/vc/rev/after
mkdir -p $OUT
W=$(mktemp -d)
cd $W
{
echo "\$ git clone <repo> VERITRACE && cd VERITRACE && git checkout veritrace-challenge3-submission-v4"
git clone -q /home/claude/veritrace VERITRACE && cd VERITRACE && git checkout -q veritrace-challenge3-submission-v4
echo "HEAD $(git rev-parse HEAD)  product tree $(git rev-parse HEAD:product)"
echo "# pip step: PyPI is not reachable from this workspace; the interpreter's preinstalled packages were used (see README)"
echo "\$ python3 --version: $(python3 --version)"
cd product
export LAB_DIR="$(mktemp -d)"
echo "\$ scripts/lab-up.sh fresh --double"
scripts/lab-up.sh fresh --double 2>&1 | tail -8; echo "rc=${PIPESTATUS[0]}"
echo "\$ python3 scripts/e2e_workflow.py ... --registry-control http://127.0.0.1:26061"
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061 > $OUT/e2e.txt 2>&1; echo "rc=$?"; tail -3 $OUT/e2e.txt
echo "\$ PYTHONPATH=src python3 -m pytest -q tests"
PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests > $OUT/pytest.txt 2>&1; echo "rc=$?"; tail -2 $OUT/pytest.txt
echo "\$ scripts/lab-up.sh stop"
scripts/lab-up.sh stop 2>&1 | tail -2; echo "rc=${PIPESTATUS[0]}"
echo "\$ cd .. && ls product >/dev/null  (section 2.2 starts with cd product)"
cd .. && ls -d product
} > $OUT/transcript.txt 2>&1
echo DONE >> $OUT/transcript.txt
