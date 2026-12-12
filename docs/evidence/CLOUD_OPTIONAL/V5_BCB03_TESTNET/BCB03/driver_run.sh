#!/usr/bin/env bash
# usage: PRODUCT=<product dir> driver_run.sh OUTNAME
# BCBCTI TEST DOUBLE (from the v5 tree, --registry = the lab's Registry TEST DOUBLE, 5 s reconciliation cycle),
# a fresh TEST DOUBLE lab from $PRODUCT, then the CAP-17-01 driver. No genuine write anywhere.
set -u
OUT=/home/claude/vc/bcb03/$1
DOUBLE=/home/claude/wt-v5/product/lab/bcbcti_double.py
cd "$PRODUCT"
export LAB_DIR=/var/tmp/bcb03-lab
rm -rf $LAB_DIR $OUT; mkdir -p $LAB_DIR
python3 $DOUBLE --port 18091 --reconcile-after 5 --registry http://127.0.0.1:26061 > $OUT.double.log 2>&1 &
WD=$!
sleep 1
cat > $LAB_DIR/bcbcti.env <<ENV
VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18091
VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE
VERITRACE_BCBCTI_COLLECTIONS=shared-intel
VERITRACE_BCBCTI_WRITE_ENABLED=true
VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE rehearsal in Cloud (no genuine write)
ENV
scripts/lab-up.sh fresh --double > $OUT.labup.log 2>&1 || { echo "labup failed"; kill $WD; exit 1; }
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env timeout 900 python3 scripts/bcbcti_submission_run.py \
  --credentials $LAB_DIR/credentials.json --upstream-collection shared-intel --out $OUT --track-timeout 60 \
  > $OUT.stdout 2>&1
echo "driver exit $?" >> $OUT.stdout
scripts/lab-up.sh stop >/dev/null 2>&1
scripts/lab-postgres.sh stop >/dev/null 2>&1
kill $WD 2>/dev/null
