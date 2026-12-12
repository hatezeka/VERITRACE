#!/bin/bash
# usage: driver_run.sh OUTNAME [extra driver args]
set -u
OUTNAME=$1; shift
P=${PRODUCT:?product directory}
cd $P
unset LAB_DIR; scripts/lab-up.sh stop >/dev/null 2>&1
export LAB_DIR=${LAB:-/var/tmp/vb-lab2}
scripts/lab-up.sh stop >/dev/null 2>&1
mkdir -p $LAB_DIR $WORK/tmp
cp lab/bcbcti_double.py $WORK.py
cp lab/bcbcti_double.py $WORK/tmp/bcbcti_double.py
(cd $WORK/tmp && exec python3 wdouble_vb.py --port 18091 --reconcile-after ${RECONCILE_AFTER:-120}) > $WORK/wdouble.log 2>&1 &
WD=$!
sleep 1
cat > $LAB_DIR/bcbcti.env <<ENV
VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18091
VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE
VERITRACE_BCBCTI_COLLECTIONS=shared-intel
VERITRACE_BCBCTI_WRITE_ENABLED=true
VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE rehearsal in Cloud (no genuine write)
ENV
scripts/lab-up.sh fresh --double > $WORK/labup-$OUTNAME.log 2>&1 || { echo labup failed; kill $WD; exit 1; }
rm -rf $WORK/$OUTNAME
T0=$(date +%s)
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env timeout 900 python3 scripts/bcbcti_submission_run.py \
  --credentials $LAB_DIR/credentials.json --upstream-collection shared-intel --out $WORK/$OUTNAME "$@" \
  > $WORK/$OUTNAME.stdout 2>&1
echo "driver exit $? elapsed $(( $(date +%s) - T0 ))s"
scripts/lab-up.sh stop >/dev/null 2>&1
kill $WD 2>/dev/null
