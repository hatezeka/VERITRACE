#!/bin/bash
# usage: e2e_shadow.sh PRODUCT_DIR OUTNAME   (simulated Shadownet: chain 127823, 1 s blocks, 500-block getLogs cap)
set -u
P=$1; OUT=${WORK:?scratch directory}/$2
cd "$P"
unset LAB_DIR; scripts/lab-up.sh stop >/dev/null 2>&1
su -s /bin/bash postgres -c "/usr/lib/postgresql/16/bin/pg_ctl -D /var/tmp/veritrace-lab/pgdata stop -m fast" >/dev/null 2>&1
export LAB_DIR=/var/tmp/vc-shadow-$2-$(date +%s)
mkdir -p ${WORK}/tmp
cp lab/registry_double.py lab/sdouble_vc.py
(cd lab && exec python3 sdouble_vc.py --registry-port 26071 --rpc-port 28571 --chain-id 127823 \
   --block-interval 1 --log-range-cap 500 --premine 1200) > ${WORK}/$2-double.log 2>&1 &
DP=$!
sleep 2
scripts/lab-up.sh fresh --registry http://127.0.0.1:26071 --rpc http://127.0.0.1:28571 --testnet --single-tar \
   > ${WORK}/$2-labup.log 2>&1 || { echo "labup failed"; tail -5 ${WORK}/$2-labup.log; kill $DP; exit 1; }
grep -E "^ *(Network|Upstream)" ${WORK}/$2-labup.log
rm -rf "$OUT"
PYTHONPATH=src timeout 900 python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json \
   --out "$OUT" --tar-profile > ${WORK}/$2.txt 2>&1
echo "e2e exit $?"
scripts/lab-up.sh stop >/dev/null 2>&1
su -s /bin/bash postgres -c "/usr/lib/postgresql/16/bin/pg_ctl -D $LAB_DIR/pgdata stop -m fast" >/dev/null 2>&1
kill $DP 2>/dev/null
