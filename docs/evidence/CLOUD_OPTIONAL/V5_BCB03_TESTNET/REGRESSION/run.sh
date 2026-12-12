#!/usr/bin/env bash
O=/home/claude/vc/reg
cd /home/claude/wt-v5/product
export LAB_DIR=/var/tmp/v5reg-a; rm -rf $LAB_DIR; mkdir -p $LAB_DIR
scripts/lab-up.sh fresh --double > $O/labup-a.log 2>&1; echo "lab-a rc=$?" > $O/rc.txt
python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out $LAB_DIR/e2e \
  --registry-control http://127.0.0.1:26061 --tar-profile > $O/e2e-tar-profile.txt 2>&1; echo "e2e tar-profile rc=$?" >> $O/rc.txt
VT_TEST_VAULT_ENCRYPTION=1 PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests > $O/full-enc.txt 2>&1; echo "full-enc rc=$?" >> $O/rc.txt
scripts/lab-up.sh stop >/dev/null 2>&1; scripts/lab-postgres.sh stop >/dev/null 2>&1
export LAB_DIR=/var/tmp/v5reg-b; rm -rf $LAB_DIR; mkdir -p $LAB_DIR
scripts/lab-up.sh fresh --double > $O/labup-b.log 2>&1; echo "lab-b rc=$?" >> $O/rc.txt
PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests > $O/full-plain.txt 2>&1; echo "full-plain rc=$?" >> $O/rc.txt
scripts/lab-up.sh stop >/dev/null 2>&1; scripts/lab-postgres.sh stop >/dev/null 2>&1
echo DONE >> $O/rc.txt
