#!/usr/bin/env bash
OUT=/home/claude/vc/r5suite; mkdir -p $OUT
cd /home/claude/wt-r5/product
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double > $OUT/lab-up.txt 2>&1; echo "lab rc=$?" > $OUT/rc.txt
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider tests > $OUT/pytest.txt 2>&1; echo "pytest rc=$?" >> $OUT/rc.txt
scripts/lab-up.sh stop > /dev/null 2>&1; scripts/lab-postgres.sh stop > /dev/null 2>&1
echo DONE >> $OUT/rc.txt
