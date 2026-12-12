#!/usr/bin/env bash
OUT=/home/claude/vc/rev/f04; mkdir -p $OUT
W=$(mktemp -d); git -C /home/claude/veritrace archive veritrace-challenge3-submission-v4 product | tar -x -C $W
cd $W/product; export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double > $OUT/lab-up.txt 2>&1; echo "lab rc=$?" > $OUT/rc.txt
for v in v1.0:/home/claude/f04suite/security/f04 v1.1:/home/claude/f04-v11/security/f04; do
  n=${v%%:*}; d=${v#*:}
  (cd $d && VT_PRODUCT_ROOT=$W/product PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider tests > $OUT/f04-$n.txt 2>&1; echo "$n rc=$?" >> $OUT/rc.txt)
done
scripts/lab-up.sh stop > /dev/null 2>&1
echo DONE >> $OUT/rc.txt
