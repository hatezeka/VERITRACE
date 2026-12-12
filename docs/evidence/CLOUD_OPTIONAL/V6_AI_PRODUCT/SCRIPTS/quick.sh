#!/usr/bin/env bash
export LAB_DIR=/var/tmp/v6q-$(date +%H%M%S)
cd /home/claude/wt-v6/product
scripts/lab-up.sh fresh --double > /home/claude/vc/v6/quick-lab.txt 2>&1 || { echo LABFAIL; exit 1; }
PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider "$@" > /home/claude/vc/v6/quick.txt 2>&1; echo "rc=$?"
scripts/lab-up.sh stop >/dev/null 2>&1; scripts/lab-postgres.sh stop >/dev/null 2>&1
