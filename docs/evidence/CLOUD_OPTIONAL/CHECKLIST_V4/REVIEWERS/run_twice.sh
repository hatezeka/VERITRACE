#!/usr/bin/env bash
OUT=/home/claude/vc/rev/stop-issue/after.txt
W=$(mktemp -d); cd $W; git clone -q /home/claude/veritrace VERITRACE; cd VERITRACE; git checkout -q veritrace-challenge3-submission-v4; cd product
{
echo "# after: corrected REVIEWERS.md section 1 stop sequence, then a second lab in a new LAB_DIR (as section 2.2)"
export LAB_DIR="$(mktemp -d)"; echo "\$ scripts/lab-up.sh fresh --double"; scripts/lab-up.sh fresh --double >/dev/null 2>&1; echo "rc=$?"
echo "\$ python3 scripts/e2e_workflow.py ..."; python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061 2>&1 | grep -E '"steps"|"failures"'
echo "\$ scripts/lab-up.sh stop"; scripts/lab-up.sh stop; echo "rc=$?"
echo "\$ scripts/lab-postgres.sh stop"; scripts/lab-postgres.sh stop; echo "rc=$?"
echo "# postgres clusters running: $(ps aux | grep -c '[p]ostgres -D')"
export LAB_DIR="$(mktemp -d)"; echo "\$ export LAB_DIR=\"\$(mktemp -d)\"; scripts/lab-up.sh fresh --double   # second lab"; scripts/lab-up.sh fresh --double 2>&1 | tail -n 1 | cut -c1-120; echo "rc=${PIPESTATUS[0]}"
scripts/lab-up.sh stop; scripts/lab-postgres.sh stop >/dev/null; echo "# cleaned up; postgres clusters running: $(ps aux | grep -c '[p]ostgres -D')"
} > $OUT 2>&1
