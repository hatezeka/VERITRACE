#!/usr/bin/env bash
# Full v6 check on a fresh laboratory: e2e (42 and 46 steps), backend suite, the HTTP AI flow, then stop.
OUT=/home/claude/vc/v6/suite; mkdir -p $OUT
export LAB_DIR=/var/tmp/v6lab-$(date +%H%M%S)
cd /home/claude/wt-v6/product
scripts/lab-up.sh stop >/dev/null 2>&1
scripts/lab-up.sh fresh --double > $OUT/lab-up.txt 2>&1; echo "lab rc=$?" > $OUT/rc.txt
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061 > $OUT/e2e.txt 2>&1; echo "e2e rc=$?" >> $OUT/rc.txt
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace ai register-synthetic-model --tenant lab-alpha \
  --submitted-by analyst --model-id b01-synthetic --version 1 > $OUT/model.json 2>&1; echo "model rc=$?" >> $OUT/rc.txt
python3 scripts/ai_lab_flow.py "$LAB_DIR/credentials.json" b01-synthetic 1 > $OUT/flow.txt 2>&1; echo "flow rc=$?" >> $OUT/rc.txt
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider tests > $OUT/pytest.txt 2>&1; echo "pytest rc=$?" >> $OUT/rc.txt
scripts/lab-up.sh fresh --double > $OUT/lab-up-2.txt 2>&1
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e-tp" --registry-control http://127.0.0.1:26061 --tar-profile > $OUT/e2e-tar-profile.txt 2>&1; echo "e2e-tp rc=$?" >> $OUT/rc.txt
scripts/lab-up.sh stop > /dev/null 2>&1; scripts/lab-postgres.sh stop > /dev/null 2>&1
echo DONE >> $OUT/rc.txt
