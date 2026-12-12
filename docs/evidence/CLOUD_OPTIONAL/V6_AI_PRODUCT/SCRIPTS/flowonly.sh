#!/usr/bin/env bash
export LAB_DIR=/var/tmp/v6f-$(date +%H%M%S)
cd /home/claude/wt-v6/product
scripts/lab-up.sh fresh --double > /home/claude/vc/v6/suite/lab-up-flow.txt 2>&1 || exit 1
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace ai register-synthetic-model --tenant lab-alpha \
  --submitted-by analyst --model-id b01-synthetic --version 1 > /home/claude/vc/v6/suite/model.json 2>&1
python3 scripts/ai_lab_flow.py "$LAB_DIR/credentials.json" b01-synthetic 1 > /home/claude/vc/v6/suite/flow.txt 2>&1; echo "flow rc=$?"
scripts/lab-up.sh stop >/dev/null 2>&1; scripts/lab-postgres.sh stop >/dev/null 2>&1
