#!/usr/bin/env bash
C=ae97db9c98094c4f6dabc9945940d943d66050f7
T=7f7398a26fe663cdd526a3c17b481db8268e1761
H=/home/claude/f05wt/validation/f05
P=/var/tmp/f05-private/G-v4-ae97db9
rm -rf /var/tmp/f05/lab-g
cd $H
python3 /home/claude/vc/f05_launch.py $H run --repo /home/claude/veritrace --candidate-commit $C --label "v4-ae97db9" \
  --expected-product-tree $T --out runs/G-v4-ae97db9 --private "$P" --lab-dir /var/tmp/f05/lab-g \
  --f04-suite /home/claude/f04-v11/security/f04 > /home/claude/vc/f05-v4.log 2>&1
echo "EXIT $?" >> /home/claude/vc/f05-v4.log
