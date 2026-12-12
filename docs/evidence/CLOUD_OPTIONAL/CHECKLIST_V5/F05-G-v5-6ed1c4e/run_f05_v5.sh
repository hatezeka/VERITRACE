#!/usr/bin/env bash
C=6ed1c4e1411846271fe24874f62095b020c2d3a1
T=c7abf8c3a03fa63374d283c0a229e90ad6d77201
H=/home/claude/f05wt/validation/f05
P=/var/tmp/f05-private/G-v5-6ed1c4e
rm -rf /var/tmp/f05/lab-h
cd $H
python3 /home/claude/vc/f05_launch.py $H run --repo /home/claude/veritrace --candidate-commit $C --label "v5-6ed1c4e" \
  --expected-product-tree $T --out runs/G-v5-6ed1c4e --private "$P" --lab-dir /var/tmp/f05/lab-h \
  --f04-suite /home/claude/f04-v11/security/f04 > /home/claude/vc/f05-v5.log 2>&1
echo "EXIT $?" >> /home/claude/vc/f05-v5.log
