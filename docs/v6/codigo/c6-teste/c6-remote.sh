#!/bin/bash
# teste do preflight v6 na cópia isolada /root/v6-c6/repo (não toca /root/testbed-d2wifi)
R=${C6_DIR:-/root/v6-c6}; cd $R/repo || exit 1
export PYTHONPYCACHEPREFIX=$R/pyc TMPDIR=$R
for c in "$@"; do
  PREFLIGHT_BASE=${C6_BASE:-/root/runs/v6} timeout 200 bash d2-emulation/wifi/preflight.sh d2-emulation/wifi/scenarios/v6/$c.env > $R/pf-$c.out 2>&1
  echo "rc=$?" >> $R/pf-$c.out
  sed 's/\x1b\[[0-9;]*m//g' $R/pf-$c.out | sed -n '1,2p;/^-- imagens/,/^-- campanha/p;/^-- v6/,$p' | grep -v '^    [0-9a-f]\{12\}  '
done
