#!/bin/bash
# accept_piloto.sh <proto> <fatia> <stall.jsonl>: o accept_slice.sh v6 numa fatia-piloto. A campanha do piloto não tem
# t0_real/t_end_real (modo PILOT, sem tempo virtual); grava como intervalo da fatia o 1º início e o último fim dos
# rótulos (UTC) numa cópia da campanha e roda o accept_slice.sh com ACCEPT_STALL/ACCEPT_SILENCE/WMD_NL_RCVBUF.
set -u
P=$1; R=$2; ST=$3; W=/root/testbed-d2wifi/d2-emulation/wifi
C=$R/capture/$P.campaign.yaml
[ -f $C.piloto-orig ] || cp $C $C.piloto-orig
python3 - $R/labels/labels-$P-emu.csv $C.piloto-orig $C <<'PY'
import csv, sys
L = list(csv.DictReader(open(sys.argv[1])))
a = min(r["inicio"] for r in L).replace("T", " "); b = max(r["fim"] for r in L).replace("T", " ")
s = open(sys.argv[2]).read().rstrip("\n") + "\nt0_real: '%s'\nt_end_real: '%s'\ntz_real_h: 0\n" % (a, b)
open(sys.argv[3], "w").write(s)
PY
ACCEPT_STALL=1 ACCEPT_SILENCE=1 STALL_LOG=$ST WMD_NL_RCVBUF=262144 bash $W/accept_slice.sh $P $R
echo "rc=$?"; cat $R/ACCEPT
