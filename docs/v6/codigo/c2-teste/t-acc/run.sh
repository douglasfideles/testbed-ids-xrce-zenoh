#!/bin/bash
T=/root/v6-c2/t-acc; W=/root/v6-c2/repo/d2-emulation/wifi; R=$T/s1
echo "--- orig-v6 sem variáveis"; bash $W/accept_slice.sh.orig-v6 xrce $R; echo rc=$?; cp $R/ACCEPT $T/ACCEPT.orig
echo "--- novo sem variáveis"; bash $W/accept_slice.sh xrce $R; echo rc=$?; cp $R/ACCEPT $T/ACCEPT.novo
cmp $T/ACCEPT.orig $T/ACCEPT.novo && echo "IGUAL sem variáveis"; cat $T/ACCEPT.orig
ls $R/ACCEPT-v6.json 2>/dev/null && echo "!!! gerou ACCEPT-v6 sem variável"
echo "--- novo com ACCEPT_SILENCE=1 (e sem sentinela)"; time ACCEPT_SILENCE=1 bash $W/accept_slice.sh xrce $R; echo rc=$?; cat $R/ACCEPT; cat $R/silencio.json; cat $R/silencio.err | tail -3
echo "--- com ACCEPT_STALL=1 sem sentinela"; ACCEPT_STALL=1 bash $W/accept_slice.sh xrce $R; echo rc=$?; cat $R/ACCEPT
echo ACC_FIM
