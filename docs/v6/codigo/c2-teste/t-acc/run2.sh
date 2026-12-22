#!/bin/bash
T=/root/v6-c2/t-acc; W=/root/v6-c2/repo/d2-emulation/wifi; R=$T/s1
echo "--- ACCEPT_SILENCE=1"; date -u +%T; ACCEPT_SILENCE=1 bash $W/accept_slice.sh xrce $R; echo rc=$?; date -u +%T; cat $R/ACCEPT; cat $R/silencio.json; tail -3 $R/silencio.err; cat $R/ACCEPT-v6.json
echo ACC2_FIM
