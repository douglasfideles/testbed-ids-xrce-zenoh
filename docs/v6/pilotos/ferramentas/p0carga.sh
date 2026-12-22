#!/bin/bash
# P0 modo carga: 6 fatias benignas paralelas (3 nós, Zenoh, cenário d2v6-zenoh, broker cabeado), 25 min,
# sentinela de congelamento (blocos 60 s) + vps_stats ao lado; depois accept_slice (silêncio + sentinela).
set -u
REPO=/root/testbed-d2wifi; W=$REPO/d2-emulation/wifi; B=/root/runs/v6/pilotos
P=$B/P0/carga; mkdir -p $P; cd $REPO
SCN=$W/scenarios/v6/d2v6-zenoh.env
bash $W/wifi_cleanup_all.sh > $P/cleanup-antes.log 2>&1 || { echo "limpeza recusada"; exit 1; }
nohup setsid bash $W/sentinel_stall.sh $P/stall.jsonl $$ > /dev/null 2>&1 < /dev/null &
bash $W/vps_stats.sh $P/vps-carga.txt & VS=$!
pids=()
for k in 1 2 3 4 5 6; do
  sid=$((70 + k))
  bash $B/bin/piloto_v6.sh $SCN $P/s$k $sid BENIGN PILOT_MIN=25 > $P/s$k.launch.log 2>&1 &
  pids+=($!); sleep 4
done
for p in "${pids[@]}"; do wait $p; done
kill $VS
date -u '+%F %T' > $P/CAPTURA_DONE
for k in 1 2 3 4 5 6; do
  ACCEPT_STALL=1 ACCEPT_SILENCE=1 STALL_LOG=$P/stall.jsonl WMD_NL_RCVBUF=262144 \
    bash $W/accept_slice.sh zenoh $P/s$k > $P/s$k.accept.log 2>&1; echo "s$k rc=$?" >> $P/accept.rc
done
touch $P/stall.jsonl.stop
bash $W/wifi_cleanup_all.sh > $P/cleanup-depois.log 2>&1
echo FIM > $P/DONE
