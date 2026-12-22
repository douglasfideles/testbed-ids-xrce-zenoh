#!/bin/bash
# lote.sh <dir> <specfile>: roda um lote de fatias-piloto em paralelo (uma por linha do specfile), com sentinela
# de congelamento (blocos de 60 s) e vps_stats; limpa o host antes e depois (só com o host sem fatia).
# specfile: "<cenario.env> <subdir> <slice_id> <spec> [VAR=valor ...]"  (linhas com # ignoradas)
set -u
export REPO=/home/ubuntu/testbed-d2wifi; W=$REPO/d2-emulation/wifi; BIN=/root/runs/v6/pilotos/bin
D=${1:?dir}; SPECF=${2:?specfile}; mkdir -p $D; cd $REPO
if [ "${NO_CLEANUP:-0}" != 1 ]; then
[ -z "$(pgrep -f "topo_wifi[.]py")" ] || { echo "há fatia rodando; não limpo"; exit 1; }
bash $W/wifi_cleanup_all.sh > $D/cleanup-antes.log 2>&1 || { echo "limpeza recusada"; exit 1; }
fi
nohup setsid bash $W/sentinel_stall.sh $D/stall.jsonl $$ > /dev/null 2>&1 < /dev/null &
bash $W/vps_stats.sh $D/vps.txt & VS=$!
pids=()
while read -r scn sub sid spec rest; do
  [ -z "${scn:-}" ] && continue; case "$scn" in \#*) continue;; esac
  # shellcheck disable=SC2086
  case "$scn" in /*) S="$scn";; *) S="$W/scenarios/v6/$scn";; esac
  bash $BIN/piloto_v6.sh $S $D/$sub $sid "$spec" $rest > $D/$sub.launch.log 2>&1 &
  pids+=($!); sleep 4
done < $SPECF
for p in "${pids[@]}"; do wait $p; done
kill $VS 2>/dev/null
date -u '+%F %T' > $D/CAPTURA_DONE
sleep 70   # deixa a sentinela fechar o bloco que contém o fim das fatias
touch $D/stall.jsonl.stop
bash $W/wifi_cleanup_all.sh > $D/cleanup-depois.log 2>&1 || echo "limpeza final recusada (outra fatia rodando)" >> $D/cleanup-depois.log
echo FIM > $D/DONE
