#!/bin/bash
# lote: uma só espera na fila comum, depois roda os scripts em sequência (cada um com log próprio e marca FIM_<script>).
D=/root/analise/v6-abertura/pos/st2/netsecbed
exec 9>/tmp/st2.lock
echo "[$(date -u +%F\ %T)] lote espera fila: $*" >> $D/lote.log
flock 9
echo "[$(date -u +%F\ %T)] lote com a fila" >> $D/lote.log
for S in "$@"; do
  L=$D/${S%.py}.log
  echo "[$(date -u +%F\ %T)] inicio (lote) $S" >> "$L"
  docker run --rm --cpus 3 --name "st2nsb-lote-$$" -e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba \
    -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000 -e NSB_JOBS=3 \
    -v /root:/root -w $D/scripts --entrypoint python3 d2/xai -W ignore "$D/scripts/$S" >> "$L" 2>&1
  rc=$?
  echo "[$(date -u +%F\ %T)] FIM_${S%.py} rc=$rc" >> "$L"
done
echo "[$(date -u +%F\ %T)] LOTE_FIM" >> $D/lote.log
