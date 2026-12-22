#!/bin/bash
# Driver da trilha zenoh. uso: run.sh <passo...>   passos: p0 | orig:<semente> | time:<semente> | py:<script> [args]
set -u
O=/root/analise/v6-abertura/pos/st2/zenoh; L=$O/run.log
BASE="-e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000 -e XAI_MERGE_DOS=1 -e XAI_JOBS=3"
log(){ echo "[$(date -u +%F\ %T)] $*" >> "$L"; }
LK="flock /tmp/st2.lock"; [ "${NOLOCK:-0}" = 1 ] && LK=""   # NOLOCK=1: o lote inteiro já está dentro de um flock (lote.sh)
dr(){ local seed=$1; shift; $LK docker run --rm --cpus 3 --name "st2zenoh-$$-$RANDOM" $BASE -e XAI_MODEL_SEED=$seed -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore "$@" >> "$L" 2>&1; }
for st in "$@"; do
  log "INICIO $st"
  case $st in
    p0) dr 20261123 $O/p0_cache.py ;;
    orig:*) a=${st#orig:}; dr ${a%%:*} $O/q_train.py orig $(echo $a | cut -s -d: -f2) ;;
    time:*) a=${st#time:}; dr ${a%%:*} $O/q_train.py time $(echo $a | cut -s -d: -f2) ;;
    py:*) a=${st#py:}; dr 20261123 $O/${a//,/ } ;;
  esac
  log "FIM $st rc=$?"
done
log "RUN_FIM $*"
