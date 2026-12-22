#!/bin/bash
# leve (só Zenoh, segundos; fora da fila, 1 CPU). uso: run_leve.sh <script.py> [args...]   (log em st2/netsecbed/<script>.log; marca FIM_<script> rc=N)
D=/root/analise/v6-abertura/pos/st2/netsecbed
S=$1; shift
L=$D/${S%.py}_leve.log
echo "[$(date -u +%F\ %T)] espera fila $S $*" >> "$L"
docker run --rm --cpus 1 --name "st2nsb-leve-$$" -e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba \
  -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000 -e NSB_JOBS=1 \
  -v /root:/root -w $D/scripts --entrypoint python3 d2/xai -W ignore "$D/scripts/$S" "$@" >> "$L" 2>&1
rc=$?
echo "[$(date -u +%F\ %T)] FIM_${S%.py} rc=$rc" >> "$L"
