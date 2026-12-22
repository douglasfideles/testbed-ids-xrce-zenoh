#!/bin/bash
# Fila da trilha similaridade-explicacoes: SHAP com a definição do transfer_xai.py, 5 sementes. Log: fila_shap.log (marca FILA_SHAP_FIM)
L=/root/analise/v6-abertura/pos/st2/similaridade-explicacoes; LOG=$L/fila_shap.log
E="-e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
for m in ctx zenoh xrce; do
  X=""; [ $m = zenoh ] && X="-e XAI_MERGE_DOS=1"
  W=/root/testbed-d2wifi; [ $m = ctx ] && W=/root/ctx/research/contexto-temporal
  echo "[$(date -u +%T)] espera lock $m" >> $LOG
  flock /tmp/st2.lock docker run --rm --cpus 3 --name st2simexp-$m $E $X -v /root:/root -w $W --entrypoint python3 d2/xai -W ignore $L/shap_tx5.py $m > $L/shap_$m.log 2>&1
  echo "[$(date -u +%T)] $m rc=$?" >> $LOG
done
echo FILA_SHAP_FIM >> $LOG
