#!/bin/bash
# Trilha poder-do-teste: cadeia inteira na Linode. Cada passo pesado pega a fila comum (flock /tmp/st2.lock).
# Log: $P/logs/run.log (marcas PASSO_* e RUN_FIM).
set -u
P=/root/analise/v6-abertura/pos/st2/poder-do-teste; R=$P/root; L=$P/logs/run.log
log(){ echo "[$(date -u +%F\ %T)] $*" >> "$L"; }
E="-e ANALYSIS_ROOT=$R -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
dk(){ flock /tmp/st2.lock docker run --rm --cpus 3 --name "st2-poder-$$-$RANDOM" $E "$@"; }
# passos 1-3 (limpeza por fluxo de texto e preparo, um núcleo, só E/S): fora da fila, com --cpus 1
d1(){ docker run --rm --cpus 1 --name "st2-poder-io-$$-$RANDOM" $E "$@"; }
SR=/root/analise/datasets-sem-ruido
log "INICIO"
if [ ! -f $P/out/limpa-check-v61.json ]; then
  log "PASSO_1 validação do limpo a partir do sem-ruído (D2-wifi-v6.1)"
  d1 -v /root:/root -w $P --entrypoint python3 d2/xai $P/limpa_de_semruido.py --in $SR/D2-wifi-v6.1/dataset-zenoh.csv --scenario D2 \
     --report $P/out/limpa-check-v61.report.json --check /root/analise/datasets-limpos/D2-wifi-v6.1/dataset-zenoh.csv > $P/out/limpa-check-v61.json 2>> "$L"; log "rc=$?"
fi
if grep -q '"igual_como_multiconjunto": true' $P/out/limpa-check-v61.json && [ ! -f $R/datasets-limpos/D2-wifi-v6z/dataset-zenoh.csv ] && [ ! -f $R/xai/prep-split20261210/D2-wifi-v6z_zenoh.parquet ]; then
  log "PASSO_2 limpo do D2-wifi-v6 Zenoh"
  d1 -v /root:/root -w $P --entrypoint python3 d2/xai $P/limpa_de_semruido.py --in $SR/D2-wifi-v6/dataset-zenoh.csv --scenario D2 \
     --report $R/datasets-limpos/D2-wifi-v6z/dataset-zenoh.report.json --out $R/datasets-limpos/D2-wifi-v6z/dataset-zenoh.csv > $P/out/limpa-d2v6z.json 2>> "$L"; log "rc=$?"
fi
log "PASSO_3 preparo"
d1 -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $P/poder.py prep >> "$L" 2>&1; log "prep rc=$?"
for s in ${SEEDS:-20261123 1 2 3 4}; do
  log "PASSO_4 semente $s zenoh"
  dk -e XAI_MERGE_DOS=1 -e XAI_MODEL_SEED=$s -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $P/poder.py fluxo --proto zenoh --seed $s >> "$L" 2>&1; log "zenoh $s rc=$?"
  log "PASSO_5 semente $s xrce contexto"
  dk -e XAI_MODEL_SEED=$s -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore $P/poder.py ctx --seeds $s >> "$L" 2>&1; log "ctx $s rc=$?"
  log "PASSO_6 semente $s xrce fluxo"
  dk -e XAI_MERGE_DOS=0 -e XAI_MODEL_SEED=$s -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $P/poder.py fluxo --proto xrce --seed $s >> "$L" 2>&1; log "xrce fluxo $s rc=$?"
done
log "RUN_FIM"
