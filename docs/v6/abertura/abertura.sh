#!/bin/bash
# Abertura única da v6 contra o D1-r2 (adendo v6.1, seção 17). Roda UMA vez. Log: abertura.log (marca ABERTURA_FIM).
set -u
A=/root/analise; O=v6-abertura; L=$A/$O/abertura.log
SC="D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f"
BASE="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" | tee -a "$L"; }
tx(){ docker run --rm --cpus 6 --name "v6ab-$$-$RANDOM" $BASE "${@:2:$1*2}" -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/transfer_xai.py "${@:$1*2+3}"; }
log "INICIO prereg=$(sha256sum /root/testbed-d2wifi/docs/v6/PREREG.md | cut -c1-16) adendo=$(sha256sum /root/testbed-d2wifi/docs/v6/ADENDO-v6.1.md | cut -c1-16) tx=$(md5sum /root/testbed-d2wifi/processing/transfer_xai.py | cut -c1-12)"
log "1/5 XRCE contexto temporal"
docker run --rm --cpus 6 --name v6ab-ctx $BASE -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore abertura_v6.py dos-scan-diag/mods/ds_taxa_so_origem.py --scenarios $SC --whole D1-r2 --out $A/$O/xrce-contexto.json >> "$L" 2>&1; log "rc=$?"
log "2/5 preparo transfer_xai"
tx 0 -- prep --scenarios $SC >> "$L" 2>&1; log "rc=$?"
for cfg in "zenoh-dos1 zenoh 1" "xrce-fluxo xrce 0" "zenoh-8c zenoh 0"; do set -- $cfg; nome=$1; proto=$2; merge=$3
  log "treino $nome"
  for s in 20261123 1 2 3 4; do
    tx 3 -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=$merge -- train --scenarios $SC --protos $proto --models xgb rf --fsets A A-C --out $O/$nome/seed-$s >> "$L" 2>&1; log "$nome semente $s rc=$?"
  done
done
log "5/5 SHAP (primeira semente)"
tx 2 -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MERGE_DOS=1 -- shap --scenarios $SC --protos zenoh --out $O/zenoh-dos1/seed-20261123 >> "$L" 2>&1; log "shap zenoh rc=$?"
tx 2 -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MERGE_DOS=0 -- shap --scenarios $SC --protos xrce --out $O/xrce-fluxo/seed-20261123 >> "$L" 2>&1; log "shap xrce rc=$?"
log "ABERTURA_FIM"
