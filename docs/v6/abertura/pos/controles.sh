#!/bin/bash
# Análises posteriores (adendo v6.1, seção 20, itens 1 e 3a). Log: pos/controles.log (marca CONTROLES_FIM).
set -u
A=/root/analise; O=v6-abertura/pos; L=$A/$O/controles.log
SC="D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f"
BASE="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" | tee -a "$L"; }
tx(){ docker run --rm --cpus 6 --name "v6pos-$$-$RANDOM" $BASE "${@:2:$1*2}" -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/transfer_xai.py "${@:$1*2+3}"; }
log INICIO
for p in zenoh xrce; do
  tx 1 -e XAI_MERGE_DOS=0 -- shap --scenarios D1-proto NetSecBed-wifi-v6f --protos $p --out v6-abertura/netsecbed-$p/seed-20261123 >> "$L" 2>&1; log "shap netsecbed $p rc=$?"
done
for cfg in "zenoh-dos1 zenoh 1" "xrce-fluxo xrce 0"; do set -- $cfg; nome=$1; proto=$2; merge=$3
  for s in 20261123 1 2 3 4; do
    tx 3 -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=$merge -- train --scenarios $SC --protos $proto --models xgb rf --fsets A+SP A-perm --out $O/controles-$nome/seed-$s >> "$L" 2>&1; log "controles $nome semente $s rc=$?"
  done
done
log CONTROLES_FIM
