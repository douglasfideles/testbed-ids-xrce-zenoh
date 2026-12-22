#!/bin/bash
# NetSecBed (adendo v6.1, seção 17 item 7). Roda UMA vez, depois do clássico. Log: netsecbed.log (marca NETSECBED_FIM).
set -u
A=/root/analise; O=v6-abertura; L=$A/$O/netsecbed.log
SC="D1-proto NetSecBed-wifi-v6f D1-proto-par D1-proto-impar"
BASE="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" | tee -a "$L"; }
tx(){ docker run --rm --cpus 6 --name "v6ns-$$-$RANDOM" $BASE "${@:2:$1*2}" -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/transfer_xai.py "${@:$1*2+3}"; }
log "INICIO tx=$(md5sum /root/testbed-d2wifi/processing/transfer_xai.py | cut -c1-12)"
tx 0 -- prep --scenarios $SC >> "$L" 2>&1; log "prep rc=$?"
for proto in zenoh xrce; do
  for s in 20261123 1 2 3 4; do
    tx 2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=0 -- train --scenarios $SC --protos $proto --models xgb rf --fsets A A-C --out $O/netsecbed-$proto/seed-$s >> "$L" 2>&1; log "netsecbed-$proto semente $s rc=$?"
  done
done
log "NETSECBED_FIM"
