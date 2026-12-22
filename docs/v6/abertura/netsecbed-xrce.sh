#!/bin/bash
# NetSecBed XRCE, repetição por erro de execução (adendo v6.1, seção 19): as metades D1-proto-par/impar não têm DiscoveryPoison
# (uma só janela no físico), e o transfer_xai.py exige as mesmas classes em todos os cenários de uma chamada. Duas chamadas, mesma configuração.
set -u
A=/root/analise; O=v6-abertura; L=$A/$O/netsecbed.log
BASE="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" | tee -a "$L"; }
tx(){ docker run --rm --cpus 6 --name "v6ns-$$-$RANDOM" $BASE "${@:2:$1*2}" -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/transfer_xai.py "${@:$1*2+3}"; }
log "XRCE em duas chamadas (par de cenários; metades)"
for s in 20261123 1 2 3 4; do
  tx 2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=0 -- train --scenarios D1-proto NetSecBed-wifi-v6f --protos xrce --models xgb rf --fsets A A-C --out $O/netsecbed-xrce/seed-$s >> "$L" 2>&1; log "netsecbed-xrce par semente $s rc=$?"
  tx 2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=0 -- train --scenarios D1-proto-par D1-proto-impar --protos xrce --models xgb rf --fsets A A-C --out $O/netsecbed-xrce-metades/seed-$s >> "$L" 2>&1; log "netsecbed-xrce metades semente $s rc=$?"
done
log "NETSECBED_XRCE_FIM"
