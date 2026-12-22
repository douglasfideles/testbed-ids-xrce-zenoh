#!/bin/bash
# Réplicas do D2 (adendo §21 e §25): verify sem RTT + mesma avaliação da §17 pelo poder.py (5 sementes, -> D1-r2 inteiro),
# só para os treinos D2-wifi-v6f-r2/-r3; o piso (D1-v6) e a rodada 1 já estão gravados pelo poder-do-teste (RUN_FIM 15/12 09:35).
# Log: $Q/logs/run.log (marcas e REP_FIM).
set -u
A=/root/analise; Q=$A/v6-abertura/pos/replicas; P=$A/v6-abertura/pos/st2/poder-do-teste; R=$P/root; L=$Q/logs/run.log
mkdir -p $Q/logs $Q/verify
log(){ echo "[$(date -u +%F\ %T)] $*" >> "$L"; }
REPS="D2-wifi-v6f-r2 D2-wifi-v6f-r3"
log "INICIO poder.py md5=$(md5sum $P/poder.py | cut -c1-12) transfer_xai md5=$(md5sum /root/testbed-d2wifi/processing/transfer_xai.py | cut -c1-12) verify md5=$(md5sum /root/testbed-d2wifi/processing/verify_v6.py | cut -c1-12)"
# 1. atalhos (sem cópia): XRCE da v6 + Zenoh da v6.1, como o D2-wifi-v6f da §17
for f in limpos sem-ruido; do for r in r2 r3; do
  d=$A/datasets-$f/D2-wifi-v6f-$r; mkdir -p $d
  ln -sfn ../D2-wifi-v6-$r/dataset-xrce.csv $d/dataset-xrce.csv; ln -sfn ../D2-wifi-v6.1-$r/dataset-zenoh.csv $d/dataset-zenoh.csv
done; done
for r in r2 r3; do ln -sfn $A/datasets-limpos/D2-wifi-v6f-$r $R/datasets-limpos/D2-wifi-v6f-$r; done
ls -laL $R/datasets-limpos/D2-wifi-v6f-r2/ $R/datasets-limpos/D2-wifi-v6f-r3/ >> "$L" 2>&1
# 2. verify congelado, sem RTT (o RTT da r3 entra depois; o da r2 não existe: .v.pcap apagado, §21)
for r in r2 r3; do
  for pp in "xrce D2-wifi-v6-$r" "zenoh D2-wifi-v6.1-$r"; do set -- $pp
    log "verify $2 $1 sem RTT"
    docker run --rm --cpus 2 -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/analysis processing/verify_v6.py \
      --root $A --new $2 --protos $1 --perfil D2 --out $Q/verify/QUALIDADE-$2-$1-semRTT.md > $Q/verify/$2-$1-semRTT.log 2>&1; log "rc=$?"
  done
done
E="-e ANALYSIS_ROOT=$R -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
dk(){ docker run --rm --cpus 6 --name "rep-$$-$RANDOM" $E "$@"; }
# 3. preparo
log "PREP"
dk -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $Q/rep_prep.py $REPS >> "$L" 2>&1; log "prep rc=$?"
# 4. treinos (mesmos comandos do run.sh do poder-do-teste, com --trains)
for s in 20261123 1 2 3 4; do
  log "semente $s zenoh"
  dk -e XAI_MERGE_DOS=1 -e XAI_MODEL_SEED=$s -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $P/poder.py fluxo --proto zenoh --seed $s --trains $REPS >> "$L" 2>&1; log "zenoh $s rc=$?"
  log "semente $s xrce contexto"
  dk -e XAI_MODEL_SEED=$s -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore $P/poder.py ctx --seeds $s --trains $REPS >> "$L" 2>&1; log "ctx $s rc=$?"
  log "semente $s xrce fluxo"
  dk -e XAI_MERGE_DOS=0 -e XAI_MODEL_SEED=$s -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $P/poder.py fluxo --proto xrce --seed $s --trains $REPS >> "$L" 2>&1; log "xrce fluxo $s rc=$?"
done
# 5. veredito da §25 (2000 reamostragens; 500 como conferência)
for b in 2000 500; do
  docker run --rm --cpus 4 -v /root:/root -w $Q --entrypoint python3 d2/xai -W ignore $Q/veredito_rep.py --boot $b --out $Q/out-boot$b > $Q/logs/veredito-$b.txt 2>&1; log "veredito boot $b rc=$?"
done
log "REP_FIM"
