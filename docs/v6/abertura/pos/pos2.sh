#!/bin/bash
# Análises posteriores (adendo §20 itens 2 e 4), depois dos controles. Log: pos2.log (marca POS2_FIM).
set -u
A=/root/analise; O=v6-abertura/pos; L=$A/$O/pos2.log
BASE="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" | tee -a "$L"; }
tx(){ docker run --rm --cpus 6 --name "v6pos2-$$-$RANDOM" $BASE "${@:2:$1*2}" -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/transfer_xai.py "${@:$1*2+3}"; }
until grep -q CONTROLES_FIM $A/$O/controles.log; do sleep 60; done
log INICIO
# D3r: D3-wifi-v6f sem os fluxos dos nós 4-10 (mesma regra da v5: endereços .2 a .8)
docker run --rm --cpus 2 -v /root:/root -w $A --entrypoint python3 d2/xai -c "
import pandas as pd, os
for p in [\"xrce\",\"zenoh\"]:
    ex=[\"10.0.%d.%d\"%(0 if p==\"xrce\" else 1,i) for i in range(2,9)]
    df=pd.read_csv(f\"datasets-limpos/D3-wifi-v6f/dataset-{p}.csv\", low_memory=False)
    m=df.src_ip.isin(ex)|df.dst_ip.isin(ex)
    os.makedirs(\"datasets-limpos/D3-wifi-v6f-n3\",exist_ok=True)
    df[~m].to_csv(f\"datasets-limpos/D3-wifi-v6f-n3/dataset-{p}.csv\", index=False, lineterminator=\"\n\")
    print(p, len(df), \"tirados\", int(m.sum()), df[~m].Attack_Type.value_counts().to_dict())" >> "$L" 2>&1; log "n3 rc=$?"
tx 0 -- prep --scenarios D3-wifi-v6f-n3 >> "$L" 2>&1; log "prep n3 rc=$?"
docker run --rm --cpus 6 --name v6pos2-ctx $BASE -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore abertura_v6.py dos-scan-diag/mods/ds_taxa_so_origem.py --scenarios D1-r2 D3-wifi-v6f-n3 --whole D1-r2 --out $A/$O/xrce-contexto-n3.json >> "$L" 2>&1; log "ctx n3 rc=$?"
for s in 20261123 1 2 3 4; do
  tx 3 -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=1 -- train --scenarios D1-r2 D3-wifi-v6f-n3 D3-wifi-v6f --protos zenoh --models xgb rf --fsets A --out $O/zenoh-dos1-n3/seed-$s >> "$L" 2>&1; log "zenoh n3 semente $s rc=$?"
done
# configuração do grupo: sem-ruido, 57 features nos dois protocolos, DoS unido
S=$A/datasets-sem-ruido
for d in D2-wifi D3-wifi; do mkdir -p $S/$d-v6f; ln -sf $S/$d-v6/dataset-xrce.csv $S/$d-v6f/dataset-xrce.csv; ln -sf $S/$d-v6.1/dataset-zenoh.csv $S/$d-v6f/dataset-zenoh.csv; done
G="-e XAI_FAMILY=sem-ruido -e XAI_XRCE_57=1 -e XAI_TAG=grupo"
tx 3 $G -- prep --scenarios D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f >> "$L" 2>&1; log "prep grupo rc=$?"
for proto in zenoh xrce; do for s in 20261123 1 2 3 4; do
  tx 6 $G -e XAI_TEST_SCENARIO_WHOLE=D1-r2 -e XAI_MODEL_SEED=$s -e XAI_MERGE_DOS=1 -- train --scenarios D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f --protos $proto --models xgb rf --fsets A --out $O/grupo-$proto/seed-$s >> "$L" 2>&1; log "grupo $proto semente $s rc=$?"
done; done
log POS2_FIM
