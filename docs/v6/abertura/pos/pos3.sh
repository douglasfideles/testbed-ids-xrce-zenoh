#!/bin/bash
# Análises posteriores pedidas em 14/12 (adendo §22). Roda depois do pos2. Log: pos3.log (marca POS3_FIM).
A=/root/analise; O=$A/v6-abertura/pos; L=$O/pos3.log
E="-e ANALYSIS_ROOT=$A -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
until grep -q POS2_FIM $O/pos2.log 2>/dev/null; do sleep 60; done
docker run --rm --cpus 6 $E -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore abertura_v6.py $O/so_taxas.py --scenarios D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f --whole D1-r2 --out $O/xrce-so-taxas.json >> $L 2>&1; echo "so_taxas rc=$?" >> $L
docker run --rm --cpus 6 $E -v /root:/root -w /root/ctx/research/contexto-temporal --entrypoint python3 d2/xai -W ignore $O/shap5.py xrce >> $L 2>&1; echo "shap5 xrce rc=$?" >> $L
docker run --rm --cpus 6 $E -e XAI_MERGE_DOS=1 -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore $O/shap5.py zenoh >> $L 2>&1; echo "shap5 zenoh rc=$?" >> $L
echo POS3_FIM >> $L
