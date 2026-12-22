#!/bin/bash
# Análise posterior (adendo §20 item 5): similaridade de features e volume por janela. Log: similaridade.log
A=/root/analise; L=$A/v6-abertura/pos/similaridade.log
run(){ docker run --rm --cpus 2 --name "v6sim-$RANDOM" -e ANALYSIS_ROOT=$A -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e NUMBA_CACHE_DIR=/tmp/numba -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore processing/wifi_feature_report.py "$@" >> $L 2>&1; echo "[$(date -u +%T)] $* rc=$?" >> $L; }
run --ref D1-v6 --new D2-wifi-v6f --floor D1-r2 --others D3-wifi-v6f --prep-tag split20261210 --out v6-abertura/pos/sim-d2
run --ref D1-v6 --new D3-wifi-v6f --floor D1-r2 --others D2-wifi-v6f --prep-tag split20261210 --out v6-abertura/pos/sim-d3
run --ref D1-proto --new NetSecBed-wifi-v6f --floor-split --prep-tag split20261210 --out v6-abertura/pos/sim-netsecbed
echo SIMILARIDADE_FIM >> $L
