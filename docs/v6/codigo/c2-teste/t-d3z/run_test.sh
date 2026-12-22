#!/bin/bash
T=/root/v6-c2/t-d3z; R=/root/v6-c2/repo; W=$R/d2-emulation/wifi
cd $R
echo "=== $(date -u +%T) post_compact (FLOOD_GAP_S=0 -> corte com --atacante, como em 07/12)"
FLOOD_GAP_S=0 bash $W/post_compact.sh $T zenoh floodrtt; echo "POST_RC $?"
md5sum $T/floodrtt/zenoh/data-pad/dataset-zenoh-emu.csv /root/runs/d3-zenoh/floodrtt/zenoh/data-pad/dataset-zenoh-emu.csv
echo "=== $(date -u +%T) finalize"
RELABEL_MITM_MAX=999999 EXTRA_SPLICE_SPECS="port_scan|Scan|ATTACK-Scan|||recap
fuzzing|Fuzzing|ATTACK-Fuzzing|||recapfz" bash $W/wifi_finalize.sh $T/cenario.env $T; echo "FIN_RC $?"
for v in limpos sem-ruido; do md5sum $R/datasets-$v/D3-wifi/dataset-zenoh.csv /root/testbed-d2wifi/datasets-$v/D3-wifi/dataset-zenoh.csv; done
echo "TESTE_FIM"
