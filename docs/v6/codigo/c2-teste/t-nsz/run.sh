#!/bin/bash
T=/root/v6-c2/t-nsz; R=/root/v6-c2/repo; W=$R/d2-emulation/wifi; cd $R
echo "=== $(date -u +%T) post_compact REEXTRACT_SPLIT=0 (só o fix, 4 classes)"
REEXTRACT_SPLIT=0 bash $W/post_compact.sh $T zenoh flood; echo "POST_RC $?"
for c in FragBomb Keepalive Sequence Timestamp; do md5sum $T/flood/zenoh/fix/flood-Zenoh-$c.csv /root/runs/ns-zenoh/work-fix/flood/flood-Zenoh-$c.csv | cut -c1-32 | paste -sd" "; done
echo "=== $(date -u +%T) finalize"
bash $W/wifi_finalize.sh $T/cenario.env $T; echo "FIN_RC $?"
for v in limpos sem-ruido; do md5sum $R/datasets-$v/NetSecBed-wifi/dataset-zenoh.csv /root/testbed-d2wifi/datasets-$v/NetSecBed-wifi/dataset-zenoh.csv; done
echo NSZ_FIM
