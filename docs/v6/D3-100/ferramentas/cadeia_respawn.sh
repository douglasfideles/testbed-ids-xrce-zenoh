#!/bin/bash
# cadeia_respawn.sh — piloto A100 com respawn → aval_respawn → (PASSA) reinstala cron do supervisor xrce.
T=/root/runs/v6/D3-100; H=$T/ferramentas; D=$T/respawn-xrce-67108864; LOG=$T/cadeia-respawn.log
exec >> "$LOG" 2>&1; echo "### $(date -u '+%F %T') inicio; topo md5 $(md5sum /home/ubuntu/testbed-d2wifi/d2-emulation/wifi/topo_wifi.py | cut -c1-12)"
PASSOS=A100 WMDBUF=67108864 bash $H/escada_d3100.sh xrce "$D"; echo "### escada rc=$?"
R=$D/A100/f1; [ -s "$R/capture/xrce.pcap" ] || { echo "ALERTA sem pcap" | tee $T/ALERTA-RESPAWN-xrce.txt; exit 1; }
nice -n 19 docker run --rm --network none -v $H/taxa_min.py:/t.py:ro -v $R/capture:/cap:ro --entrypoint python3 d2/analysis -I /t.py /cap/xrce.pcap 60 > $D/taxa_A100.txt 2>&1
python3 $H/aval_respawn.py $D/taxa_A100.txt $R/labels/labels-xrce-emu.csv 100 | tee $D/AVAL.txt
echo "aceite: $(cat $R/ACCEPT 2>/dev/null)"; grep -h "C5\|VEREDITO\|A100" $D/escada.log | tail -5
if grep -q "VEREDITO PASSA" $D/AVAL.txt && grep -q "^ACEITA" $R/ACCEPT; then
  ( crontab -l 2>/dev/null; cat $T/crontab.antes-respawn ) | sort -u | crontab -
  echo "### $(date -u '+%F %T') PASSA → cron do supervisor reinstalado"; bash $H/supervisor_d3100.sh xrce > /dev/null 2>&1 &
else echo "REPROVA: $(tail -2 $D/AVAL.txt | tr '\n' ' ') aceite=$(cat $R/ACCEPT)" | tee $T/ALERTA-RESPAWN-xrce.txt; fi
echo "### $(date -u '+%F %T') fim"
