#!/bin/bash
# espera o finalize_pad.sh (3a execução) e lança a rodada de transferência se a conferência só reprovar
# nas duas contagens de DoS do XRCE (diferença explicada pelos fluxos de túnel, igual ao físico)
cd /root/analise
until [ "$(grep -c FINALIZE_PAD_FIM finalize-pad.log)" -ge 3 ]; do sleep 30; done
Q=docs/analise-d2-wifi/QUALIDADE-pad.md
n=$(grep -c "REPROVOU" $Q); nx=$(grep "REPROVOU" $Q | grep -c "xrce: contagem de DoS-")
echo "[$(date -u +%H:%M:%S)] finalize: $(grep FINALIZE_PAD_FIM finalize-pad.log | tail -1); reprovações=$n (esperadas do XRCE DoS=$nx)" >> encadeia-xai.log
if [ "$n" = "$nx" ] && [ -s datasets-limpos/D2-wifi/dataset-zenoh.csv ]; then
  echo "[$(date -u +%H:%M:%S)] lançando xai_v2.sh" >> encadeia-xai.log
  : > xai2.log; bash ./xai_v2.sh
  echo "ENCADEIA_FIM xai" >> encadeia-xai.log
else
  echo "ENCADEIA_FIM parado: conferência com reprovação inesperada" >> encadeia-xai.log
fi
