#!/bin/bash
# processa e analisa as 4 fatias do lote 4 (P5 2a volta + teste do nmap --max-rate), em série
cd /root/v6-pilotos
ana(){ L=/root/v6-pilotos/runs/$1; docker run --rm --cpus 2 -v /root/v6-pilotos:/root/v6-pilotos -v /root/analise:/root/analise:ro -w /root/v6-pilotos d2/xai python bin/analisa_piloto.py --piloto $L/data-pad/dataset-$2-emu.csv --rotulos $L/labels/labels-$2-emu.csv --proto $2 --ref /root/analise/datasets-sem-ruido/$3/dataset-$2.csv --cal janelas-calibracao.csv --cal-cenario $3 --cache ref/cache-$3-$2.pkl --out $L/analise.json > $L/analise.log 2>&1; echo "ANA $? $1"; }
for x in "c2-zenoh zenoh D1-proto" "c2-zenoh-flood zenoh D1-proto" "S2-zenoh zenoh D1-v6" "S2-xrce xrce D1-v6"; do
  set -- $x
  bash bin/proc_linode.sh P5/L4/$1 $2
  ana P5/L4/$1 $2 $3
done
echo TUDO_FIM
