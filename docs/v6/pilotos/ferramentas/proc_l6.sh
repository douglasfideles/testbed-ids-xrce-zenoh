#!/bin/bash
# processa e analisa as 4 fatias do lote 4 (P5 2a volta + teste do nmap --max-rate), em série
cd /root/v6-pilotos
ana(){ L=/root/v6-pilotos/runs/$1; docker run --rm --cpus 2 -v /root/v6-pilotos:/root/v6-pilotos -v /root/analise:/root/analise:ro -w /root/v6-pilotos d2/xai python bin/analisa_piloto.py --piloto $L/data-pad/dataset-$2-emu.csv --rotulos $L/labels/labels-$2-emu.csv --proto $2 --ref /root/analise/datasets-sem-ruido/$3/dataset-$2.csv --cal janelas-calibracao.csv --cal-cenario $3 --cache ref/cache-$3-$2.pkl --out $L/analise.json > $L/analise.log 2>&1; echo "ANA $? $1"; }
for x in "S4-zenoh zenoh D1-v6" "S4-xrce xrce D1-v6"; do
  set -- $x
  bash bin/proc_linode.sh P5/L6/$1 $2
  ana P5/L6/$1 $2 $3
done
echo TUDO_FIM
for p in zenoh xrce; do L=/root/v6-pilotos/runs/P5/L6/S4-$p; B=$([ $p = xrce ] && echo 10.0.0 || echo 10.0.1)
docker run --rm --cpus 2 -v /root/v6-pilotos:/root/v6-pilotos -w /root/v6-pilotos d2/analysis python3 bin/rtt_handshake.py --pcaps $L/capture/$p.pcap --janelas $L/labels/labels-$p-emu.csv --cenario S4-$p --protocolo $p --broker $B.101 --atacante $B.102 --out $L/rtt.csv > $L/rtt.log 2>&1; done
echo RTT_FIM
