#!/bin/bash
# proc_p7.sh <dir do lote> <subdir> <xrce|zenoh>: processa UMA fatia do P7 na própria Vultr (sem captura rodando):
# process_emu.sh PAD_FRAMES=1 DATA_SUB=data-pad (o mesmo do proc_linode.sh, sem o rsync) + analisa_piloto.py (d2/xai,
# cache D1-cal copiado da Linode); no Zenoh, também rtt_handshake.py --detalhe, forma_scan.py e portas_broker.py.
set -u
L=$1/$2; P=$3; B=/root/runs/v6/pilotos/P7; IPB=$([ "$P" = xrce ] && echo 10.0.0 || echo 10.0.1)
[ -n "$(pgrep -f 'topo_wifi[.]py')" ] && { echo "há fatia capturando; não processo"; exit 1; }
cd /home/ubuntu/testbed-d2wifi/d2-emulation
RUNDIR=$L IPB=$IPB PAD_FRAMES=1 DATA_SUB=data-pad nice bash process_emu.sh $P > $L/process.log 2>&1; echo "PROC $? $L"
docker run --rm --cpus 2 --network none -v $B:$B -v /root/runs/v6/pilotos/bin:/pb:ro -w $B d2/xai python /pb/analisa_piloto.py \
  --piloto $L/data-pad/dataset-$P-emu.csv --rotulos $L/labels/labels-$P-emu.csv --proto $P --ref /nao-lido.csv \
  --cal $B/ref/janelas-calibracao.csv --cal-cenario D1-v6 --cache $B/ref/cache-D1-v6-$P.pkl --out $L/analise.json > $L/analise.log 2>&1
echo "ANA $? $L"
if [ "$P" = zenoh ]; then
  docker run --rm --cpus 2 --network none -v $B:$B -v /root/runs/v6/pilotos/bin:/pb:ro -w $B --entrypoint python3 d2/analysis /pb/rtt_handshake.py \
    --pcaps $L/capture/$P.pcap --janelas $L/labels/labels-$P-emu.csv --cenario P7 --protocolo $P --broker $IPB.101 --atacante $IPB.102 \
    --out $L/rtt.csv --detalhe $L/rtt-det.csv > $L/rtt.log 2>&1; echo "RTT $?"
  docker run --rm --cpus 2 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/forma_scan.py \
    --dataset $L/data-pad/dataset-$P-emu.csv --janelas $L/labels/labels-$P-emu.csv --broker $IPB.101 --out $L/forma.json > $L/forma.log 2>&1; echo "FORMA $?"
  docker run --rm --cpus 1 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/portas_broker.py \
    $L/capture/$P.pcap $IPB.101 $IPB.102 > $L/portas.txt 2>&1; echo "PORTAS $?"
fi
