#!/bin/bash
# Piloto do segundo IPv4 do broker (BROKER_IP2_OCT): campanha-piloto padrão (8 janelas de 2 min, uma por classe),
# 1 fatia isolada, mesma topologia da rodada. Mede no pcap do broker o anúncio RTPS do Agent (UDP 7400) e, no Zenoh,
# as respostas de descoberta do zenohd. Referência do D1: anúncio com 592 B de conteúdo saindo de .101 e .110;
# HELLO do zenohd com 66 B. D2-wifi de 02/12: 480 B de 1 endereço; HELLO 40 B.
#   uso: [BROKER_IP2_OCT=110] anuncio_pilot.sh <tag> <xrce|zenoh>
TAG=$1; P=$2
cd /root/testbed-d2wifi/d2-emulation
[ "$(docker ps -q | wc -l)" = 0 ] || { echo "há contêiner rodando; abortando"; docker ps --format '{{.Names}}'; echo "PILOTO_FIM $TAG"; exit 1; }
[ "$P" = zenoh ] && IPB=10.0.1 || IPB=10.0.0
rm -rf wifi/runs/$TAG
WIFI_MODE=g IPB=$IPB RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=$PWD/wifi/pilot/campanha-$P-pilot.yaml PILOT=1 PILOT_MIN=2 ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 NO_PROCESS=1 wifi/run_wifi.sh $P "$(date -u "+%F %T")" > /root/analise/$TAG.run.log 2>&1
echo "rc=$? tag=$TAG proto=$P ip2=${BROKER_IP2_OCT:-nenhum}"
grep -E "segundo IPv4|enlace|FATIA|Traceback|Error" /root/analise/$TAG.run.log | cut -c1-260
PC=wifi/runs/$TAG/capture/$P.pcap; ls -la $PC
echo "== UDP 7400 (anúncio RTPS): origem > destino, conteúdo UDP (B), pacotes"
tcpdump -nn -r $PC 'udp dst port 7400' 2>/dev/null | awk '{print $3, ">", $5, $NF}' | sed 's/\.[0-9]*: / /; s/:$//' | sort | uniq -c | sort -rn | head -12
if [ "$P" = zenoh ]; then
  echo "== UDP saindo do broker (descoberta do zenohd): origem, porta de destino agrupada, conteúdo (B), pacotes"
  tcpdump -nn -r $PC "udp and (src host $IPB.101 or src host $IPB.${BROKER_IP2_OCT:-101}) and not port 67 and not port 68" 2>/dev/null | awk '{split($3,a,"."); print a[1]"."a[2]"."a[3]"."a[4], "porta_orig", a[5], "len", $NF}' | sort | uniq -c | sort -rn | head -12
fi
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l) conteineres=$(docker ps -q | wc -l)"
echo "PILOTO_FIM $TAG"
