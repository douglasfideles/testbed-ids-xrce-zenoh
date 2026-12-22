#!/bin/bash
# Bancada funcional do patch v6.1 (NÃO é captura nem piloto de aceite): um zenohd e N nós em contêineres numa bridge
# Docker; atraso de descida (broker -> nó) com o mesmo netem do DF_DOWNLINK, aplicado na veth de cada nó no host.
# Fases: A sem atraso, B com atraso, C sem atraso. Mede só o que o nó ENVIA (tcpdump na veth do nó).
#   bash bancada_v61.sh <dir_saida> [DF="2700 500 15"] [A=60] [B=150] [C=30]
# Configurações: "nome:ZP_TCP_EOR:ZP_TCP_SNDBUF" em CFGS.
set -u
OUT=${1:?dir de saída}; DF=${2:-"2700 500 15"}; TA=${3:-60}; TB=${4:-150}; TC=${5:-30}
CFGS=${CFGS:-"base:0:0 eor:1:0 eor-sb4608:1:4608 eor-sb8192:1:8192 eor-sb16384:1:16384 eor-sb32768:1:32768"}
IMG=${IMG:-d2/node_zenohpico:v61}; BROKER_IMG=${BROKER_IMG:-d2/broker_zenoh_wifi}
TRACE=${TRACE:-/root/testbed-d2wifi/firmware/traces_edge-iiotset/node1.csv}
NET=v61bench; P=v61b
mkdir -p "$OUT"; exec > >(tee "$OUT/bancada.log") 2>&1
limpa() { docker ps -aq --filter "name=^${P}-" | xargs -r docker rm -f >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; pkill -f "tcpdump.*$OUT" 2>/dev/null; }
trap limpa EXIT; limpa
docker network create --subnet 10.61.0.0/24 $NET >/dev/null
# broker e assinante como no topo_wifi.py (zenohd + zenoh_sink.py no mesmo contêiner); sem assinante o zenoh-pico não envia
docker run -d --name ${P}-broker --network $NET --ip 10.61.0.101 $BROKER_IMG sleep infinity >/dev/null
docker exec -d ${P}-broker sh -c "zenohd -l tcp/0.0.0.0:7447 --cfg 'transport/link/tx/lease:10000' >/var/log/zenohd.log 2>&1"
sleep 3
docker exec -d ${P}-broker sh -c "mkdir -p /cap; python3 -u /zenoh_sink.py --router tcp/127.0.0.1:7447 --key testbed/telemetry --csv /cap/zenoh-sink.csv >/var/log/sink.log 2>&1"
sleep 2
read -r D J L <<< "$DF"
declare -A VETH
i=0
for c in $CFGS; do
  i=$((i+1)); IFS=: read -r nome eor sb <<< "$c"
  docker run -d --name ${P}-$nome --network $NET --ip 10.61.0.$((110+i)) --cap-add NET_ADMIN \
     --sysctl net.ipv4.tcp_timestamps=0 -e NODE_ID=$i -e ROUTER_IP=10.61.0.101 -e ZENOH_PORT=7447 -e TIME_SCALE=1 \
     -e ZP_TCP_EOR=$eor -e ZP_TCP_SNDBUF=$sb -v "$TRACE":/trace.csv:ro $IMG sleep infinity >/dev/null
  docker exec ${P}-$nome sh -c 'ethtool -K eth0 tx off rx off gso off gro off tso off lro off 2>/dev/null; true'
  idx=$(docker exec ${P}-$nome cat /sys/class/net/eth0/iflink)
  v=$(ip -o link | awk -F': ' -v n="$idx" '$1==n{print $2}' | cut -d@ -f1); VETH[$nome]=$v
  ethtool -K "$v" tso off gso off gro off >/dev/null 2>&1
  tcpdump -i "$v" -n -s 96 -w "$OUT/$nome.pcap" "tcp port 7447" >/dev/null 2>&1 &
  echo "nó $nome eor=$eor sndbuf=$sb ip=10.61.0.$((110+i)) veth=$v"
done
sleep 1
for c in $CFGS; do nome=${c%%:*}; docker exec -d ${P}-$nome sh -c 'mirror_zenoh >/var/log/mirror.log 2>&1'; done
sleep 5
T_A=$(date +%s.%N); echo "FASE A $T_A (sem atraso, ${TA}s)"; sleep "$TA"
for c in $CFGS; do nome=${c%%:*}; tc qdisc replace dev ${VETH[$nome]} root netem limit 20000 delay ${D}ms ${J}ms distribution normal loss ${L}%; done
T_B=$(date +%s.%N); echo "FASE B $T_B (netem delay ${D}ms ${J}ms normal loss ${L}%, ${TB}s)"; sleep "$TB"
for c in $CFGS; do nome=${c%%:*}; tc qdisc del dev ${VETH[$nome]} root; done
T_C=$(date +%s.%N); echo "FASE C $T_C (sem atraso, ${TC}s)"; sleep "$TC"
T_F=$(date +%s.%N); echo "FIM $T_F"
pkill -f "tcpdump.*$OUT"; sleep 1
for c in $CFGS; do nome=${c%%:*}; docker exec ${P}-$nome sh -c 'tail -n 3 /var/log/mirror.log' 2>/dev/null | sed "s/^/[$nome] /"; done
echo "$T_A $T_B $T_C $T_F" > "$OUT/fases.txt"
docker exec ${P}-broker sh -c "wc -l /cap/zenoh-sink.csv; tail -n 2 /var/log/sink.log" 2>&1 | sed "s/^/[sink] /"
# resumo: pacotes de dados enviados pelo nó (para a porta 7447, payload > 0), por fase
for c in $CFGS; do nome=${c%%:*}
  tcpdump -n -tt -r "$OUT/$nome.pcap" "dst port 7447" 2>/dev/null | awk -v a="$T_A" -v b="$T_B" -v c="$T_C" -v f="$T_F" -v nome="$nome" '
    { len=0; for(i=1;i<=NF;i++) if($i=="length") len=$(i+1)+0; if(len<=0) next;
      ph=($1<b)?"A":(($1<c)?"B":"C"); n[ph]++; by[ph]+=len; if(len>mx[ph]) mx[ph]=len; if(len>146) g[ph]++; if(len>60) d[ph]++ }
    END { split("A B C",P," "); T["A"]=b-a; T["B"]=c-b; T["C"]=f-c;
      for(k=1;k<=3;k++){p=P[k]; printf "%-12s fase %s: %5d pacotes de dados (%.1f/s) bytes=%7d payload_max=%4d  payload>146B: %d  payload>60B: %d\n", nome,p,n[p],n[p]/T[p],by[p],mx[p],g[p],d[p]} }'
done
