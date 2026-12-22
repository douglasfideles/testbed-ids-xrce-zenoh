#!/bin/bash
# B7 (v6 fase 2): teste curto do BROKER_LISTEN_TCP numa fatia piloto benigna (NÃO é rodada).
# Uso (root): b7_test.sh <xrce|zenoh> <listen: 0|1>
set -u
PROTO=$1; LST=$2
REPO=/home/ubuntu/testbed-d2wifi; W=$REPO/d2-emulation/wifi
OUT=/root/runs/v6/pilotos/b7-listen; mkdir -p "$OUT"
TAG=$PROTO-listen$LST; R=$OUT/$TAG; rm -rf "$R"; mkdir -p "$R"
say() { echo "$(date -u '+%F %T') $*" | tee -a "$OUT/meta.txt"; }
pgrep -f 'python3 .*topo_wifi[.]py' >/dev/null && { say "ERRO: já há fatia rodando"; exit 1; }
set -a; source "$W/scenarios/v6/d2v6-$PROTO.env"; set +a
export NNODES=3 BASE_CAMPAIGN_DIR=$REPO/configs/frozen ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1}
export BROKER_LISTEN_TCP=$LST
IPB=$([ "$PROTO" = xrce ] && echo 10.0.0 || echo 10.0.1); BIP=$IPB.101
CAMP=$OUT/camp-benign-$PROTO.yaml
cat > "$CAMP" <<EOF
campanha: B7-LISTEN-$PROTO-BENIGN
protocolo: $PROTO
gateway_ip: $BIP
guarda_s: 2
time_scale: 1
wifi_rtt_ms: $WIFI_RTT_MS
ataques:
- tipo: benign
  ferramenta: none
  duracao_min: 1
  rotulo: BENIGN-PILOT
EOF
say "### $TAG PROTO=$PROTO BROKER_WIRED=${BROKER_WIRED:-} BROKER_IP2_OCT=${BROKER_IP2_OCT:-} BROKER_LISTEN_TCP=$LST md5 topo=$(md5sum $W/topo_wifi.py | cut -c1-12)"
"$W/wifi_cleanup_all.sh" >> "$OUT/meta.txt" 2>&1 || { say "limpeza recusada"; exit 1; }
IPB=$IPB RUNDIR="$R" CAMPAIGN_FILE="$CAMP" PILOT=1 PILOT_MIN=3 NAME_PREFIX="s250-" SLICE_ID=250 \
  NO_PROCESS=1 setsid "$W/run_wifi.sh" "$PROTO" NOW 36 > "$R/run.log" 2>&1 &
PID=$!
for _ in $(seq 1 450); do grep -q "atacante orquestrando" "$R/run.log" 2>/dev/null && break; kill -0 $PID 2>/dev/null || break; sleep 2; done
grep -q "atacante orquestrando" "$R/run.log" || { say "!!! fatia não subiu"; wait $PID; exit 1; }
BR=mn.s250-br; AT=mn.s250-atk
{
  echo "== broker: ss -ltnu"; docker exec $BR ss -ltnu
  echo "== broker: ss -ltnp (processos)"; docker exec $BR ss -ltnp
  echo "== broker: ip -br addr"; docker exec $BR ip -br addr
  echo "== broker: ip route"; docker exec $BR ip route
  echo "== broker: listen.sup"; docker exec $BR cat /var/log/listen.sup 2>&1
  echo "== atacante: nmap -n -sT -p 1-10000 $BIP (o mesmo comando do Scan do orquestrador, sem taxa)"
  docker exec $AT nmap -n -sT -p 1-10000 $BIP
  echo "== atacante: nmap -n -sT -p 22,8080 $IPB.110 (2º IPv4)"
  docker exec $AT nmap -n -sT -p 22,8080 $IPB.110
  echo "== atacante: conexão TCP a 22 e 8080 (python, lê até o fechamento)"
  docker exec $AT python3 -c "
import socket, time
for p in (22, 8080):
    s = socket.create_connection(('$BIP', p), timeout=3); t = time.time(); d = s.recv(100)
    print(p, 'conectou; recv=%r em %.1f ms (b\"\" = servidor fechou, sem banner)' % (d, (time.time()-t)*1e3)); s.close()
"
} > "$R/probe.txt" 2>&1
say "    sondas feitas ($R/probe.txt); aguardando o fim da fatia"
wait $PID; say "    fatia terminou rc=$? $(grep -c 'FATIA OK' "$R/run.log") FATIA_OK"
"$W/wifi_cleanup_all.sh" >> "$OUT/meta.txt" 2>&1
# handshake por porta no pcap da fatia (captura na interface com fio do broker)
P=$R/capture/$PROTO.pcap
{
  for p in 22 8080 7447 8888 23 443; do
    syn=$(tcpdump -nr "$P" "tcp dst port $p and tcp[13]&0x12==0x02 and dst host $BIP" 2>/dev/null | wc -l)
    sa=$(tcpdump -nr "$P" "tcp src port $p and tcp[13]&0x12==0x12 and src host $BIP" 2>/dev/null | wc -l)
    rst=$(tcpdump -nr "$P" "tcp src port $p and tcp[13]&0x04!=0 and src host $BIP" 2>/dev/null | wc -l)
    fin=$(tcpdump -nr "$P" "tcp src port $p and tcp[13]&0x01!=0 and src host $BIP" 2>/dev/null | wc -l)
    ack=$(tcpdump -nr "$P" "tcp dst port $p and tcp[13]==0x10 and dst host $BIP" 2>/dev/null | wc -l)
    echo "porta $p: SYN->broker=$syn SYN-ACK<-broker=$sa ACK->broker=$ack RST<-broker=$rst FIN<-broker=$fin"
  done
  echo "== sequência de uma conexão em 22 e 8080"
  tcpdump -nr "$P" "host $BIP and tcp port 22" 2>/dev/null | head -8
  tcpdump -nr "$P" "host $BIP and tcp port 8080" 2>/dev/null | head -8
  echo "== pacotes do pcap por protocolo/porta do broker (top 12)"
  tcpdump -nr "$P" 2>/dev/null | awk '{print $2, $3, $5}' | sed -E 's/\.[0-9]+:?$//' | sort | uniq -c | sort -rn | head -12
} > "$R/pcap_handshake.txt" 2>&1
say "### fim $TAG"
