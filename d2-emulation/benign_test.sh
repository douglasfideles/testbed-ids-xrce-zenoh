#!/bin/bash
# =====================================================================
# Piloto SÓ BENIGNO do D2: broker (+ sink no Zenoh) + captura + 3 nós-espelho,
# SEM atacante, por N minutos. Para conferir a cadência dos nós contra o D1
# (msgs/s por nó, pacotes por mensagem) em fatias curtas, como pediu o orientador.
#
#   [TIME_SCALE=k] [NNODES=n] benign_test.sh <xrce|zenoh> <minutos_reais> [saida_dir]
#
# Saída: <saida>/<proto>-benign.pcap (+ <proto>-sink.csv no Zenoh). Com k>1 também
# <proto>-benign.v.pcap, já reescalado para o tempo virtual (t_v = T0 + (t-T0)*k):
# k=10 por 1 min deve equivaler a k=1 por 10 min.
# Usa stack isolada por protocolo (d2b-<proto>, 10.0.8.x XRCE / 10.0.9.x Zenoh) — não colide com
# as stacks de campanha (d2x/d2z).
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
PROTO=${1:?xrce|zenoh}; MIN=${2:?minutos}; OUT=${3:-$HERE/capture/benign}
PFX=d2b-$PROTO; NET=d2net-benign-$PROTO
[ "$PROTO" = "xrce" ] && IPB=10.0.8 || IPB=10.0.9
BROKER_IP=$IPB.101
TRACES="$REPO/firmware/traces_edge-iiotset"
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
# Modo acelerado: TIME_SCALE=k (default 1). Nós e lease do router andam k vezes mais rápido.
K=${TIME_SCALE:-1}; export TIME_SCALE=$K
ZLEASE=$(python3 -c "print(max(1, round(10000 / float('$K'))))")   # lease default 10 s / k

# nós: 1-3 = IPs do D1; NNODES>3 = teste de escala do D3 (ver nodes_lib.sh)
. "$HERE/nodes_lib.sh"
names() { echo $PFX-broker $PFX-sink $PFX-cap $(node_names); }
cleanup() { docker rm -f $(names) >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create --subnet "$IPB.0/24" --gateway "$IPB.1" "$NET" >/dev/null 2>&1 || true
BR="br-$(docker network inspect "$NET" -f '{{.Id}}' | cut -c1-12)"
rm -f "$OUT/$PROTO-benign.pcap" "$OUT/$PROTO-sink.csv"

if [ "$PROTO" = "xrce" ]; then
    docker run -d --name $PFX-broker --network "$NET" --ip "$BROKER_IP" d2/broker_xrce \
        bash -lc "MicroXRCEAgent udp4 -p 8888" >/dev/null
else
    docker run -d --name $PFX-broker --network "$NET" --ip "$BROKER_IP" \
        eclipse/zenoh:1.10.1 -l tcp/0.0.0.0:7447 --cfg "transport/link/tx/lease:$ZLEASE" >/dev/null
    sleep 2
    docker run -d --name $PFX-sink --network container:$PFX-broker \
        -v "$REPO/services/zenoh_sink.py":/zenoh_sink.py:ro -v "$OUT":/cap \
        d2/node_zenoh python3 -u /zenoh_sink.py --csv "/cap/$PROTO-sink.csv" >/dev/null
fi
sleep 3
docker run -d --name $PFX-cap --net=host --privileged -v "$OUT":/cap nicolaka/netshoot:latest \
    tcpdump -i "$BR" -n -U -w "/cap/$PROTO-benign.pcap" >/dev/null
sleep 2
# T0 real = arranque dos nós, no relógio do Docker (VM do Docker Desktop), que é o
# relógio dos timestamps do pcap — o do WSL pode estar defasado alguns segundos.
T0R=$(docker run --rm --net=host nicolaka/netshoot date -u '+%Y-%m-%d %H:%M:%S')
start_nodes
echo "*** $PROTO benigno rodando ${MIN} min reais, k=$K, $NNODES nós (captura em $BR)..."
sleep "$(python3 -c "print(float('$MIN') * 60)")"
docker kill -s INT $PFX-cap >/dev/null 2>&1 || true
sleep 2
[ "$PROTO" = "zenoh" ] && docker logs --tail 6 $PFX-sink 2>&1 | sed 's/^/    /'
echo "*** PCAP: $OUT/$PROTO-benign.pcap"
if [ "$K" != "1" ]; then
    python3 "$REPO/processing/rescale_time.py" --k "$K" --t0-real "$T0R" --tz-real 0 \
        --t0-virtual "$T0R" --tz-virtual 0 \
        --pcap-in "$OUT/$PROTO-benign.pcap" --pcap-out "$OUT/$PROTO-benign.v.pcap"
    echo "*** PCAP virtual: $OUT/$PROTO-benign.v.pcap"
fi
