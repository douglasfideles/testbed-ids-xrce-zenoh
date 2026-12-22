#!/bin/bash
# =====================================================================
# Sobe a topologia estrela D2 em Docker (rede bridge 10.0.0.0/24), inicia o
# broker do protocolo + 3 nós-espelho + captura (tcpdump) + atacante, e roda a
# campanha de ataques EMULADA. Ao fim, derruba os containers e deixa o pcap e os
# rótulos. SEM Containernet e SEM sudo (usa só o Docker).
#
#   run_campaign.sh <xrce|zenoh> "AAAA-MM-DD HH:MM:SS" [span_h]
#
# Topologia (espelho dos octetos do D1):
#   broker 10.0.0.101 | atacante 10.0.0.102
#   XRCE  nós .103/.109/.105 (node_id 1/2/3) | Zenoh nós .107/.104/.109 (1/2/3) — IPs do D1
#
# D3 (escala): NNODES=N sobe N nós (1-3 = os do D1; 4..N nos octetos livres da /24,
# máx. 251). Ver nodes_lib.sh e d3_scale.sh.
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
PROTO=${1:?xrce|zenoh}; T0=${2:?'T0 "AAAA-MM-DD HH:MM:SS"'}; SPAN=${3:-24}

# Parametrizável p/ rodar 2 stacks isoladas em paralelo (XRCE + Zenoh ao mesmo
# tempo, espelho do D1). PFX = prefixo dos nomes de container; NET = rede bridge;
# IPB = base dos IPs (3 primeiros octetos). Defaults = stack única legada.
PFX=${PFX:-d2}; NET=${NET:-d2net}; export IPB=${IPB:-10.0.0}
IMPAIR_CAP=""; if [ -n "${NET_IMPAIR:-}" ]; then IMPAIR_CAP="--cap-add NET_ADMIN"; . "$HERE/netimpair.sh"; fi
SUBNET=$IPB.0/24; GW=$IPB.1
BROKER_IP=$IPB.101; ATTACKER_IP=$IPB.102
TRACES="$REPO/firmware/traces_edge-iiotset"
# RUNDIR: base das saídas (capture/ labels/ campaigns/ data/). Default = este diretório;
# pilotos usam um RUNDIR próprio para não sobrescrever as rodadas completas.
export RUNDIR=${RUNDIR:-$HERE}
CAPDIR="$RUNDIR/capture"; LABDIR="$RUNDIR/labels"
mkdir -p "$CAPDIR" "$LABDIR"
# Modo acelerado: TIME_SCALE=k (default 1). Nós e lease do router andam k vezes mais rápido.
K=${TIME_SCALE:-1}; export TIME_SCALE=$K
ZLEASE=$(python3 -c "print(max(1, round(10000 / float('$K'))))")   # lease default 10 s / k

# nós: node_id -> IP (1-3 = espelho do D1; NNODES>3 = D3 em escala)
. "$HERE/nodes_lib.sh"

names() { echo $PFX-broker $PFX-sink $PFX-attacker $PFX-cap $(node_names); }
cleanup() {
    echo "*** limpando containers D2..."
    # tcpdump sem -U guarda buffer: SIGINT + espera antes de remover, para não truncar o pcap
    docker kill -s INT $PFX-cap >/dev/null 2>&1 && { timeout 60 docker wait $PFX-cap >/dev/null 2>&1 || true; }
    docker rm -f $(names) >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "*** (re)criando containers antigos..."
docker rm -f $(names) >/dev/null 2>&1 || true
docker network create --subnet "$SUBNET" --gateway "$GW" "$NET" >/dev/null 2>&1 || true
docker network inspect "$NET" >/dev/null 2>&1 || { echo "ERRO: rede $NET não existe (sub-rede $SUBNET em uso por outra rede Docker?)"; exit 1; }
BR="br-$(docker network inspect "$NET" -f '{{.Id}}' | cut -c1-12)"

gen_camp() {
    if [ -n "${CAMP_FILE:-}" ]; then   # campanha pronta (ex.: teste de classes específicas)
        mkdir -p "$RUNDIR/campaigns"; CAMP="$RUNDIR/campaigns/$(basename "$CAMP_FILE")"
        [ "$(readlink -f "$CAMP_FILE")" = "$(readlink -f "$CAMP")" ] || cp -f "$CAMP_FILE" "$CAMP"
        echo "*** campanha fornecida: $CAMP"
    else
    echo "*** campanha ($PROTO, T0=$T0, span=${SPAN}h)..."
    CAMP=$("$HERE/gen_campaign_emu.sh" "$PROTO" "$T0" "$SPAN")
    fi
    echo "    -> $CAMP"
    cp -f "$CAMP" "$CAPDIR/$PROTO.campaign.yaml"   # parâmetros de tempo (k, T0s) junto do pcap
}
# BARREIRA (GO_FILE): com muitas stacks em paralelo (d2_sliced.sh) a subida dos containers é
# lenta e imprevisível. Aí T0="AUTO": a stack sobe tudo, avisa "pronta" e espera o GO_FILE,
# onde o d2_sliced.sh escreve o T0 comum quando TODAS estiverem prontas. Só então a campanha
# é gerada. O benigno de aquecimento antes do T0 sai no recorte da fatia (rescale_time.py).
[ -n "${GO_FILE:-}" ] || gen_camp

# 1) broker
echo "*** broker $PROTO em $BROKER_IP..."
if [ "$PROTO" = "xrce" ]; then
    # BROKER_IP2 (opcional, cenário D2-cal): 2º endereço no broker, como o eth0 do Pi (.101 e
    # .110), para o Agent anunciar a descoberta pelos dois. Valor = último octeto (ex.: 110).
    # NÃO TESTADO (Docker desligado em 26/11/2026): validar no piloto antes de usar; exige o
    # comando `ip` na imagem d2/broker_xrce. Sem a variável, nada muda.
    if [ -n "${BROKER_IP2:-}" ]; then
        docker run -d --restart on-failure --cap-add NET_ADMIN $IMPAIR_CAP --name $PFX-broker --network "$NET" --ip "$BROKER_IP" d2/broker_xrce \
            bash -lc "ip addr add $IPB.$BROKER_IP2/24 dev eth0 || { echo 'ERRO: ip addr add falhou' >&2; exit 97; }; exec MicroXRCEAgent udp4 -p 8888" >/dev/null
    else
    docker run -d --restart on-failure $IMPAIR_CAP --name $PFX-broker --network "$NET" --ip "$BROKER_IP" d2/broker_xrce \
        bash -lc "MicroXRCEAgent udp4 -p 8888" >/dev/null
    fi
else
    # UDP 7447 habilitado p/ os ataques de protocolo do NetSecBed (zenoh-pico-*), que
    # enviam datagramas UDP (espelho do zenohd.service do D1, que passou a escutar TCP+UDP).
    # Os nós benignos continuam em TCP.
    # ZENOH_UDP=0: só TCP, como no D2 oficial (runs/d2-n12-v2, de 06/11, anterior ao UDP do
    # run6) e no D1 run5. Usar nas réplicas das 8 classes clássicas. Padrão (1) = TCP+UDP.
    ZLISTEN="-l tcp/0.0.0.0:7447"; [ "${ZENOH_UDP:-1}" = 0 ] || ZLISTEN="$ZLISTEN -l udp/0.0.0.0:7447"
    docker run -d --restart on-failure $IMPAIR_CAP --name $PFX-broker --network "$NET" --ip "$BROKER_IP" \
        eclipse/zenoh:1.10.1 $ZLISTEN --cfg "transport/link/tx/lease:$ZLEASE" >/dev/null
    sleep 2
    # Sink (subscriber de testbed/telemetry): sem ele o write filter do Zenoh 1.x
    # descarta os puts dos nós. Compartilha o namespace de rede do broker e fala com o
    # router por localhost -> não aparece no pcap (igual ao sink no Pi do D1).
    echo "*** sink Zenoh no namespace do broker..."
    docker run -d --restart on-failure --name $PFX-sink --network container:$PFX-broker \
        -v "$REPO/services/zenoh_sink.py":/zenoh_sink.py:ro -v "$CAPDIR":/cap \
        d2/node_zenoh python3 -u /zenoh_sink.py --csv "/cap/$PROTO-sink.csv" >/dev/null
fi
sleep 3

# 2) captura — tcpdump na interface do bridge (vê todo o tráfego inter-container).
#    container --net=host --privileged: root no namespace de rede do host, SEM sudo.
echo "*** captura em $BR -> capture/$PROTO.pcap..."
#    SEM -U e com buffer de kernel (CAP_BUF_KB, default 32 MB; 24 stacks em paralelo = ~770 MB): com -U o tcpdump faz uma escrita por pacote no D: (montagem lenta
#    do Docker Desktop) e, acima de ~4-5 mil pkt/s, o kernel descartava pacotes em rajadas
#    (teste de 06/11: SYN flood a ~5,9 mil pkt/s perdia 48%; sem -U e com -B de 32 ou 256 MB, 0%).
docker run -d --name $PFX-cap --net=host --privileged \
    -v "$CAPDIR":/cap nicolaka/netshoot:latest \
    tcpdump -i "$BR" -n -B "${CAP_BUF_KB:-32768}" -w "/cap/$PROTO.pcap" >/dev/null 2>&1 \
  || docker run -d --name $PFX-cap --net=host --privileged \
    -v "$CAPDIR":/cap d2/attacker \
    tcpdump -i "$BR" -n -B "${CAP_BUF_KB:-32768}" -w "/cap/$PROTO.pcap" >/dev/null
sleep 2

# 3) nós-espelho (3, ou NNODES no D3)
start_nodes
sleep 3

[ -n "${NET_IMPAIR:-}" ] && apply_impair

# 4) atacante — roda o orquestrador (bloqueia até a campanha acabar).
LABELS="/labels/labels-$PROTO-emu.csv"
rm -f "$LABDIR/labels-$PROTO-emu.csv"
mkdir -p "$RUNDIR/campaigns"
docker run -d --name $PFX-attacker --network "$NET" --ip "$ATTACKER_IP" --privileged \
    -e IFACE=eth0 \
    -e PROTO_EGRESS_RATE="${PROTO_EGRESS_RATE:-}" -e PROTO_EGRESS_BURST="${PROTO_EGRESS_BURST:-}" \
    -e PROTO_EGRESS_RATES="${PROTO_EGRESS_RATES:-}" -e PROTO_NO_SKIP="${PROTO_NO_SKIP:-}" \
    -v "$RUNDIR/campaigns":/campaigns:ro -v "$LABDIR":/labels \
    d2/attacker sleep infinity >/dev/null
if [ -n "${GO_FILE:-}" ]; then
    echo "*** stack pronta — aguardando a barreira ($GO_FILE)..."
    while [ ! -s "$GO_FILE" ]; do sleep 2; done
    T0=$(cat "$GO_FILE")
    gen_camp
fi
echo "*** atacante em $ATTACKER_IP — orquestrando campanha (bloqueante)..."
CAMP_BASENAME=$(basename "$CAMP")
docker exec $PFX-attacker python3 -u /opt/orchestrator_emu.py \
    "/campaigns/$CAMP_BASENAME" --labels "$LABELS" ${PILOT:+--pilot --pilot-min ${PILOT_MIN:-1}}

# 4b) segura a captura até o FIM DO TRECHO (t_end_real), como no D1, que captura o período
#     inteiro: o benigno depois da última janela também entra no dataset.
TEND=$(sed -n "s/^t_end_real: '\(.*\)'/\1/p" "$CAMP")
if [ -n "$TEND" ] && [ -z "$PILOT" ]; then
    NOW=$(docker run --rm --net=host nicolaka/netshoot date -u +%s)   # relógio do Docker
    W=$(python3 -c "import datetime as d,sys;print(max(0,int(d.datetime.strptime(sys.argv[1],'%Y-%m-%d %H:%M:%S').replace(tzinfo=d.timezone.utc).timestamp())-int(sys.argv[2])))" "$TEND" "$NOW")
    echo "*** últimas janelas feitas; benigno até o fim do trecho ($TEND UTC, ${W}s)..."
    sleep "$W"
fi

# 5) encerra a captura com cuidado (flush do pcap) e derruba tudo (via trap).
echo "*** campanha concluída — parando captura..."
docker kill -s INT $PFX-cap >/dev/null 2>&1 || true
timeout 120 docker wait $PFX-cap >/dev/null 2>&1 || true   # sem -U: espera o tcpdump gravar o buffer
docker logs $PFX-cap 2>&1 | grep -E "captured|received by filter|dropped by kernel" | sed 's/^/    tcpdump: /' || true
echo "*** PCAP:    $CAPDIR/$PROTO.pcap"
echo "*** RÓTULOS: $LABDIR/labels-$PROTO-emu.csv"
