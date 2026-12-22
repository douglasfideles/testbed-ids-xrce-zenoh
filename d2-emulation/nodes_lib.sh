#!/bin/bash
# =====================================================================
# Nós-espelho do D2/D3 — incluído (source) por run_campaign.sh e benign_test.sh.
# Exige: PROTO PFX NET IPB BROKER_IP K TRACES.
#
# NNODES (default 3 = D1/D2): nós 1-3 têm os IPs e traces do D1 (são os nós "de zoom" do
# D3, comparados com os reais). Nós 4..N ocupam os octetos livres da /24 em ordem
# (2, 3, 4, ... sem o gateway .1, o broker .101, o atacante .102 e os IPs do D1), com o
# trace node((id-1)%4+1).csv. Máx. 251 nós: a /24 é a rede que o HostDiscovery varre no
# D1; uma sub-rede maior mudaria o próprio ataque (varredura 4x maior numa /22).
# NODE_JOBS (default 8): docker run simultâneos quando NNODES > 3.
# =====================================================================
NNODES=${NNODES:-3}
NODE_JOBS=${NODE_JOBS:-8}

node_octets() {   # <xrce|zenoh> <N> -> N octetos, um por linha, na ordem do node_id
    local n=$2 o
    local -a out
    if [ "$1" = xrce ]; then out=(103 109 105); else out=(107 104 109); fi   # = D1
    local skip=" 1 101 102 ${out[*]} "
    for o in $(seq 2 254); do
        [ "${#out[@]}" -ge "$n" ] && break
        [[ "$skip" == *" $o "* ]] || out+=("$o")
    done
    [ "${#out[@]}" -ge "$n" ] || { echo "ERRO: NNODES=$n passa do máximo da /24 (251)" >&2; return 1; }
    printf '%s\n' "${out[@]:0:$n}"
}

node_names() { local i; for i in $(seq 1 "$NNODES"); do echo "$PFX-node$i"; done; }

start_node() {   # <node_id> <ip>
    local n=$1 ip=$2 tr="$TRACES/node$(( (n - 1) % 4 + 1 )).csv"
    # NODE_SYSCTLS (opcional, cenário D2-cal): sysctls do namespace de rede dos nós, separados
    # por espaço. Ex.: "net.ipv4.tcp_timestamps=0" tira a opção de timestamp TCP (12 B por
    # pacote) que o lwIP do ESP32 não usa. NÃO TESTADO (Docker desligado em 26/11/2026).
    local sy=() s_; for s_ in ${NODE_SYSCTLS:-}; do sy+=(--sysctl "$s_"); done
    local cap=(); [ -n "${NET_IMPAIR:-}" ] && cap=(--cap-add NET_ADMIN)
    if [ "$PROTO" = xrce ]; then
        docker run -d --restart on-failure ${sy[@]+"${sy[@]}"} ${cap[@]+"${cap[@]}"} --name "$PFX-node$n" --network "$NET" --ip "$ip" \
            -e NODE_ID="$n" -e TIME_SCALE="$K" -e AGENT_IP="$BROKER_IP" -e AGENT_PORT=8888 \
            -v "$tr":/trace.csv:ro d2/node_xrce mirror_xrce >/dev/null
    else
        docker run -d --restart on-failure ${sy[@]+"${sy[@]}"} ${cap[@]+"${cap[@]}"} --name "$PFX-node$n" --network "$NET" --ip "$ip" \
            -e NODE_ID="$n" -e TIME_SCALE="$K" -e ROUTER_IP="$BROKER_IP" -e ZENOH_PORT=7447 \
            -v "$tr":/trace.csv:ro d2/node_zenohpico mirror_zenoh >/dev/null   # zenoh-pico 1.10.1 = ESP32
    fi
}

start_nodes() {
    local octs n=0 o try up running
    octs=$(node_octets "$PROTO" "$NNODES") || return 1
    if [ "$NNODES" -le 3 ]; then   # stack D1/D2: em sequência, como sempre
        for o in $octs; do
            n=$((n + 1)); echo "*** nó $PROTO node_id=$n em $IPB.$o..."; start_node $n "$IPB.$o"
        done
        return
    fi
    echo "*** $NNODES nós $PROTO (até $NODE_JOBS docker run simultâneos)..."
    local t0=$SECONDS
    for o in $octs; do
        n=$((n + 1))
        start_node $n "$IPB.$o" &
        while [ "$(jobs -rp | wc -l)" -ge "$NODE_JOBS" ]; do wait -n || true; done
    done
    wait
    # docker run pode falhar sob carga: recria os que não estão rodando (até 3 vezes)
    for try in 1 2 3; do
        running=$(docker ps --format '{{.Names}}')
        up=$(grep -c "^$PFX-node[0-9]*$" <<<"$running" || true)
        [ "$up" -ge "$NNODES" ] && break
        echo "*** $up/$NNODES nós no ar — recriando os que faltam (tentativa $try)..."
        n=0
        for o in $octs; do
            n=$((n + 1))
            grep -qx "$PFX-node$n" <<<"$running" && continue
            docker rm -f "$PFX-node$n" >/dev/null 2>&1 || true
            start_node $n "$IPB.$o" || true
        done
    done
    echo "*** $up/$NNODES nós $PROTO no ar em $((SECONDS - t0))s"
}
