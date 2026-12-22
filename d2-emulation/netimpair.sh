#!/bin/bash
# =====================================================================
# Imperfeição de rede LOCAL (sem hwsim): aplica netem (atraso+jitter+perda) e, opcional, tbf
# (teto de taxa) na eth0 dos contêineres do D2 bridge, DENTRO de cada container (precisa de
# --cap-add NET_ADMIN; sem root do host). Sourced por run_campaign.sh quando NET_IMPAIR=1.
#
# LIMITAÇÃO (documentar no paper): netem/tbf por interface NÃO modela contenção de meio
# compartilhado (flood de um nó derrubando o tráfego legítimo de outro) — isso só o 802.11 real
# (hwsim) faz. Aqui fechamos atraso/jitter/perda-independente/taxa e (com tcp_timestamps=0) o
# tamanho do pacote. O atacante é tratado pelo próprio orchestrator_emu.py (egress_root), então
# NÃO o impactamos aqui para não haver conflito de qdisc.
#
# Knobs (env): NET_DELAY_MS (def 0.85 = metade do RTT 1,7 ms do D1), NET_JITTER_MS (def 0.3),
#   NET_LOSS_PCT (def 0), NET_RATE_NODE (def "", ex. "8mbit"), NET_RATE_BROKER (def "", ex. "12mbit").
# =====================================================================
NET_DELAY_MS=${NET_DELAY_MS:-0.85}
NET_JITTER_MS=${NET_JITTER_MS:-0.3}
NET_LOSS_PCT=${NET_LOSS_PCT:-0}
NET_RATE_NODE=${NET_RATE_NODE:-}
NET_RATE_BROKER=${NET_RATE_BROKER:-}

_impair_one() {   # <container> <rate|"">
    local c=$1 rate=$2
    local nd="delay ${NET_DELAY_MS}ms ${NET_JITTER_MS}ms"
    local lo=""; [ "${NET_LOSS_PCT}" != "0" ] && lo="loss ${NET_LOSS_PCT}%"
    if [ -n "$rate" ]; then
        docker exec "$c" tc qdisc add dev eth0 root handle 1: tbf rate "$rate" burst 32kbit latency 50ms 2>/dev/null \
          && docker exec "$c" tc qdisc add dev eth0 parent 1:1 handle 10: netem $nd $lo 2>/dev/null \
          && echo "   impair $c: tbf $rate + netem $nd $lo" \
          || echo "   AVISO: impair $c falhou (NET_ADMIN?)"
    else
        docker exec "$c" tc qdisc add dev eth0 root handle 10: netem $nd $lo 2>/dev/null \
          && echo "   impair $c: netem $nd $lo" \
          || echo "   AVISO: impair $c falhou (NET_ADMIN?)"
    fi
}

_impair_broker() {   # o broker eclipse/zenoh NÃO tem tc; o sink compartilha o netns do broker
    # e tem tc (iproute2). Tenta no broker; se faltar tc, cai no sink (mesmo netns = mesma eth0).
    if docker exec "$PFX-broker" sh -c 'command -v tc >/dev/null 2>&1'; then
        _impair_one "$PFX-broker" "$NET_RATE_BROKER"
    elif docker ps --format '{{.Names}}' | grep -qx "$PFX-sink"; then
        echo "   (broker sem tc; aplicando pelo sink, mesmo netns)"
        _impair_one "$PFX-sink" "$NET_RATE_BROKER"
    else
        echo "   AVISO: broker sem tc e sem sink — impair de broker pulado (nós seguem impactados)"
    fi
}

apply_impair() {   # usa PFX e NNODES do run_campaign.sh
    echo "*** imperfeição de rede (netem/tbf) nos nós + broker (atacante = orchestrator)..."
    _impair_broker
    local i
    for i in $(seq 1 "${NNODES:-3}"); do _impair_one "$PFX-node$i" "$NET_RATE_NODE"; done
}
