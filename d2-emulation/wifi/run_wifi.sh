#!/bin/bash
# =====================================================================
# D2-wifi — sobe UMA BSS 802.11 (Mininet-WiFi) para 1 protocolo e roda a campanha, reusando
# gen_campaign_emu.sh (cronograma), orchestrator_emu.py (ataques) e process_emu.sh (dataset).
# Rodar como root (o Mininet-WiFi exige).
#
#   [BASE_CAMPAIGN_DIR=../configs/frozen] [ZENOH_UDP=0] [DHCP=1] [WIFI_*=...] [SLICE=i/n]
#   [NAME_PREFIX=s3- SLICE_ID=3] [GO_FILE=<barreira>] [CAMPAIGN_FILE=<yaml pronto>]
#   [PILOT=1 PILOT_MIN=0.5] [NO_PROCESS=1] wifi/run_wifi.sh <xrce|zenoh> <"AAAA-MM-DD HH:MM:SS"|AUTO> [span_h]
#
# T0:  data/hora UTC do início; AUTO = barreira (GO_FILE): a fatia sobe, avisa que está pronta
#      (RUNDIR/READY) e espera o lançador escrever o T0 comum no GO_FILE.
# span_h=36 (fiel) usa o cronograma congelado via BASE_CAMPAIGN_DIR. Saídas em RUNDIR
# (default: wifi/runs/<proto>): capture/<proto>.pcap, labels/, data/dataset-<proto>-emu.csv.
# Várias fatias ao mesmo tempo: uma chamada por fatia, cada uma com RUNDIR, NAME_PREFIX e
# SLICE_ID próprios (ver d2_wifi_full.sh e o cabeçalho de topo_wifi.py).
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)       # .../d2-emulation/wifi
D2=$(dirname "$HERE")                      # .../d2-emulation
PROTO=${1:?xrce|zenoh}; T0=${2:?'T0 "AAAA-MM-DD HH:MM:SS" ou AUTO'}; SPAN=${3:-36}
export IPB=${IPB:-10.0.0}
export RUNDIR=${RUNDIR:-$HERE/runs/$PROTO}
mkdir -p "$RUNDIR/capture" "$RUNDIR/campaigns"
rm -f "$RUNDIR/READY" "$RUNDIR/INVALID"

[ "$(id -u)" = 0 ] || { echo "ERRO: rode como root (Mininet-WiFi exige)"; exit 1; }
python3 -c "import containernet.net, mn_wifi.net" 2>/dev/null || {
    echo "ERRO: Mininet-WiFi/Containernet não instalados — rode wifi/setup_vps.sh"; exit 1; }

# Latência residual no atacante (netem): o meio 802.11 emulado já dá ~1,16 ms de RTT mediano de
# handshake (medido no piloto); o D1 mede 1,69 ms. A diferença (hardware real: SDIO do Orange,
# encaminhamento do roteador) entra aqui. 0 desliga. (No D2 bridge o valor era 1,7: lá o meio é ~0.)
export WIFI_RTT_MS=${WIFI_RTT_MS:-0.33}

CAMP=""; T0ARG=""
echo "*** [1/3] campanha ($PROTO, T0=$T0, span=${SPAN}h, fatia ${SLICE:-1/1})..."
if [ -n "${CAMPAIGN_FILE:-}" ]; then
    # campanha pronta (ex.: piloto). Não regera.
    CAMP="$RUNDIR/campaigns/campaign-$PROTO-emu.yaml"
    cp -f "$CAMPAIGN_FILE" "$CAMP"
    cp -f "$CAMPAIGN_FILE" "$RUNDIR/capture/$PROTO.campaign.yaml"   # process_emu.sh (piloto não tem t0_virtual -> sem reescala)
    echo "    -> (fornecida) $CAMP"
elif [ "$T0" = "AUTO" ]; then
    [ -n "${GO_FILE:-}" ] || { echo "ERRO: T0=AUTO exige GO_FILE"; exit 1; }
    echo "    -> gerada depois da barreira ($GO_FILE)"
else
    T0ARG="$T0"; echo "    -> gerada pela topologia com T0=$T0"
fi

echo "*** [2/3] topologia Wi-Fi + campanha..."
PROTO="$PROTO" CAMPAIGN="$CAMP" T0="$T0ARG" GO_FILE="${GO_FILE:-}" SPAN="$SPAN" SLICE="${SLICE:-1/1}" \
    RUNDIR="$RUNDIR" IPB="$IPB" \
    ZENOH_UDP="${ZENOH_UDP:-0}" DHCP="${DHCP:-1}" DHCP_LEASE="${DHCP_LEASE:-30}" \
    WIFI_MEDIUM="${WIFI_MEDIUM:-interference}" WIFI_EXP="${WIFI_EXP:-3.5}" \
    WIFI_ERROR_PROB="${WIFI_ERROR_PROB:-0}" NODE_SYSCTLS="${NODE_SYSCTLS:-net.ipv4.tcp_timestamps=0}" \
    NAME_PREFIX="${NAME_PREFIX:-}" SLICE_ID="${SLICE_ID:-0}" SSID="${SSID:-}" NNODES="${NNODES:-3}" \
    PILOT="${PILOT:-}" PILOT_MIN="${PILOT_MIN:-0.5}" TRACES="${TRACES:-}" \
    python3 "$HERE/topo_wifi.py"

if [ -z "${NO_PROCESS:-}" ]; then
    echo "*** [3/3] processamento (nfstream + rótulos) = MESMO pipeline do D1/D2..."
    RUNDIR="$RUNDIR" IPB="$IPB" "$D2/process_emu.sh" "$PROTO"
else
    echo "*** [3/3] processamento pulado (NO_PROCESS=1)"
fi
echo "*** pronto: $RUNDIR"
