#!/bin/bash
# =====================================================================
# Rodada D2 ponta-a-ponta para UM protocolo: campanha emulada -> pcap ->
# dataset rotulado. Encapsula run_campaign.sh + process_emu.sh.
#
#   # fidelidade total (24h, espelho do D1) — rode em background (~1 dia/protocolo):
#   ./d2_run.sh xrce  "$(date -d '+1 min' '+%Y-%m-%d %H:%M:%S')" 24
#   ./d2_run.sh zenoh "$(date -d '+1 min' '+%Y-%m-%d %H:%M:%S')" 24
#
#   # validação rápida (comprimida): SPAN pequeno + janelas curtas via PILOT
#   PILOT=1 PILOT_MIN=0.3 ./d2_run.sh xrce "$(date '+%Y-%m-%d %H:%M:%S')" 1
#
# PILOT=1 (env) roda as janelas em sequência AGORA (ignora horários), com
# PILOT_MIN minutos cada — útil p/ smoke test de todas as classes.
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PROTO=${1:?xrce|zenoh}; T0=${2:?'T0 "AAAA-MM-DD HH:MM:SS"'}; SPAN=${3:-24}

echo "######## D2 $PROTO — campanha ########"
PILOT="${PILOT:-}" PILOT_MIN="${PILOT_MIN:-1}" "$HERE/run_campaign.sh" "$PROTO" "$T0" "$SPAN"

# NO_PROCESS=1: só captura (o d2_sliced.sh processa as fatias depois, com concorrência limitada)
[ -n "${NO_PROCESS:-}" ] && { echo "######## D2 $PROTO — captura concluída (processamento adiado) ########"; exit 0; }
echo "######## D2 $PROTO — processamento ########"
"$HERE/process_emu.sh" "$PROTO"
echo "######## D2 $PROTO — concluído ########"
