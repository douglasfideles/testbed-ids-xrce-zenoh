#!/bin/bash
# Lança/retoma a rodada D2-wifi v3 (03/12/2026), idempotente: mesma rodada de 02/12 (36 h, 12 fatias por protocolo,
# 6 por vez) com três ajustes na emulação, todos medidos no D1:
#   1. DF_DOWNLINK: atraso de descida AP->nós só nas janelas de discovery_flood (reconexões dos nós);
#   2. BROKER_IP2_OCT: 2º IPv4 do broker (.110), como o Raspberry Pi;
#   3. BROKER_MACHINE_ID + BROKER_MIN_PID: anúncio RTPS do Agent com o mesmo conteúdo do D1 (592 B).
# Base nova (a rodada de 02/12, em ~/runs/d2-wifi, não é tocada). DF_DOWNLINK_ZENOH vazio = Zenoh sem o atraso.
BASE=~/runs/d2-wifi-v3
D2=~/testbed-d2wifi/d2-emulation
CFG=~/runs/d2-wifi-v3.env
mkdir -p "$BASE"
[ -s "$CFG" ] || { echo "falta $CFG (variáveis da rodada)"; exit 1; }
if pgrep -f "d2_wifi_full.sh 36 12" >/dev/null; then echo "já rodando"; exit 0; fi
done=$(ls "$BASE"/{xrce,zenoh}/slice*/DONE 2>/dev/null | wc -l)
if [ "$done" -ge 24 ] && grep -q "^fim_processamento" "$BASE/tempos.log" 2>/dev/null; then echo "completo ($done/24) — nada a fazer"; exit 0; fi
cd "$D2"
echo "$(date -u +%FT%T) lançando/retomando (DONE=$done/24)" >> "$BASE/resume.log"
cp -f "$CFG" "$BASE/rodada.env"
set -a; . "$CFG"; set +a
nohup setsid env SLICES_PARALLEL=6 "$D2/wifi/d2_wifi_full.sh" 36 12 "$BASE" >> "$BASE/run.out" 2>&1 < /dev/null &
echo "lançado pid=$!"
