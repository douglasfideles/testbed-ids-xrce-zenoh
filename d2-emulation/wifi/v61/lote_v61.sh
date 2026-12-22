#!/bin/bash
# =====================================================================
# lote_v61.sh <dir> <specfile> — piloto v6.1 do Benign do Zenoh (docs/v6/ADENDO-v6.1.md, seções 2, 3 e 5).
#
# Igual ao lote.sh dos pilotos da Fase 2 (fatias-piloto em paralelo, sentinela de congelamento, limpeza antes e
# depois), com uma diferença: as fatias rodam numa CÓPIA SOMBRA do repositório, a única que recebe o
# topo_wifi.v61.patch (imagem do nó trocável e repasse de ZP_TCP_EOR / ZP_TCP_SNDBUF). O repositório congelado
# não muda. A fatia cujo nome começa com "base" roda no repositório congelado (controle).
# specfile: "<cenario.env> <subdir> <slice_id> <spec> [VAR=valor ...]"
#
# Preparação (uma vez, com o host sem captura): PREP=1 lote_v61.sh <dir> <specfile>
#   copia o repositório para a sombra, aplica o patch e constrói a imagem d2/node_zenohpico:v61.
# =====================================================================
set -u
REPO=/root/testbed-d2wifi; W=$REPO/d2-emulation/wifi; BIN=/root/runs/v6/pilotos/bin
SH=${SHADOW:-/root/runs/v6/pilotos/V61/shadow}
D=${1:?dir}; SPECF=${2:?specfile}; mkdir -p "$D"; cd $REPO || exit 1
[ -z "$(pgrep -f 'topo_wifi[.]py')" ] || { echo "há fatia rodando; não começo"; exit 1; }

if [ "${PREP:-0}" = 1 ] || [ ! -f "$SH/d2-emulation/wifi/topo_wifi.py" ]; then
  mkdir -p "$SH"
  for d in attacks configs d2-emulation docs firmware processing services; do
    [ -d "$REPO/$d" ] && rsync -a --delete --exclude 'datasets-*' --exclude '*.pcap' "$REPO/$d" "$SH/"
  done
  ( cd "$SH" && patch -p1 --no-backup-if-mismatch < "$REPO/d2-emulation/wifi/v61/topo_wifi.v61.patch" ) || { echo "patch falhou na sombra"; exit 1; }
  python3 -m py_compile "$SH/d2-emulation/wifi/topo_wifi.py" || { echo "topo_wifi.py da sombra não compila"; exit 1; }
  docker build -q -t d2/node_zenohpico:v61 "$REPO/d2-emulation/images/node_zenohpico/v61" || { echo "build da imagem v61 falhou"; exit 1; }
  { echo "# $(date -u '+%F %T') UTC"
    md5sum "$REPO/d2-emulation/wifi/topo_wifi.py" "$SH/d2-emulation/wifi/topo_wifi.py" "$REPO/d2-emulation/wifi/v61/topo_wifi.v61.patch" \
           "$REPO/d2-emulation/images/node_zenohpico/v61/zp_tcp_v61.patch" "$REPO/d2-emulation/images/node_zenohpico/v61/Dockerfile"
    docker images --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep node_zenohpico
    diff -rq "$REPO/d2-emulation" "$SH/d2-emulation" -x '__pycache__' | head -n 20; } > "$D/PREP.txt" 2>&1
  cat "$D/PREP.txt"
  [ "${PREP:-0}" = 1 ] && exit 0
fi

bash $W/wifi_cleanup_all.sh > "$D/cleanup-antes.log" 2>&1 || { echo "limpeza recusada"; exit 1; }
nohup setsid bash $W/sentinel_stall.sh "$D/stall.jsonl" $$ > /dev/null 2>&1 < /dev/null &
bash $W/vps_stats.sh "$D/vps.txt" & VS=$!
pids=()
while read -r scn sub sid spec rest; do
  [ -z "${scn:-}" ] && continue; case "$scn" in \#*) continue;; esac
  case "$sub" in base*) R=$REPO;; *) R=$SH;; esac
  # o cenário é sempre o do repositório congelado (só é lido)
  # shellcheck disable=SC2086
  REPO=$R bash $BIN/piloto_v6.sh "$W/scenarios/v6/$scn" "$D/$sub" "$sid" "$spec" $rest > "$D/$sub.launch.log" 2>&1 &
  pids+=($!); sleep 4
done < "$SPECF"
for p in "${pids[@]}"; do wait "$p"; done
kill $VS 2>/dev/null
date -u '+%F %T' > "$D/CAPTURA_DONE"
sleep 70   # deixa a sentinela fechar o bloco que contém o fim das fatias
touch "$D/stall.jsonl.stop"
bash $W/wifi_cleanup_all.sh > "$D/cleanup-depois.log" 2>&1 || echo "limpeza final recusada (outra fatia rodando)" >> "$D/cleanup-depois.log"

# processamento e análise (host já sem captura)
for sub in $(grep -vE '^\s*(#|$)' "$SPECF" | awk '{print $2}'); do
  L="$D/$sub"
  RUNDIR="$L" IPB=10.0.1 PAD_FRAMES=1 DATA_SUB=data-pad nice bash $REPO/d2-emulation/process_emu.sh zenoh > "$L/process.log" 2>&1; echo "PROC $? $sub"
  bash $BIN/accept_piloto.sh zenoh "$L" "$D/stall.jsonl" > "$L/accept.log" 2>&1; echo "ACEITE $(tail -n 1 "$L/accept.log" | cut -c1-200)"
  docker run --rm --cpus 2 --network none -v "$D":"$D" -v "$REPO/d2-emulation/wifi/v61":/v61:ro --entrypoint python3 d2/analysis \
    /v61/analisa_piloto_v61.py --piloto "$L/data-pad/dataset-zenoh-emu.csv" --nome "$sub" --out "$L/analise-v61.json" 2>&1 | tee -a "$D/RESUMO.txt"
done
echo FIM > "$D/DONE"
