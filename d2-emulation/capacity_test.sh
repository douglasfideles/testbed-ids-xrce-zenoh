#!/bin/bash
# =====================================================================
# Teste de CAPACIDADE do D2 (pior caso): N stacks idênticas rodando AO MESMO TEMPO o MESMO
# cronograma curto (8 janelas, 1 por classe), de modo que todas as janelas pesadas
# coincidem. Metade XRCE, metade Zenoh. Mede quanto cada classe perde por contenção de
# CPU contra a referência (N=2: 1 XRCE + 1 Zenoh).
#
#   capacity_test.sh <N_total> [span_h=0.27] [base_dir]
#
# Saída: <base>/n<N>/{xrce,zenoh}<i>/data/dataset-*.csv e docker_stats.log (amostras de CPU/RAM).
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
N=${1:?N total de stacks}; SPAN=${2:-0.27}
BASE=${3:-$HERE/capacidade}; mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
OUT="$BASE/n$N"; rm -rf "$OUT"; mkdir -p "$OUT"
HALF=$(( (N + 1) / 2 ))
NOW=$(docker run --rm --net=host nicolaka/netshoot date -u +%s)
T0=$(python3 -c "import datetime as d,sys;print(d.datetime.fromtimestamp(int(sys.argv[1])+150, d.UTC).strftime('%Y-%m-%d %H:%M:%S'))" "$NOW")
echo "N=$N ($HALF XRCE + $((N - HALF)) Zenoh), T0=$T0 UTC, span=${SPAN}h"

pids=()
for i in $(seq 1 "$N"); do
    if [ "$i" -le "$HALF" ]; then P=xrce; j=$i; OCT=3; else P=zenoh; j=$((i - HALF)); OCT=4; fi
    D="$OUT/$P$j"; mkdir -p "$D"
    T0V="2026-01-01 00:00:00" RUNDIR="$D" PFX="c$N-$P$j" NET="cnet$N-$P$j" IPB="10.$OCT.$j" \
        "$HERE/d2_run.sh" "$P" "$T0" "$SPAN" > "$D/run.log" 2>&1 &
    pids+=($!)
done
# amostra CPU/RAM dos containers a cada 20 s enquanto rodam
( while sleep 20; do echo "## $(date -u +%T)"; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' 2>/dev/null | grep "^c$N-"; done ) > "$OUT/docker_stats.log" 2>&1 &
SP=$!
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=1; done
kill $SP 2>/dev/null || true
for i in $(seq 1 "$N"); do
    if [ "$i" -le "$HALF" ]; then P=xrce; j=$i; else P=zenoh; j=$((i - HALF)); fi
    docker network rm "cnet$N-$P$j" >/dev/null 2>&1 || true
done
echo "fim N=$N (falhas: $fail)"
