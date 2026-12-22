#!/bin/bash
# =====================================================================
# D2 completo, XRCE + Zenoh JUNTOS, paralelizado em fatias com barreira comum:
# todas as stacks dos dois protocolos sobem, esperam, e começam no MESMO T0.
#
#   [SLICES_RUN=a-b] [SETUP_JOBS=4] d2_full.sh <span_h> <N> <base_dir>
#
# Ex.: rodada completa em ~1 h:  ./d2_full.sh 36 36 rodada-final
#      teste (9 h virtuais, 72 stacks de 15 min):  SLICES_RUN=1-36 ./d2_full.sh 36 144 capacidade/n72
# Registra em <base>/tempos.log: subida, T0, fim da captura, fim do processamento;
# e em <base>/stats.log: containers, load e RAM livre a cada 30 s.
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SPAN=${1:?span_h}; N=${2:?N}; BASE=${3:?base_dir}
mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
GO="$BASE/T0.go"; rm -f "$GO" "$BASE"/*/READY
ts() { date -u '+%F %T'; }
echo "inicio_subida $(ts)" > "$BASE/tempos.log"
( while sleep 30; do echo "$(date -u +%T) containers=$(docker ps -q | wc -l) load=$(cut -d' ' -f1 /proc/loadavg) ram_livre_MB=$(free -m | awk 'NR==2{print $7}')"; done ) > "$BASE/stats.log" 2>&1 &
SP=$!
trap 'kill $SP 2>/dev/null || true' EXIT

pids=()
for P in xrce zenoh; do
    GO_EXTERNAL=1 GO_FILE="$GO" "$HERE/d2_sliced.sh" "$P" AUTO "$SPAN" "$N" "$BASE/$P" > "$BASE/$P.log" 2>&1 &
    pids+=($!)
done
# barreira comum: as duas bases prontas -> T0 = agora + 60 s (relógio do Docker)
until [ -f "$BASE/xrce/READY" ] && [ -f "$BASE/zenoh/READY" ]; do sleep 5; done
python3 -c "import datetime as d,sys;print(d.datetime.fromtimestamp(int(sys.argv[1])+60, d.UTC).strftime('%Y-%m-%d %H:%M:%S'))" \
    "$(docker run --rm --net=host nicolaka/netshoot date -u +%s)" > "$GO"
echo "stacks_prontas $(ts)" >> "$BASE/tempos.log"
echo "T0 $(cat "$GO")" >> "$BASE/tempos.log"
wait "${pids[@]}"   # só as duas rodadas (o laço de estatísticas é infinito)
echo "fim $(ts)" >> "$BASE/tempos.log"
"$HERE/write_manifest.sh" "$BASE" || true   # registro da rodada (imagens, cronograma, variáveis)
cat "$BASE/tempos.log"; tail -n 3 "$BASE/xrce.log" "$BASE/zenoh.log"
