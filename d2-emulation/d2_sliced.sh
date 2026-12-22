#!/bin/bash
# =====================================================================
# Rodada D2 PARALELIZADA EM FATIAS: o trecho virtual [T0v, T0v+span) é dividido em N
# fatias, e cada uma roda AO MESMO TEMPO, em tempo real (k=1), numa stack Docker isolada
# (broker + 3 nós + atacante + captura próprios). Cada broker vê a mesma carga do D1
# (nada é acelerado); o ganho de tempo vem só do paralelismo: span/N de relógio.
#
#   [SLICES_RUN="a-b"] d2_sliced.sh <xrce|zenoh> "<T0 real UTC>"|AUTO <span_h> <N> [base_dir]
#
# T0=AUTO (recomendado com muitas fatias): barreira — cada stack sobe e espera; o T0 comum é
# marcado só quando TODAS estão prontas (GO_FILE). Ver d2_full.sh (XRCE+Zenoh juntos).
#
# SETUP_JOBS (padrão 4): quantas stacks sobem containers ao mesmo tempo.
# SLICES_RUN (teste): roda só as fatias a..b das N (ex.: N=144 e SLICES_RUN=1-36 = as
# primeiras 9 h do cronograma de 36 h, em fatias de 15 min, com a densidade real).
#
# Fatia i: RUNDIR=<base>/slice<i>, IPs $IPB_i.x (XRCE 10.1.i / Zenoh 10.2.i). No fim, cada
# fatia é processada (reescala = deslocamento para o seu trecho virtual + recorte do
# aquecimento) e os datasets são concatenados em <base>/data/dataset-<proto>-emu.csv, com os
# IPs normalizados para 10.0.0.x (XRCE) / 10.0.1.x (Zenoh), como numa stack única.
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PROTO=${1:?xrce|zenoh}; T0=${2:?T0}; SPAN=${3:?span_h}; N=${4:?N}
BASE=${5:-$HERE/sliced-$PROTO}
mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)   # absoluto (docker -v exige)
mkdir -p "$BASE/data"
[ "$PROTO" = "xrce" ] && { OCT=1; NORM=10.0.0; } || { OCT=2; NORM=10.0.1; }

RUN=${SLICES_RUN:-1-$N}; FIRST=${RUN%-*}; LAST=${RUN#*-}
rm -f "$BASE/READY"
if [ "$T0" = "AUTO" ]; then export GO_FILE=${GO_FILE:-$BASE/T0.go}; [ -n "${GO_EXTERNAL:-}" ] || rm -f "$GO_FILE"; fi
# SUBIDA ESCALONADA: no máx. SETUP_JOBS stacks subindo containers ao mesmo tempo. Com 72
# stacks subindo juntas (04/11) o Docker Desktop levou >7 min por `docker run` e o T0 passou.
# Uma stack está "pronta" quando o run.log mostra o atacante esperando o T0.
SETUP_JOBS=${SETUP_JOBS:-4}
subindo() { local c=0 j; for j in "${launched[@]}"; do
    grep -q "stack pronta\|atacante em" "$BASE/slice$j/run.log" 2>/dev/null || grep -q "FALHOU\|ERRO" "$BASE/slice$j/run.log" 2>/dev/null || c=$((c+1)); done; echo $c; }
launched=()
pids=()
for i in $(seq "$FIRST" "$LAST"); do
    while [ "$(subindo)" -ge "$SETUP_JOBS" ]; do sleep 2; done
    mkdir -p "$BASE/slice$i"
    launched+=("$i")
    NO_PROCESS=1 SLICE="$i/$N" RUNDIR="$BASE/slice$i" PFX="s$i-$PROTO" NET="snet$i-$PROTO" IPB="10.$OCT.$i" \
        "$HERE/d2_run.sh" "$PROTO" "$T0" "$SPAN" > "$BASE/slice$i/run.log" 2>&1 &
    pids+=($!)
done
while [ "$(subindo)" -gt 0 ]; do sleep 2; done
# T0=AUTO (barreira): as stacks já subiram e esperam o GO_FILE. Sem GO_EXTERNAL, este script
# marca o T0 = agora + 60 s (relógio do Docker); com GO_EXTERNAL=1 quem marca é o chamador
# (ex.: XRCE e Zenoh juntos), que espera o arquivo READY das duas bases.
touch "$BASE/READY"
if [ "$T0" = "AUTO" ]; then
    if [ -z "${GO_EXTERNAL:-}" ]; then
        python3 -c "import datetime as d,sys;print(d.datetime.fromtimestamp(int(sys.argv[1])+60, d.UTC).strftime('%Y-%m-%d %H:%M:%S'))" \
            "$(docker run --rm --net=host nicolaka/netshoot date -u +%s)" > "$GO_FILE"
    fi
    while [ ! -s "$GO_FILE" ]; do sleep 2; done
    T0=$(cat "$GO_FILE")
fi
T0S=$(python3 -c "import datetime as d,sys;print(int(d.datetime.strptime(sys.argv[1],'%Y-%m-%d %H:%M:%S').replace(tzinfo=d.timezone.utc).timestamp()))" "$T0")
NOWS=$(docker run --rm --net=host nicolaka/netshoot date -u +%s)
echo "*** $(( LAST - FIRST + 1 )) stacks prontas; faltam $(( T0S - NOWS ))s para o T0 ($T0 UTC)"
[ $(( T0S - NOWS )) -ge 0 ] || echo "*** AVISO: T0 já passou — janelas iniciais podem ser PULADAS (aumente a folga do T0)"
fail=0
for i in "${!pids[@]}"; do wait "${pids[$i]}" || { echo "fatia $((i+1)) FALHOU (ver $BASE/slice$((i+1))/run.log)"; fail=1; }; done
for i in $(seq "$FIRST" "$LAST"); do docker network rm "snet$i-$PROTO" >/dev/null 2>&1 || true; done
[ $fail = 0 ] || exit 1

# processamento (reescala + nfstream + rotulagem) com no máx. PROC_JOBS fatias por vez:
# N nfstream simultâneos estourariam a RAM.
export HERE PROTO BASE OCT
seq "$FIRST" "$LAST" | xargs -P "${PROC_JOBS:-4}" -I{} bash -c \
    'RUNDIR="$BASE/slice{}" IPB="10.$OCT.{}" "$HERE/process_emu.sh" "$PROTO" >> "$BASE/slice{}/run.log" 2>&1 \
     || echo "fatia {} processamento FALHOU"'

python3 - "$BASE" "$PROTO" "$FIRST" "$LAST" "$OCT" "$NORM" <<'EOF'
import csv, sys
base, proto, first, last, oct_, norm = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6]
out = open("%s/data/dataset-%s-emu.csv" % (base, proto), "w", newline="")
w = None; tot = 0
for i in range(first, last + 1):
    pre = "10.%s.%d." % (oct_, i)
    for r in csv.DictReader(open("%s/slice%d/data/dataset-%s-emu.csv" % (base, i, proto))):
        for c in ("src_ip", "dst_ip"):
            if r[c].startswith(pre): r[c] = norm + "." + r[c][len(pre):]
        r["fatia"] = i
        if w is None:
            w = csv.DictWriter(out, fieldnames=list(r.keys())); w.writeheader()
        w.writerow(r); tot += 1
print("*** dataset (fatias %d-%d, %d fluxos): %s/data/dataset-%s-emu.csv" % (first, last, tot, base, proto))
EOF
