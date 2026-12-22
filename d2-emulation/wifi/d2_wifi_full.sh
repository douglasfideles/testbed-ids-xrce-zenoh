#!/bin/bash
# =====================================================================
# D2-wifi COMPLETO: campanha dos DOIS protocolos (XRCE e Zenoh) em Wi-Fi 802.11 emulado
# (Mininet-WiFi + hwsim + wmediumd), em FATIAS PARALELAS. Rodar como root, em máquina DEDICADA.
#
#   [SLICES_PARALLEL=6] [JOBS="xrce:1-12 zenoh:1-12"] [DHCP=1] [ZENOH_UDP=0] [WIFI_RTT_MS=0.55]
#   [PROC_JOBS=3] [NO_PROCESS=1] [MAX_TRIES=2]   d2_wifi_full.sh <span_h> <N> <base_dir>
#
# Como no D2 bridge (d2_full.sh), o trecho virtual de <span_h> horas de cada protocolo é dividido
# em N fatias iguais; cada fatia é uma BSS completa (AP + broker + 3 nós + atacante) rodando em
# TEMPO REAL. A diferença: aqui só cabem SLICES_PARALLEL BSSs ao mesmo tempo na máquina, então as
# 2N fatias rodam em LOTES. Em cada lote: as fatias sobem (uma por vez nos rádios), avisam que
# estão prontas, recebem um T0 comum (barreira) e capturam [T0, T0 + span/N). Cada fatia tem o
# seu meio sem fio isolado (netns/netgroup e wmediumd próprios — ver topo_wifi.py).
#
# Relógio: lotes x (span/N h + ~5 min) de captura + processamento no fim.
# Retomada: fatia com arquivo DONE é pulada; rode de novo o mesmo comando para refazer as que
# faltaram. JOBS limita protocolos/fatias (ex.: JOBS="zenoh:7-12").
# Saída = mesmo layout do D2 bridge: <base>/<proto>/slice<i>/{capture,labels,campaigns,data} e
# <base>/<proto>/data/dataset-<proto>-emu.csv (IPs 10.0.0.x XRCE / 10.0.1.x Zenoh).
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
SPAN=${1:?span_h}; N=${2:?N}; BASE=${3:?base_dir}
mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
P=${SLICES_PARALLEL:-6}; MAX_TRIES=${MAX_TRIES:-2}
export BASE_CAMPAIGN_DIR=${BASE_CAMPAIGN_DIR:-$REPO/configs/frozen}
export ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1} WIFI_RTT_MS=${WIFI_RTT_MS:-0.33}
ts() { date -u '+%F %T'; }
say() { echo "$(ts) $*" | tee -a "$BASE/launcher.log"; }
[ "$(id -u)" = 0 ] || { echo "ERRO: rode como root"; exit 1; }
if [ "$SPAN" = 36 ]; then
    for p in xrce zenoh; do
        [ -f "$BASE_CAMPAIGN_DIR/campanha-$p-36h-classic.yaml" ] || { echo "ERRO: falta $BASE_CAMPAIGN_DIR/campanha-$p-36h-classic.yaml"; exit 1; }
    done
fi
sid_of() { [ "$1" = xrce ] && echo "$2" || echo $((100 + $2)); }       # único entre protocolos (<= 255)
ipb_of() { [ "$1" = xrce ] && echo 10.0.0 || echo 10.0.1; }
# (o limite real é SID<=255, validado por fatia ao montar a fila)

# ---- fila: fatias pedidas que ainda não têm DONE ----
queue=()
for spec in ${JOBS:-xrce:1-$N zenoh:1-$N}; do
    pr=${spec%%:*}; rg=${spec#*:}; a=${rg%-*}; b=${rg#*-}
    for i in $(seq "$a" "$b"); do
        [ -f "$BASE/$pr/slice$i/DONE" ] && continue
        [ "$(sid_of "$pr" "$i")" -le 255 ] || { echo "ERRO: $pr fatia $i gera SID>255"; exit 1; }
        queue+=("$pr:$i")
    done
done
declare -A tries
say "### D2-wifi: span=${SPAN}h N=$N P=$P fila=${#queue[@]} fatias DHCP=$DHCP ZENOH_UDP=$ZENOH_UDP WIFI_RTT_MS=$WIFI_RTT_MS"
[ -f "$BASE/tempos.log" ] || echo "inicio $(ts)" > "$BASE/tempos.log"
"$HERE/vps_stats.sh" "$BASE/stats-$(date -u +%m%d-%H%M).txt" & STATS=$!
trap 'kill $STATS 2>/dev/null' EXIT

batch=0
while [ ${#queue[@]} -gt 0 ]; do
    batch=$((batch + 1))
    cur=("${queue[@]:0:$P}"); queue=("${queue[@]:$P}")
    say ">>> lote $batch: ${cur[*]}"
    "$HERE/wifi_cleanup_all.sh" >> "$BASE/launcher.log" 2>&1 || { say "!!! limpeza recusada (fatia rodando?) — abortando"; exit 1; }
    # guarda de memória: cada fatia pede ~0,3 GB na captura; exige folga de P*0,5 GB + 2 GB
    need=$(( P * 500 + 2000 ))
    for _ in $(seq 1 30); do
        avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
        [ "$avail" -ge "$need" ] && break
        say "    aguardando RAM: MemAvailable=${avail}MB < ${need}MB"; sleep 10
    done
    mkdir -p "$BASE/go"; GO="$BASE/go/lote$(date -u +%m%d-%H%M%S).go"; rm -f "$GO"
    declare -A pid=()
    for j in "${cur[@]}"; do
        pr=${j%%:*}; i=${j#*:}; sid=$(sid_of "$pr" "$i"); R="$BASE/$pr/slice$i"
        tries[$j]=$(( ${tries[$j]:-0} + 1 ))
        if [ -d "$R" ]; then rm -rf "$R.anterior"; mv "$R" "$R.anterior"; fi
        mkdir -p "$R"
        GO_FILE="$GO" NAME_PREFIX="s$sid-" SLICE_ID="$sid" SLICE="$i/$N" RUNDIR="$R" IPB="$(ipb_of "$pr")" \
            NO_PROCESS=1 setsid "$HERE/run_wifi.sh" "$pr" AUTO "$SPAN" > "$R/run.log" 2>&1 &
        pid[$j]=$!
        sleep "${STAGGER:-4}"
    done
    # ---- espera todas ficarem prontas (ou caírem) ----
    t_ini=$(date +%s)
    while :; do
        pend=0
        for j in "${cur[@]}"; do
            pr=${j%%:*}; i=${j#*:}
            [ -f "$BASE/$pr/slice$i/READY" ] && continue
            kill -0 "${pid[$j]}" 2>/dev/null && pend=$((pend + 1))
        done
        [ $pend -eq 0 ] && break
        [ $(( $(date +%s) - t_ini )) -gt "${BRINGUP_TIMEOUT:-900}" ] && { say "!!! subida passou do tempo; sigo com as prontas"; break; }
        sleep 3
    done
    nready=0
    for j in "${cur[@]}"; do pr=${j%%:*}; i=${j#*:}; [ -f "$BASE/$pr/slice$i/READY" ] && nready=$((nready + 1)); done
    T0=$(date -u -d "+${T0_MARGIN:-60} seconds" '+%F %T')
    echo "$T0" > "$GO.tmp" && mv "$GO.tmp" "$GO"
    say "    $nready/${#cur[@]} prontas em $(( $(date +%s) - t_ini )) s; T0=$T0 UTC"
    echo "lote$batch T0 $T0 fatias ${cur[*]}" >> "$BASE/tempos.log"
    # ---- captura ----
    for j in "${cur[@]}"; do wait "${pid[$j]}" 2>/dev/null; done
    # ---- aceite por fatia ----
    for j in "${cur[@]}"; do
        pr=${j%%:*}; i=${j#*:}; R="$BASE/$pr/slice$i"
        if "$HERE/accept_slice.sh" "$pr" "$R" >> "$BASE/launcher.log" 2>&1; then
            touch "$R/DONE"; say "    OK   $j  $(cat "$R/ACCEPT" 2>/dev/null)"
        else
            say "    FALHOU $j (tentativa ${tries[$j]})  $(cat "$R/ACCEPT" 2>/dev/null)"
            [ "${tries[$j]}" -lt "$MAX_TRIES" ] && queue+=("$j")
        fi
    done
    echo "lote$batch fim $(ts)" >> "$BASE/tempos.log"
done
"$HERE/wifi_cleanup_all.sh" >> "$BASE/launcher.log" 2>&1
echo "fim_captura $(ts)" >> "$BASE/tempos.log"
kill $STATS 2>/dev/null

# ---- processamento (reescala + nfstream + rótulos), no máx. PROC_JOBS por vez, e junção ----
if [ -z "${NO_PROCESS:-}" ]; then
    export D2 BASE
    for pr in xrce zenoh; do
        [ -d "$BASE/$pr" ] || continue
        export pr IPBP=$(ipb_of "$pr")
        ls -d "$BASE/$pr"/slice*/DONE 2>/dev/null | sed 's#/DONE$##' | while read -r R; do
            [ -s "$R/data/dataset-$pr-emu.csv" ] || echo "$R"
        done | xargs -r -P "${PROC_JOBS:-3}" -I{} bash -c \
            'RUNDIR="{}" IPB="$IPBP" "$D2/process_emu.sh" "$pr" > "{}/process.log" 2>&1 || echo "processamento FALHOU: {}"' \
            | tee -a "$BASE/launcher.log"
        args=(); falta=0
        for i in $(seq 1 "$N"); do
            f="$BASE/$pr/slice$i/data/dataset-$pr-emu.csv"
            if [ -s "$f" ]; then args+=("$i=$f"); else falta=$((falta + 1)); fi
        done
        if [ ${#args[@]} -gt 0 ]; then
            mkdir -p "$BASE/$pr/data"
            python3 "$D2/merge_slices.py" "$pr" "$BASE/$pr/data/dataset-$pr-emu.csv" "${args[@]}" 2>&1 | tee -a "$BASE/launcher.log"
        fi
        [ $falta -eq 0 ] || say "!!! $pr: faltam $falta de $N fatias no dataset (rode de novo para completá-las)"
    done
    echo "fim_processamento $(ts)" >> "$BASE/tempos.log"
fi
SCENARIO=D2-wifi "$D2/write_manifest.sh" "$BASE" D2-wifi >> "$BASE/launcher.log" 2>&1 || true
say "### fim. DONE: xrce=$(ls "$BASE"/xrce/slice*/DONE 2>/dev/null | wc -l)/$N zenoh=$(ls "$BASE"/zenoh/slice*/DONE 2>/dev/null | wc -l)/$N"
cat "$BASE/tempos.log"
