#!/bin/bash
# =====================================================================
# D3 COMPLETO: o cronograma inteiro de 36 h do D1 (12 fatias de 3 h) com NNODES nós por
# protocolo, XRCE e Zenoh juntos. Neste PC cabe só UMA fatia de 100 nós por vez (~208
# containers, load médio ~13 em 6 CPUs), então as fatias rodam EM SEQUÊNCIA. Cada uma roda
# exatamente como a fatia 1 do D3 (d3_scale.sh): d2_full.sh 36 12 com SLICES_RUN=k-k.
#
#   [NNODES=100] [SLICE1=<base d2_full com a fatia 1>] [MAX_TRIES=2] [MAX_SLICE_H=7] \
#   [MIN_DISK_GB=20] d3_full.sh <base> [k_ini=2] [k_fim=12]
#
# Fatia k -> <base>/f<k> (log <base>/f<k>.out). Fatia já pronta (dataset rotulado dos dois
# protocolos) é pulada: depois de uma queda, relança-se com o MESMO comando. Antes de cada
# fatia: Docker respondendo, >= MIN_DISK_GB livres, nenhum container s<k>-* sobrando. Uma fatia
# que passa de MAX_SLICE_H horas (travou na barreira, Docker parado) é morta e refeita; a
# tentativa que falhou fica em <base>/f<k>.falha<n>.<epoch> só com os logs (pcaps apagados).
# No fim, com as 12 fatias prontas (a 1 vem de SLICE1 = rodada do D3 de 07/11):
#   1) junção em <base>/data/dataset-<proto>-emu.csv (merge_slices.py: coluna "fatia", IPs
#      normalizados para 10.0.0.x XRCE / 10.0.1.x Zenoh, como o D2);
#   2) limpeza (processing/clean_dataset.py) em datasets-limpos/D3-36h/ (filtro por protocolo)
#      e datasets-sem-ruido/D3-36h/; as pastas D3/ (3 h) ficam intactas.
# Registro: <base>/d3full.log. Tempo: ~4 h por fatia (subida ~30 min + 3 h + processamento
# ~30 min) -> ~44 h para as fatias 2-12.
# =====================================================================
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
BASE=${1:?base_dir}; K0=${2:-2}; K1=${3:-12}
N=12
NNODES=${NNODES:-100}; MAX_TRIES=${MAX_TRIES:-2}; MAX_SLICE_H=${MAX_SLICE_H:-7}; MIN_DISK_GB=${MIN_DISK_GB:-20}
SLICE1=${SLICE1:-$HERE/runs/d3-escala-v2/rodada}
mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
LOG="$BASE/d3full.log"
log() { echo "[$(date -u '+%F %T')] $*" | tee -a "$LOG"; }

slice_dir() { if [ "$1" = 1 ]; then echo "$SLICE1/$2/slice1"; else echo "$BASE/f$1/$2/slice$1"; fi; }
slice_ok() {   # <k>: os dois protocolos rotulados (label_flows chegou ao TOTAL) com dataset não vazio
    local p d
    for p in xrce zenoh; do
        d=$(slice_dir "$1" $p)
        [ -s "$d/data/dataset-$p-emu.csv" ] && grep -q '^TOTAL(' "$d/run.log" 2>/dev/null || return 1
    done
}
docker_ok() {
    local t
    for t in $(seq 1 30); do
        timeout 180 docker run --rm alpine true >/dev/null 2>&1 && return 0
        log "  Docker não respondeu (tentativa $t/30); espero 60 s"; sleep 60
    done
    return 1
}
disk_ok() {
    local free; free=$(df -BG --output=avail "$BASE" | tail -1 | tr -dc 0-9)
    [ "$free" -ge "$MIN_DISK_GB" ] && return 0
    log "  só ${free} GB livres em $BASE (mínimo $MIN_DISK_GB)"; return 1
}
cleanup_slice() {   # <k>: containers e redes que sobraram da fatia k
    local c
    c=$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep "^s$1-" || true)
    if [ -n "$c" ]; then
        log "  removendo $(wc -w <<<"$c") containers s$1-* que sobraram"
        docker rm -f $c >/dev/null 2>&1 || true
    fi
    docker network rm "snet$1-xrce" "snet$1-zenoh" >/dev/null 2>&1 || true
}
report_slice() {   # <k>: nós no ar, descartes da captura, fluxos rotulados, avisos
    local k=$1 p d
    for p in xrce zenoh; do
        d=$(slice_dir "$k" $p)
        log "  $p: $(grep -hoE '[0-9]+/[0-9]+ nós [a-z]+ no ar em [0-9]+s' "$d/run.log" 2>/dev/null | tail -1)" \
            "| $(grep -h 'packets dropped by kernel' "$d/run.log" 2>/dev/null | tr -s ' ' | tail -1)" \
            "| $(grep -h '^TOTAL(' "$d/run.log" 2>/dev/null | tail -1)"
    done
    grep -h "T0 já passou\|FALHOU" "$BASE/f$k/"*.log "$BASE/f$k/"*/slice"$k"/run.log 2>/dev/null \
        | sort -u | head -5 | sed 's/^/    !! /' | tee -a "$LOG" || true
}
run_slice() {   # <k> <tentativa>
    local k=$1 pid t_end rc
    cleanup_slice "$k"
    if [ -e "$BASE/f$k" ]; then   # resto de tentativa anterior: guarda os logs, apaga os pcaps
        local old="$BASE/f$k.falha$2.$(date +%s)"
        mv "$BASE/f$k" "$old"; [ -e "$BASE/f$k.out" ] && mv "$BASE/f$k.out" "$old.out"
        find "$old" -name '*.pcap' -delete 2>/dev/null || true
        log "  tentativa anterior guardada em $(basename "$old") (sem pcaps)"
    fi
    log "fatia $k/$N (tentativa $2): subindo $NNODES nós/protocolo"
    # setsid: a fatia vira um grupo de processos próprio, que dá para encerrar inteiro se travar
    NNODES=$NNODES NODE_JOBS=${NODE_JOBS:-8} SLICES_RUN=$k-$k \
        setsid "$HERE/d2_full.sh" 36 $N "$BASE/f$k" > "$BASE/f$k.out" 2>&1 < /dev/null &
    pid=$!
    t_end=$((SECONDS + MAX_SLICE_H * 3600))
    while kill -0 "$pid" 2>/dev/null; do
        if [ $SECONDS -ge $t_end ]; then
            log "  fatia $k passou de $MAX_SLICE_H h: encerro o grupo $pid"
            kill -TERM -- "-$pid" 2>/dev/null; sleep 60; kill -KILL -- "-$pid" 2>/dev/null
            break
        fi
        sleep 60
    done
    wait "$pid"; rc=$?
    cleanup_slice "$k"
    log "  d2_full rc=$rc | $(tr '\n' ' ' < "$BASE/f$k/tempos.log" 2>/dev/null)"
    report_slice "$k"
    slice_ok "$k"
}

log "== D3 completo: fatias $K0-$K1 de $N (fatia 1 = $SLICE1), $NNODES nós/protocolo, uma fatia por vez =="
slice_ok 1 || log "AVISO: a fatia 1 em $SLICE1 não está completa"
for k in $(seq "$K0" "$K1"); do
    if slice_ok "$k"; then log "fatia $k já pronta, pulo"; continue; fi
    ok=0
    for try in $(seq 1 "$MAX_TRIES"); do
        if ! disk_ok || ! docker_ok; then log "ERRO: sem disco ou sem Docker; paro antes da fatia $k"; break 2; fi
        if run_slice "$k" "$try"; then ok=1; break; fi
        log "  fatia $k FALHOU na tentativa $try"
    done
    [ $ok = 1 ] && log "fatia $k OK"
done

falta=""
for k in $(seq 1 $N); do slice_ok "$k" || falta="$falta $k"; done
if [ -n "$falta" ]; then
    log "== FALTAM as fatias:$falta. Junção e limpeza NÃO feitas. Relançar: d3_full.sh $BASE =="
    exit 1
fi

log "== 12/12 fatias prontas: junção =="
mkdir -p "$BASE/data"
for p in xrce zenoh; do
    args=()
    for k in $(seq 1 $N); do args+=("$k=$(slice_dir "$k" $p)/data/dataset-$p-emu.csv"); done
    python3 "$HERE/merge_slices.py" "$p" "$BASE/data/dataset-$p-emu.csv" "${args[@]}" 2>&1 | tee -a "$LOG" \
        || { log "ERRO na junção do $p"; exit 1; }
done

log "== limpeza: datasets-limpos/D3-36h e datasets-sem-ruido/D3-36h =="
for v in limpos:protocolo sem-ruido:sem-ruido; do
    out="$ROOT/datasets-${v%%:*}/D3-36h"; mkdir -p "$out"
    for p in xrce zenoh; do
        python3 "$ROOT/processing/clean_dataset.py" --in "$BASE/data/dataset-$p-emu.csv" --out "$out/dataset-$p.csv" \
            --scenario D3 --report "$out/dataset-$p.report.json" --modo "${v#*:}" >> "$LOG" 2>&1 \
            && log "  ${v%%:*} $p: $(du -h "$out/dataset-$p.csv" | cut -f1)" \
            || log "ERRO na limpeza ${v%%:*} $p"
    done
done
log "== D3 36 h CONCLUÍDO: rotulado em $BASE/data/, limpos em datasets-limpos/D3-36h e datasets-sem-ruido/D3-36h =="
