#!/bin/bash
# =====================================================================
# D3 — dataset emulado EM ESCALA (pedido do orientador, 04/11): "com bem mais dispositivos,
# o tanto quanto for viável", e depois um zoom: os nós equivalentes aos reais, tirados do
# meio dos N, têm o mesmo tráfego que os nós reais?
#
#   [WAIT_D2=<base do D2>] [LADDER="3 50 100 175 251"] [PROBE_MIN=5] [NNODES=n] \
#       d3_scale.sh <base_dir>
#
# 0) (WAIT_D2) espera a rodada do D2 acabar — não disputar CPU com ela.
# 1) ESCADA DE CAPACIDADE (pulada se NNODES vier dado): para cada n, XRCE e Zenoh juntos,
#    só benigno, PROBE_MIN min (benign_test.sh). O degrau n=3 é a referência medida nas
#    mesmas condições. n passa se, nos dois protocolos: todos os n nós aparecem; mediana de
#    msg/s >= 0,98 x ref; p5 de msg/s >= 0,95 x ref; mediana do IAT p95 <= 1,25 x ref + 5 ms;
#    RAM livre mínima >= 1,5 GB. Para no primeiro degrau que falha; N = maior que passou.
# 2) RODADA D3: fatia 1 de 12 do cronograma de 36 h do D1 = as 3 primeiras horas (as 7
#    classes de ataque) — o MESMO trecho virtual da fatia 1 do D2 e das 3 h iniciais do D1.
#    XRCE e Zenoh juntos, barreira comum (d2_full.sh), N nós por protocolo.
# 3) ZOOM: recorta os nós 1-3 (IPs do D1) do D3 e da fatia 1 do D2 e compara por nó
#    (compare_pilot.py); mais uma amostra de 10 nós extras do D3.
# Tudo registrado em <base>/d3.log.
# =====================================================================
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BASE=${1:?base_dir}; mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
LOG="$BASE/d3.log"
log() { echo "[$(date -u '+%F %T')] $*" | tee -a "$LOG"; }
LADDER=${LADDER:-"3 50 100 175 251"}; PROBE_MIN=${PROBE_MIN:-5}

# ---------- 0) espera o D2 ----------
if [ -n "${WAIT_D2:-}" ]; then
    log "aguardando o D2 terminar ($WAIT_D2)..."
    # d2_full.sh/d2_sliced.sh vivos, SEM contar os ancestrais deste script: lançado em cadeia
    # (bash -c './d2_full.sh ...; ./d3_scale.sh ...'), o shell-pai casa com o padrão para sempre
    # (rodada de 06/11 ficou 1,5 h parada aqui).
    d2_running() {
        local anc=" $$ " p=$$
        while p=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ') && [ -n "$p" ] && [ "$p" != 0 ]; do anc="$anc$p "; done
        for q in $(pgrep -f "[d]2_full.sh|[d]2_sliced.sh"); do
            case "$anc" in *" $q "*) ;; *) return 0 ;; esac
        done
        return 1
    }
    while d2_running; do sleep 60; done
    grep -q '^fim' "$WAIT_D2/tempos.log" 2>/dev/null && log "D2 terminou: $(tr '\n' ' ' < "$WAIT_D2/tempos.log")" \
        || log "AVISO: o D2 parou sem 'fim' em tempos.log — seguindo com o D3 mesmo assim"
    sleep 30
fi

# ---------- 1) escada de capacidade ----------
summ() {   # <compare.txt> <prefixo IP> <n> -> "nós med_msg_s p5_msg_s med_iat_p95 med_pkt_msg zoom_msg_s"
    python3 - "$@" <<'EOF'
import sys, statistics as st
f, pre, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
zoom = {"10.0.8": ("103", "109", "105"), "10.0.9": ("107", "104", "109")}[pre]
rows = []
for l in open(f):
    p = l.split()
    if len(p) < 15 or not p[1].startswith(pre + ".") or p[0] == "rodada": continue
    rows.append((p[1].rsplit(".", 1)[1], int(p[3]), float(p[4]), float(p[5]), float(p[9])))
rows = [r for r in rows if r[1] > 0]
ms = sorted(r[2] for r in rows)
p5 = ms[max(0, int(round(0.05 * (len(ms) - 1))))] if ms else 0
z = "/".join("%.2f" % r[2] for o in zoom for r in rows if r[0] == o)
print(len(rows), "%.3f" % (st.median(ms) if ms else 0), "%.3f" % p5,
      "%.1f" % st.median(r[4] for r in rows) if rows else "nan",
      "%.2f" % st.median(r[3] for r in rows) if rows else "nan", z or "-")
EOF
}
probe() {   # <n> -> escreve $BASE/escada/n<n>/resumo.txt
    local n=$1 d="$BASE/escada/n$1" t0=$SECONDS
    mkdir -p "$d"
    ( while sleep 10; do echo "$(date -u +%T) $(cut -d' ' -f1 /proc/loadavg) $(free -m | awk 'NR==2{print $7}')"; done ) > "$d/stats.log" 2>&1 &
    local sp=$!
    NNODES=$n "$HERE/benign_test.sh" xrce "$PROBE_MIN" "$d" > "$d/xrce.log" 2>&1 & local px=$!
    NNODES=$n "$HERE/benign_test.sh" zenoh "$PROBE_MIN" "$d" > "$d/zenoh.log" 2>&1 & local pz=$!
    wait $px || log "  n=$n: benign_test xrce falhou (ver $d/xrce.log)"
    wait $pz || log "  n=$n: benign_test zenoh falhou (ver $d/zenoh.log)"
    kill $sp 2>/dev/null || true
    python3 "$HERE/compare_pilot.py" X="$d/xrce-benign.pcap:10.0.8.101:udp:8888" \
        Z="$d/zenoh-benign.pcap:10.0.9.101:tcp:7447" > "$d/compare.txt" 2>"$d/compare.err" || true
    local ram load
    ram=$(awk '{print $3}' "$d/stats.log" | sort -n | head -1); load=$(awk '{print $2}' "$d/stats.log" | sort -g | tail -1)
    echo "xrce $(summ "$d/compare.txt" 10.0.8 "$n")"   > "$d/resumo.txt"
    echo "zenoh $(summ "$d/compare.txt" 10.0.9 "$n")" >> "$d/resumo.txt"
    echo "ram_min_MB ${ram:-0} load_max ${load:-0} subida_e_teste_s $((SECONDS - t0))" >> "$d/resumo.txt"
    log "  n=$n: $(tr '\n' '|' < "$d/resumo.txt")"
    grep -h "nós .* no ar" "$d/xrce.log" "$d/zenoh.log" 2>/dev/null | sed 's/^/      /' | tee -a "$LOG" || true
}
passes() {   # <n> -> 0 se o degrau n passa contra a referência n=3
    python3 - "$BASE/escada/n3/resumo.txt" "$BASE/escada/n$1/resumo.txt" "$1" <<'EOF'
import sys
def rd(f):
    d = {}
    for l in open(f):
        p = l.split(); d[p[0]] = p[1:]
    return d
ref, cur, n = rd(sys.argv[1]), rd(sys.argv[2]), int(sys.argv[3])
ok = True
for pr in ("xrce", "zenoh"):
    rn, rmed, rp5, rp95 = int(ref[pr][0]), float(ref[pr][1]), float(ref[pr][2]), float(ref[pr][3])
    cn, cmed, cp5, cp95 = int(cur[pr][0]), float(cur[pr][1]), float(cur[pr][2]), float(cur[pr][3])
    why = []
    if cn < n: why.append("só %d/%d nós" % (cn, n))
    if cmed < 0.98 * rmed: why.append("mediana msg/s %.3f < 0,98x%.3f" % (cmed, rmed))
    if cp5 < 0.95 * rmed: why.append("p5 msg/s %.3f < 0,95x%.3f" % (cp5, rmed))
    if cp95 > 1.25 * rp95 + 5: why.append("IAT p95 %.1f > 1,25x%.1f+5" % (cp95, rp95))
    if why: ok = False; print("    %s: %s" % (pr, "; ".join(why)))
if int(cur["ram_min_MB"][0]) < 1500: ok = False; print("    RAM livre mínima %s MB < 1500" % cur["ram_min_MB"][0])
sys.exit(0 if ok else 1)
EOF
}
if [ -z "${NNODES:-}" ]; then
    log "== 1) escada de capacidade: n = $LADDER (${PROBE_MIN} min cada, XRCE+Zenoh juntos) =="
    NNODES=""
    for n in $LADDER; do
        probe "$n"
        [ "$n" = 3 ] && continue
        if passes "$n" >> "$LOG" 2>&1; then log "  n=$n PASSOU"; NNODES=$n
        else log "  n=$n NÃO passou (motivos acima) — para a escada"; break; fi
    done
    [ -n "$NNODES" ] || { log "ERRO: nenhum degrau >3 passou — D3 não lançado"; exit 1; }
fi
log "== N escolhido: $NNODES nós por protocolo =="

# ---------- 2) rodada D3 ----------
# run_campaign.sh com NNODES (nodes_lib.sh) fica em .run_campaign.d3.sh até o D2 acabar: o bash
# lê o script aos poucos e as 24 stacks do D2 estavam executando o arquivo antigo.
if [ -f "$HERE/.run_campaign.d3.sh" ]; then
    pgrep -f "[r]un_campaign.sh" >/dev/null && { log "ERRO: ainda há run_campaign.sh rodando — não troco o script"; exit 1; }
    mv -f "$HERE/.run_campaign.d3.sh" "$HERE/run_campaign.sh"; log "run_campaign.sh com suporte a NNODES instalado"
fi
grep -q nodes_lib.sh "$HERE/run_campaign.sh" || { log "ERRO: run_campaign.sh sem NNODES"; exit 1; }
log "== 2) rodada D3: fatia 1/12 do cronograma do D1 (3 h), $NNODES nós/protocolo =="
NNODES=$NNODES NODE_JOBS=${NODE_JOBS:-8} SLICES_RUN=1-1 "$HERE/d2_full.sh" 36 12 "$BASE/rodada" > "$BASE/rodada.out" 2>&1 \
    || log "AVISO: d2_full.sh saiu com erro (ver $BASE/rodada.out)"
log "rodada: $(tr '\n' ' ' < "$BASE/rodada/tempos.log" 2>/dev/null)"
tail -n 2 "$BASE/rodada/xrce.log" "$BASE/rodada/zenoh.log" 2>/dev/null | tee -a "$LOG" || true

# ---------- 3) zoom: nós 1-3 do D3 × fatia 1 do D2 (mesmo trecho virtual) ----------
log "== 3) zoom nos nós do D1 =="
Z="$BASE/zoom"; mkdir -p "$Z"
cut_pcap() {   # <pcap_in> <pcap_out> <ip>...
    local in=$1 out=$2; shift 2
    local f=""; for ip in "$@"; do f="${f:+$f or }host $ip"; done
    docker run --rm -v "$(dirname "$in")":/i:ro -v "$(dirname "$out")":/o nicolaka/netshoot \
        tcpdump -r "/i/$(basename "$in")" -w "/o/$(basename "$out")" "$f" >/dev/null 2>&1
}
D2B=${WAIT_D2:-}
args=()
for P in xrce zenoh; do
    [ $P = xrce ] && { pre=10.1.1; zo="103 109 105"; port=udp:8888; } || { pre=10.2.1; zo="107 104 109"; port=tcp:7447; }
    ips=(); for o in $zo; do ips+=("$pre.$o"); done
    src="$BASE/rodada/$P/slice1/capture/$P.v.pcap"
    [ -s "$src" ] && { cut_pcap "$src" "$Z/d3-$P-zoom.pcap" "${ips[@]}"; args+=("D3-$P=$Z/d3-$P-zoom.pcap:$pre.101:$port"); }
    # amostra de 10 nós extras do D3 (octetos 2..11 = node_id 4..13)
    ex=(); for o in $(seq 2 11); do ex+=("$pre.$o"); done
    [ -s "$src" ] && { cut_pcap "$src" "$Z/d3-$P-extras.pcap" "${ex[@]}"; args+=("D3x-$P=$Z/d3-$P-extras.pcap:$pre.101:$port"); }
    if [ -n "$D2B" ] && [ -s "$D2B/$P/slice1/capture/$P.v.pcap" ]; then
        cut_pcap "$D2B/$P/slice1/capture/$P.v.pcap" "$Z/d2-$P-zoom.pcap" "${ips[@]}"
        args+=("D2-$P=$Z/d2-$P-zoom.pcap:$pre.101:$port")
    fi
done
python3 "$HERE/compare_pilot.py" "${args[@]}" > "$Z/compare.txt" 2>&1 || true
tee -a "$LOG" < "$Z/compare.txt"
log "== D3 concluído: datasets em $BASE/rodada/{xrce,zenoh}/data/ ; zoom em $Z/compare.txt =="
