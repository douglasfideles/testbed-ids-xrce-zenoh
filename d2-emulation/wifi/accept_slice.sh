#!/bin/bash
# Aceite automático de UMA fatia do D2-wifi. Sai 0 se a fatia serve para o dataset.
#   accept_slice.sh <xrce|zenoh> <RUNDIR>      (resumo de uma linha em <RUNDIR>/ACCEPT)
# Critérios:
#   1. a topologia terminou normalmente ("FATIA OK") e não foi marcada INVALID (wmediumd morto);
#   2. o tcpdump não descartou pacotes e o pcap existe;
#   3. todas as janelas da campanha têm rótulo e nenhuma foi PULADA nem deu ERRO;
#   4. o pcap só tem MACs desta fatia (4º octeto = SLICE_ID): prova de que o meio ficou isolado;
#   5. os 3 nós aparecem no pcap (telemetria chegando ao broker).
PROTO=${1:?xrce|zenoh}; R=${2:?RUNDIR}
bad=""; add() { bad="$bad $1"; }
LOG="$R/run.log"; CAP="$R/capture/$PROTO.pcap"; LAB="$R/labels/labels-$PROTO-emu.csv"
ORC="$R/labels/orchestrator-$PROTO.log"; CAMP="$R/capture/$PROTO.campaign.yaml"
grep -q '^\*\*\* FATIA OK' "$LOG" 2>/dev/null || add "sem-FATIA-OK"
[ -f "$R/INVALID" ] && add "INVALID"
[ -s "$CAP" ] || add "sem-pcap"
drops=$(sed -n 's/^\([0-9]*\) packets dropped by kernel.*/\1/p' "$R/capture/tcpdump-$PROTO.log" 2>/dev/null | tail -1)
[ "${drops:-x}" = 0 ] || add "drops=${drops:-?}"
janelas=$(grep -c '^- tipo:' "$CAMP" 2>/dev/null); janelas=${janelas:-0}
rot=$(( $(wc -l < "$LAB" 2>/dev/null || echo 1) - 1 ))
# FLOOD_PASS=1 (passagem "meio desligado" do wifi_round): a fatia roda SÓ as janelas de inundação
# (ONLY_ROTULOS), então tem menos rótulos que a campanha inteira — basta rot>0.
if [ "${FLOOD_PASS:-0}" = 1 ]; then
    [ "$rot" -gt 0 ] || add "rotulos=$rot/0-inundacao"
else
    [ "$janelas" -gt 0 ] && [ "$rot" -eq "$janelas" ] || add "rotulos=$rot/$janelas"
fi
pul=$(grep -c 'PULADA' "$ORC" 2>/dev/null); pul=${pul:-0}; [ "$pul" -eq 0 ] || add "puladas=$pul"
err=$(grep -c 'ERRO' "$ORC" 2>/dev/null); err=${err:-0}; [ "$err" -eq 0 ] || add "erros-orq=$err"
sid=$(sed -n 's/.*"sid": *\([0-9]*\).*/\1/p' "$R/state.json" 2>/dev/null | head -1)
NNODES=$(sed -n 's/.*"nnodes": *\([0-9]*\).*/\1/p' "$R/state.json" 2>/dev/null | head -1)
NNODES=${NNODES:-${NNODES_ENV:-3}}
macs=""; nos=0; pk=0
if [ -s "$CAP" ] && [ -n "$sid" ]; then
    want=$(printf '00:02:00:%02x:' "$sid")
    # ISOLAMENTO: nenhuma ESTAÇÃO de outra fatia pode aparecer. Nosso esquema de MAC é
    # 00:02:00:<sid>:xx. Procuramos MACs de origem nesse padrão com <sid> != o nosso.
    # (os rádios do AP = 02:00:00:00:xx:00 e ruído IPv6/mDNS com MAC local não são de fatia e são
    # inofensivos; aparecem igual numa fatia sozinha.)
    macs=$(tcpdump -e -nn -r "$CAP" 2>/dev/null | awk '{print $2}' | sort -u \
           | grep -E '^00:02:00:' | grep -v "^$want" | tr '\n' ' ')
    [ -z "$macs" ] || add "fatia-vizinha:$macs"
    nos=$(tcpdump -e -nn -r "$CAP" 2>/dev/null | awk '{print $2}' | sort -u | grep -c "^${want}02:")
    # Com o meio desligado (FLOOD_PASS) só interessa o fluxo da inundação; os nós benignos podem não
    # associar. Fora disso, exigir os N nós publicando no broker.
    if [ "${FLOOD_PASS:-0}" = 1 ]; then
        [ "$nos" -eq "$NNODES" ] || echo "AVISO(flood): nos-no-pcap=$nos/$NNODES" >&2
    else
        [ "$nos" -eq "$NNODES" ] || add "nos-no-pcap=$nos/$NNODES"
    fi
    pk=$(grep -o '^[0-9]* packets captured' "$R/capture/tcpdump-$PROTO.log" 2>/dev/null | awk '{print $1}' | tail -1)
fi
# reinícios de serviço (supervisor): esperado >0 no XRCE NetSecBed (malformed_inject derruba o Agent);
# só é problema se o serviço não voltou (última linha do .sup = "start" sem "exit" seguido de restart).
sup=0; down=""
for f in "$R/capture/agent.sup" "$R/capture/zenohd.sup"; do
    [ -f "$f" ] || continue
    sup=$((sup + $(grep -c '^exit' "$f" 2>/dev/null || echo 0)))
    [ "$(tail -1 "$f" 2>/dev/null | cut -d" " -f1)" = exit ] && down="$down $(basename "$f")"
done
[ -z "$down" ] || add "servico-caido:$down"
# MEIO VIVO ATÉ O FIM: (a) nenhuma amostra de saúde com estação desassociada; (b) o pcap cobre o
# trecho inteiro (último pacote a menos de 5 min do fim). Uma fatia em que o meio morreu no começo
# tem rótulos e "FATIA OK", mas não tem tráfego — foi o que aconteceu no Zenoh em 05/12.
if [ "${FLOOD_PASS:-0}" != 1 ]; then
    # com a reassociação automática uma amostra isolada pode pegar a estação reconectando; o que
    # reprova é queda PERSISTENTE: última amostra desassociada ou mais de 2 amostras ruins.
    des=$(grep -c DESASSOCIADA "$R/health.log" 2>/dev/null); des=${des:-0}
    tail -1 "$R/health.log" 2>/dev/null | grep -q DESASSOCIADA && add "desassociada-no-fim"
    [ "$des" -le 2 ] || add "desassociada=$des"
    if [ -s "$CAP" ] && [ -s "$LAB" ]; then
        last=$(tcpdump -nn -tt -r "$CAP" 2>/dev/null | tail -1 | cut -d. -f1)
        fim=$(tail -1 "$LAB" | cut -d, -f2); fimE=$(date -u -d "${fim/T/ }" +%s 2>/dev/null)
        if [ -n "$last" ] && [ -n "$fimE" ] && [ $((fimE - last)) -gt 300 ]; then add "pcap-acaba-$(( (fimE - last)/60 ))min-antes"; fi
    fi
fi
res="pacotes=${pk:-?} drops=${drops:-?} rotulos=$rot/$janelas nos=$nos/$NNODES reinicios=$sup"
# ---- v6 (PLANO-V6 3.3, nível fatia): critérios novos, cada um só com a sua variável ----
#  (a) ACCEPT_STALL=1 ou STALL_LOG=<stall.jsonl>: sentinela de congelamento (sentinel_stall.sh);
#      sem STALL_LOG, procura stall.jsonl subindo a partir da fatia (a sentinela da fila fica em /root/runs/v6);
#  (b) ACCEPT_SILENCE=1: silence2.py no pcap da fatia (host com dpkt ou contêiner SIL_IMAGE=d2/analysis);
#  (c) WMD_NL_RCVBUF=<n>: pedido/efetivo do buffer netlink do wmediumd e 0 descarte nas janelas de Fuzzing
#      (lidos do <stall>.wmd.log que a sentinela grava). Sem nenhuma dessas variáveis, nada muda.
HERE_A=$(cd "$(dirname "$0")" && pwd)
v6=()
stall=${STALL_LOG:-}
if [ -z "$stall" ] && { [ "${ACCEPT_STALL:-0}" = 1 ] || [ -n "${WMD_NL_RCVBUF:-}" ]; }; then
    d=$(cd "$R" 2>/dev/null && pwd)
    while [ -n "$d" ] && [ "$d" != / ]; do
        [ -f "$d/stall.jsonl" ] && { stall="$d/stall.jsonl"; break; }
        d=$(dirname "$d")
    done
fi
if [ "${ACCEPT_STALL:-0}" = 1 ] || [ -n "${STALL_LOG:-}" ]; then
    v6+=(--stall-log "${stall:-$R/sem-sentinela.jsonl}"); [ "${ACCEPT_STALL:-0}" = 1 ] && v6+=(--require-stall)
fi
if [ -n "${WMD_NL_RCVBUF:-}" ]; then
    v6+=(--rcvbuf "$WMD_NL_RCVBUF" --wmd-log "${stall:+${stall%.jsonl}.wmd.log}")
fi
if [ "${ACCEPT_SILENCE:-0}" = 1 ]; then
    rm -f "$R/silencio.json"
    if [ -s "$CAP" ]; then
        if python3 -c 'import dpkt' 2>/dev/null; then
            ATK=${ATK:-102} BRK=${BRK:-101} timeout 3600 python3 "$HERE_A/diag/silence2.py" "$R/silencio" "$CAP" \
                > "$R/silencio.json" 2> "$R/silencio.err"
        else
            # o pcap pode ser link para fora da fatia (cópias de teste): monta o diretório real dele
            CAPR=$(readlink -f "$CAP"); RR=$(cd "$R" && pwd -P)
            timeout 3600 docker run --rm --network none -e ATK="${ATK:-102}" -e BRK="${BRK:-101}" \
                -v "$HERE_A/diag":/diag:ro -v "$RR":"$RR" -v "$(dirname "$CAPR")":/cap:ro \
                --entrypoint python3 "${SIL_IMAGE:-d2/analysis}" \
                /diag/silence2.py "$RR/silencio" "/cap/$(basename "$CAPR")" > "$R/silencio.json" 2> "$R/silencio.err"
        fi
    fi
    v6+=(--silence-json "$R/silencio.json")
fi
if [ ${#v6[@]} -gt 0 ]; then
    v6out=$(python3 "$HERE_A/diag/accept_v6.py" --rundir "$R" --proto "$PROTO" "${v6[@]}" 2>&1 | tail -1)
    case "$v6out" in
        OK*) res="$res v6=[${v6out#OK }]";;
        *)   m=${v6out#FALHA }; add "v6:${m%% | *}"; res="$res v6=[${v6out#* | }]";;
    esac
fi
if [ -z "$bad" ]; then echo "ACEITA $res" > "$R/ACCEPT"; exit 0; fi
echo "REJEITADA:$bad | $res" > "$R/ACCEPT"; exit 1
