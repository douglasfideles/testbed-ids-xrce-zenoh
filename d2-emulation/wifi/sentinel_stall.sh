#!/bin/bash
# =====================================================================
# sentinel_stall.sh — sentinela de congelamento do host durante as rodadas Wi-Fi (v6, item 1).
#
#   sentinel_stall.sh <saida.jsonl> [pid_vigiado]
#
# Roda wifi/diag/stall.py em blocos de STALL_BLOCK_S (padrão 60 s) e acrescenta uma linha JSON por
# bloco em <saida.jsonl> (t0/t1 do bloco, máx., contagens por faixa e a lista de eventos >= 50 ms com
# o instante de cada um). O bloco só é gravado quando fecha: o accept_v6.py espera o bloco que contém o
# fim da fatia (até o maior bloco + 30 s) e reprova se a cauda ficar descoberta. Por isso o bloco é
# curto (60 s: espera <= 90 s no aceite; o intervalo entre blocos, a subida do python, é ~0,1 %). Ao lado, a cada WMD_SAMPLE_S (padrão 10 s), grava em <saida>.wmd.log o
# estado do socket netlink do wmediumd de cada fatia (netns d2s*):
#   T <epoch> <netns> pid=<wmediumd> exe=<binário> pedido=<WMD_NL_RCVBUF do ambiente do processo>
#     rb=<buffer de recepção efetivo (ss)> d=<descartes do socket>
# O accept_slice.sh lê os dois arquivos para os critérios (a) e (c) da seção 3.3 do PLANO-V6.
#
# Para quando: existir <saida.jsonl>.stop; ou o pid_vigiado (se dado) morrer; ou, sem pid_vigiado,
# ficar STALL_IDLE_MAX_S (padrão 3600 s) sem nenhuma fatia (topo_wifi) rodando.
# Uma sentinela por arquivo (flock em <saida.jsonl>.lock): chamar de novo não duplica.
# Só lê o sistema (ss, /proc); não mexe em fatia nenhuma. Lançar destacado, ex.:
#   nohup setsid bash d2-emulation/wifi/sentinel_stall.sh /root/runs/v6/stall.jsonl $$ > /dev/null 2>&1 < /dev/null &
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?uso: sentinel_stall.sh <saida.jsonl> [pid_vigiado]}; WATCH=${2:-}
mkdir -p "$(dirname "$OUT")"; OUT=$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")
WMD="${OUT%.jsonl}.wmd.log"; LOGF="${OUT%.jsonl}.sentinela.log"
BLOCK=${STALL_BLOCK_S:-60}; SAMPLE=${WMD_SAMPLE_S:-10}; IDLE_MAX=${STALL_IDLE_MAX_S:-3600}
STALL_PY="$HERE/diag/stall.py"
[ -f "$STALL_PY" ] || { echo "ERRO: falta $STALL_PY"; exit 1; }
exec 9>"$OUT.lock"
flock -n 9 || { echo "sentinela já ativa para $OUT"; exit 0; }
rm -f "$OUT.stop"
say() { echo "$(date -u '+%F %T') $*" >> "$LOGF"; }

stop_now() {
  [ -f "$OUT.stop" ] && { say "parada: $OUT.stop"; return 0; }
  if [ -n "$WATCH" ]; then
    kill -0 "$WATCH" 2>/dev/null || { say "parada: pid vigiado $WATCH terminou"; return 0; }
  fi
  return 1
}

# ---- amostrador do wmediumd (subshell) ----
wmd_sampler() {
  while :; do
    now=$(date +%s)
    for pid in $(pgrep -x wmediumd 2>/dev/null); do
      ns=$(ip netns identify "$pid" 2>/dev/null)
      case "$ns" in d2s*) ;; *) continue;; esac
      exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
      ped=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | sed -n 's/^WMD_NL_RCVBUF=//p' | head -1)
      # sockets genl (netlink 16) do netns da fatia, menos o do kernel (rb 212992): o único processo com genl lá dentro é o wmediumd
      read -r rb dd < <(ip netns exec "$ns" ss -f netlink -a -m 2>/dev/null | awk '
        /genl:/ && !/genl:kernel/ {
          if (match($0, /rb[0-9]+/)) { v = substr($0, RSTART + 2, RLENGTH - 2) + 0; if (!hr || v > rb) { rb = v; hr = 1 } }
          if (match($0, /,d[0-9]+/)) { v = substr($0, RSTART + 2, RLENGTH - 2) + 0; if (!hd || v > d) { d = v; hd = 1 } } }
        END { printf "%s %s\n", (hr ? rb : "?"), (hd ? d : "?") }')
      echo "T $now $ns pid=$pid exe=${exe:-?} pedido=${ped:-padrao} rb=${rb:-?} d=${dd:-?}"
    done >> "$WMD"
    sleep "$SAMPLE"
  done
}
wmd_sampler & SAMP=$!
trap 'kill $SAMP 2>/dev/null; say "fim"; exit 0' EXIT INT TERM
say "início: bloco=${BLOCK}s amostra=${SAMPLE}s vigiado=${WATCH:-nenhum} idle_max=${IDLE_MAX}s host=$(hostname)"

idle=0
while :; do
  stop_now && break
  python3 "$STALL_PY" "$BLOCK" >> "$OUT" 2>> "$LOGF" || { say "stall.py falhou (rc=$?)"; sleep 5; }
  if [ -z "$WATCH" ]; then
    if pgrep -f 'topo_wifi[.]py' >/dev/null 2>&1; then idle=0; else idle=$((idle + BLOCK)); fi
    [ "$idle" -ge "$IDLE_MAX" ] && { say "parada: ${idle}s sem fatia"; break; }
  fi
done
