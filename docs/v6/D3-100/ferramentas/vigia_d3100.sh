#!/bin/bash
# vigia_d3100.sh <zenoh|xrce> <out_rodada> <wifi_dir> — AJUSTE-NLBUF.md. Lê o round.log a cada 2 min; registra cada
# aceite/rejeição com descartes netlink por hora da fatia; para a rodada (para_d3100.sh) e grava ALERTA-<proto>.txt se:
# todas as fatias do lote 1 forem rejeitadas, 4 rejeições seguidas, ou todas as do lote 1 passarem de LIM descartes/h.
set -u
P=${1:?proto}; OUT=${2:?out}; W=${3:?wifi}; T=/root/runs/v6/D3-100; H=$T/ferramentas; LIM=${LIM:-10000}; K=${K:-2}
ts() { date -u '+%F %T'; }
alerta() {
  echo "$(ts) ALERTA: $*"; echo "$(ts) $P: $*" >> $T/ALERTA-$P.txt
  bash $H/para_d3100.sh "$W" "$OUT" "$T/fila-$P.log" "vigia: $*"; exit 1
}
echo "$(ts) vigia $P inicio OUT=$OUT LIM=$LIM K=$K"
until [ -f "$OUT/round.log" ]; do
  grep -q "### fila-d3100 $P fim\|NAO LANCADO\|PARADA\|não começo" $T/fila-$P.log 2>/dev/null && [ ! -f "$OUT/round.log" ] && { echo "$(ts) fila saiu sem rodada; vigia fim"; exit 0; }
  sleep 60
done
visto=0; seguidas=0; n=0; rej1=0; alto1=0
while true; do
  mapfile -t L < <(grep -E '^[0-9-]+ [0-9:]+ +(OK|FALHOU) ' "$OUT/round.log")
  while [ $visto -lt ${#L[@]} ]; do
    ln=${L[$visto]}; visto=$((visto + 1)); n=$((n + 1))
    sl=$(echo "$ln" | grep -oE "$P:[0-9]+" | head -1 | cut -d: -f2)
    d=$(python3 $H/c5_nlbuf.py --rodada "$OUT" $P 2>/dev/null | grep "^slice$sl " | tail -1)
    ph=$(echo "$d" | grep -oE 'por_hora=[0-9]+' | cut -d= -f2)
    echo "$(ts) [$n] $(echo "$ln" | cut -c21-200) | $d"
    if echo "$ln" | grep -qE ' FALHOU '; then seguidas=$((seguidas + 1)); [ $n -le $K ] && rej1=$((rej1 + 1)); else seguidas=0; fi
    [ $n -le $K ] && [ -n "$ph" ] && [ "$ph" -gt "$LIM" ] && alto1=$((alto1 + 1))
    [ $seguidas -ge 4 ] && alerta "4 rejeições seguidas (última: fatia $sl)"
    if [ $n -eq $K ]; then
      [ $rej1 -eq $K ] && alerta "lote 1 inteiro rejeitado"
      [ $alto1 -eq $K ] && alerta "lote 1 com descartes netlink > $LIM/h em todas as fatias"
      echo "$(ts) lote 1 ok para o vigia (rejeitadas $rej1/$K, acima do limite $alto1/$K)"
    fi
  done
  grep -q "### fila-d3100 $P fim" $T/fila-$P.log 2>/dev/null && { echo "$(ts) fila terminou; vigia fim ($n resultados)"; exit 0; }
  pgrep -f "[f]ila_d3100.sh $P" >/dev/null || { sleep 30; grep -q "### fila-d3100 $P fim" $T/fila-$P.log || alerta "fila_d3100 sumiu sem terminar"; }
  sleep 120
done
