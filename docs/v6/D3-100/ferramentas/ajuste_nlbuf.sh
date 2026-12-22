#!/bin/bash
# ajuste_nlbuf.sh <zenoh|xrce> — AJUSTE-NLBUF.md (escrito antes): passo A100 com buffer netlink do wmediumd de 16 MB e,
# se reprovar no C5, 64 MB; o primeiro que passar relança a rodada completa (fila_d3100.sh com *-nlbuf.env) e o vigia.
# Os dois reprovam -> ALERTA-<proto>.txt e nada é lançado. Rodar como root, com nohup setsid.
set -u
P=${1:?proto}; B=/root/runs/v6; T=$B/D3-100; H=$T/ferramentas
exec >> "$T/ajuste-$P.log" 2>&1
if [ "$P" = zenoh ]; then
  SCN=/root/testbed-d2wifi/d2-emulation/wifi/v62/d3v62-zenoh-n100.env; W=/root/runs/v6/pilotos/V62/shadow/d2-emulation/wifi
  OUT=$B/d3-zenoh-n100; REF=10.29; MIN_GB=60
else
  SCN=/home/ubuntu/testbed-d2wifi/d2-emulation/wifi/d3-100/d3v6-xrce-n100.env; W=/home/ubuntu/testbed-d2wifi/d2-emulation/wifi
  OUT=$B/d3-xrce-n100; REF=10.33; MIN_GB=45
fi
ts() { date -u '+%F %T'; }
echo "### ajuste_nlbuf $P inicio $(ts) UTC c5=$(md5sum $H/c5_nlbuf.py | cut -c1-12) escada=$(md5sum $H/escada_d3100.sh | cut -c1-12)"
for BUF in 16777216 67108864; do
  rmax=$(sysctl -n net.core.rmem_max)
  if [ "$rmax" -lt "$BUF" ]; then sysctl -w net.core.rmem_max=$BUF >/dev/null; echo "### $(ts) rmem_max $rmax -> $(sysctl -n net.core.rmem_max) (só em tempo de execução)"; fi
  D=$T/nlbuf-$P-$BUF
  echo "### $(ts) A100 com WMD_NL_RCVBUF=$BUF -> $D"
  WMDBUF=$BUF PASSOS=A100 bash $H/escada_d3100.sh $P "$D" > /dev/null 2>&1
  python3 $H/c5_nlbuf.py "$D/A100" 10000 $REF > "$D/C5.txt" 2>&1; cat "$D/C5.txt"
  if tail -1 "$D/C5.txt" | grep -q "C5 PASSA"; then
    NSCN=${SCN%.env}-nlbuf.env
    sed "s/^WMD_NL_RCVBUF=.*/WMD_NL_RCVBUF=$BUF/" "$SCN" > "$NSCN"
    [ "$(grep -c "^WMD_NL_RCVBUF=$BUF\$" "$NSCN")" = 1 ] || { echo "### $(ts) ERRO ao gerar $NSCN"; echo "$(ts) erro ao gerar $NSCN" >> $T/ALERTA-$P.txt; exit 1; }
    echo "### $(ts) DECISAO: relançar com WMD_NL_RCVBUF=$BUF ($NSCN md5 $(md5sum "$NSCN" | cut -c1-12); diff só nessa linha: $(diff "$SCN" "$NSCN" | grep -c '^[<>]') linhas)"
    MIN_GB=$MIN_GB FORCE_P=2 SCN_D3100="$NSCN" nohup setsid bash $H/fila_d3100.sh $P >> "$T/fila-$P.log" 2>&1 < /dev/null &
    sleep 90
    nohup setsid bash $H/vigia_d3100.sh $P "$OUT" "$W" >> "$T/vigia-$P.log" 2>&1 < /dev/null &
    echo "### $(ts) fila e vigia lançados; ajuste_nlbuf fim"
    exit 0
  fi
done
echo "### $(ts) DECISAO: 16 MB e 64 MB reprovam no C5; nada lançado"
echo "$(ts) ajuste_nlbuf: 16 MB e 64 MB reprovam no C5 (ver $T/nlbuf-$P-*/C5.txt); rodada NAO relançada" >> $T/ALERTA-$P.txt
