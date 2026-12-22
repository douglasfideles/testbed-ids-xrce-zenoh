#!/bin/bash
# fila_d3100.sh <zenoh|xrce> — rodada completa do D3-100 (PILOTO-ESCADA.md). Espera o VEREDITO.txt da escada do host e
# só lança se a regra escrita antes mandar ("DECISAO: D3-100 com 1 AP, P=k"). Depois: RTT (se a ferramenta existir).
# Trava de disco: não começa com menos de MIN_GB livres.
set -u
P=${1:?proto}; B=/root/runs/v6; E=$B/D3-100/escada-$P; MIN_GB=${MIN_GB:-60}
if [ "$P" = zenoh ]; then
  RUN=/root/runs/v6/pilotos/V62/shadow; SCN=/root/testbed-d2wifi/d2-emulation/wifi/v62/d3v62-zenoh-n100.env
  NOME=D3-wifi-v6.2-n100; OUT=$B/d3-zenoh-n100; IPB=10.0.1
else
  RUN=/home/ubuntu/testbed-d2wifi; SCN=$RUN/d2-emulation/wifi/d3-100/d3v6-xrce-n100.env
  NOME=D3-wifi-v6-n100; OUT=$B/d3-xrce-n100; IPB=10.0.0
fi
SCN=${SCN_D3100:-$SCN}   # cenário alternativo (ex.: *-nlbuf.env do AJUSTE-NLBUF.md)
if [ -n "${FORCE_P:-}" ]; then K=$FORCE_P; echo "### FORCE_P=$K (Zenoh: VEREDITO da escada; XRCE: DECISAO-XRCE-100.md)"; else
until [ -s "$E/VEREDITO.txt" ]; do sleep 120; done
dec=$(grep '^DECISAO' "$E/VEREDITO.txt")
case "$dec" in *"D3-100 com 1 AP, P="*) K=${dec##*P=};; *) echo "### NAO LANCADO ($(date -u '+%F %T')): $dec"; exit 0;; esac; fi
livre=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
[ "$livre" -ge "$MIN_GB" ] || { echo "### PARADA: ${livre} GB livres < ${MIN_GB}"; exit 1; }
[ -z "$(pgrep -f 'topo_wifi[.]py')" ] || { echo "### há fatia rodando; não começo"; exit 1; }
cd "$RUN" || exit 1
echo "### $NOME inicio $(date -u '+%F %T') UTC P=$K livre=${livre}G cenario $(md5sum $SCN | cut -c1-32) topo $(md5sum d2-emulation/wifi/topo_wifi.py | cut -c1-12) rmem_max=$(sysctl -n net.core.rmem_max)"
SLICES_PARALLEL=$K bash d2-emulation/wifi/wifi_round.sh "$SCN" "$OUT"; rc=$?
echo "### $NOME rc=$rc $(date -u '+%F %T')"
if [ -f $B/rtt/rtt_rodada.sh ] && [ -f $B/pilotos/bin/rtt_handshake.py ]; then
  ( cd $B/rtt && bash rtt_rodada.sh "$OUT" $P $NOME $IPB.101 $IPB.102 $B/rtt $B/pilotos/bin/rtt_handshake.py 3 > rtt-$NOME-$P.log 2>&1 )
  echo "### RTT $NOME rc=$? $(date -u '+%F %T')"
fi
echo "### fila-d3100 $P fim $(date -u '+%F %T') UTC"
