#!/bin/bash
# Fila da v6.2 do D2 Zenoh na Vultr (ADENDO-v6.1 §27.4/§27.6): três capturas (D2-wifi-v6.2, -r2, -r3), uma por vez,
# pelo wifi_round.sh congelado a partir da sombra V62. Depois de cada uma: RTT nos .v.pcap e só então apaga os .v.pcap
# (prática da §21). Trava de disco: não começa uma captura com menos de MIN_GB livres; para e registra.
SH=${SHADOW:-/root/runs/v6/pilotos/V62/shadow}; V=/root/testbed-d2wifi/d2-emulation/wifi/v62; B=/root/runs/v6
MIN_GB=${MIN_GB:-25}
cd "$SH" || exit 1
[ -z "$(pgrep -f 'topo_wifi[.]py')" ] || { echo "há fatia rodando; não começo"; exit 1; }
echo "### fila-v62 inicio $(date -u '+%F %T') UTC rmem_max=$(sysctl -n net.core.rmem_max)"
echo "### topo $(md5sum d2-emulation/wifi/topo_wifi.py | cut -c1-32) wifi_round $(md5sum d2-emulation/wifi/wifi_round.sh | cut -c1-32) lwip_rst $(md5sum d2-emulation/wifi/v62/lwip_rst.py | cut -c1-32) cal $(md5sum d2-emulation/wifi/v62/cal-lwip-rst-D1v6.dir.json | cut -c1-32)"
echo "### imagens nó $(docker images --no-trunc --format '{{.ID}}' d2/node_zenohpico:v61) atacante $(docker images --no-trunc --format '{{.ID}}' d2/attacker:v62b)"
# Argumentos opcionais = sufixos das capturas (§28: -r4 -r5); sem argumento, as três da §27.7.
[ $# -gt 0 ] && SUFS=("$@") || SUFS=("" -r2 -r3)
for suf in "${SUFS[@]}"; do
  livre=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
  [ "$livre" -ge "$MIN_GB" ] || { echo "### PARADA: ${livre} GB livres < ${MIN_GB} antes de D2-wifi-v6.2$suf $(date -u '+%F %T')"; break; }
  echo "### D2-wifi-v6.2$suf inicio $(date -u '+%F %T') livre=${livre}G cenario $(md5sum $V/d2v62-zenoh$suf.env | cut -c1-32)"
  SLICES_PARALLEL=6 bash d2-emulation/wifi/wifi_round.sh $V/d2v62-zenoh$suf.env $B/d2-zenoh-v62$suf; rc=$?
  echo "### D2-wifi-v6.2$suf rc=$rc $(date -u '+%F %T')"
  ( cd $B/rtt && bash rtt_rodada.sh $B/d2-zenoh-v62$suf zenoh D2-wifi-v6.2$suf 10.0.1.101 10.0.1.102 $B/rtt \
      $B/pilotos/bin/rtt_handshake.py 3 > rtt-D2-wifi-v6.2$suf-zenoh.log 2>&1 ); echo "### RTT D2-wifi-v6.2$suf rc=$? $(date -u '+%F %T')"
  [ -s $B/rtt/rtt-D2-wifi-v6.2$suf-zenoh.csv ] && find $B/d2-zenoh-v62$suf -name "*.v.pcap" -size +100M -print -delete
done
echo "### fila-v62 fim $(date -u '+%F %T') UTC"
