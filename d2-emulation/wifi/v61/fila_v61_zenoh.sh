#!/bin/bash
# Fila da recaptura v6.1 do D2 e do D3 Zenoh na Vultr (ADENDO-v6.1). Roda o wifi_round.sh CONGELADO a partir da
# cópia sombra (/root/runs/v6/pilotos/V61/shadow), cuja única diferença para o repositório é o topo_wifi.v61.patch.
# Os datasets saem em <sombra>/datasets-{limpos,sem-ruido}/D{2,3}-wifi-v6.1. Uma rodada por vez, como a fila da v6.
SH=${SHADOW:-/root/runs/v6/pilotos/V61/shadow}; V=/root/testbed-d2wifi/d2-emulation/wifi/v61; B=/root/runs/v6
cd "$SH" || exit 1
[ -z "$(pgrep -f 'topo_wifi[.]py')" ] || { echo "há fatia rodando; não começo"; exit 1; }
echo "### fila-v61 inicio $(date -u '+%F %T') UTC  PREREG $(sha256sum docs/v6/PREREG.md | cut -c1-64)  rmem_max=$(sysctl -n net.core.rmem_max)"
echo "### topo sombra $(md5sum d2-emulation/wifi/topo_wifi.py | cut -c1-32)  wifi_round $(md5sum d2-emulation/wifi/wifi_round.sh | cut -c1-32)  imagem $(docker images --no-trunc --format '{{.ID}}' d2/node_zenohpico:v61)"
diff -rq /root/testbed-d2wifi/d2-emulation "$SH/d2-emulation" -x '__pycache__' -x 'runs' -x 'v61' | head -n 10
SLICES_PARALLEL=6 bash d2-emulation/wifi/wifi_round.sh $V/d2v61-zenoh.env $B/d2-zenoh-v61 &&
SLICES_PARALLEL=4 bash d2-emulation/wifi/wifi_round.sh $V/d3v61-zenoh.env $B/d3-zenoh-v61
echo "### fila-v61 fim rc=$? $(date -u '+%F %T') UTC"
