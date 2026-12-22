#!/bin/bash
# gera_cenarios_v62.sh — cenários da v6.2 do D2 Zenoh (ADENDO-v6.1 §27.4 e §27.6): cópia do d2v61-zenoh.env com o
# DATASET_NAME trocado e as linhas da v6.2 no fim (atacante v62b, injetor lwIP, calibração corrigida, semente por
# captura). Roda no host, dentro do repositório (/root/testbed-d2wifi/d2-emulation/wifi/v62).
set -eu
H=$(cd "$(dirname "$0")" && pwd); src=$(dirname "$H")/v61/d2v61-zenoh.env
CAL=${CAL:-/root/runs/v6/pilotos/V62/shadow/d2-emulation/wifi/v62/cal-lwip-rst-D1v6.dir.json}
[ "$(grep -c '^DATASET_NAME=D2-wifi-v6.1$' "$src")" = 1 ] || { echo "ERRO: DATASET_NAME inesperado em $src"; exit 1; }
# Argumentos opcionais "suf:off" (§28: "-r4:30000" "-r5:40000"); sem argumento, as três da §27.7.
[ $# -gt 0 ] && LST=("$@") || LST=(":0" "-r2:10000" "-r3:20000")
for x in "${LST[@]}"; do
  suf=${x%%:*}; off=${x##*:}; dst=$H/d2v62-zenoh$suf.env
  { echo "# v6.2 (PÓS-ABERTURA, ADENDO-v6.1 §27): cópia do v61/d2v61-zenoh.env (md5 $(md5sum "$src" | cut -c1-32))"
    echo "# com DATASET_NAME=D2-wifi-v6.2$suf e as linhas da v6.2 no fim. Roda pela sombra V62."
    sed "s/^DATASET_NAME=D2-wifi-v6.1\$/DATASET_NAME=D2-wifi-v6.2$suf/" "$src"
    echo "# ---- v6.2: início do DoS-Heavy (§23) e fim de sessão do nó como no ESP32 (§27) ----"
    echo "ATTACKER_IMAGE=d2/attacker:v62b"
    echo "NODE_LWIP_RST=1"
    echo "LWIP_RST_CAL=$CAL"
    echo "LWIP_RST_SEED_OFF=$off"; } > "$dst"
  echo "== $dst"; diff "$src" "$dst" || true
done
