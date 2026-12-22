#!/bin/bash
# gera_cenarios_v61.sh <ZP_TCP_SNDBUF> — cenários da recaptura v6.1 do D2 e do D3 Zenoh (ADENDO-v6.1, seções 2 e 10).
# Cópia dos cenários CONGELADOS com o nome do dataset trocado e as três linhas da correção no fim. Nada mais muda.
set -eu
SB=${1:?uso: gera_cenarios_v61.sh <ZP_TCP_SNDBUF>}
H=$(cd "$(dirname "$0")" && pwd); S=$(dirname "$H")/scenarios/v6
for n in 2 3; do
  src=$S/d${n}v6-zenoh.env; dst=$H/d${n}v61-zenoh.env
  [ "$(grep -c "^DATASET_NAME=D${n}-wifi-v6\$" "$src")" = 1 ] || { echo "ERRO: DATASET_NAME inesperado em $src"; exit 1; }
  { echo "# v6.1 (PÓS-HOC, docs/v6/ADENDO-v6.1.md seções 2 e 10): cópia do d${n}v6-zenoh.env congelado (md5 $(md5sum "$src" | cut -c1-32))"
    echo "# com DATASET_NAME=D${n}-wifi-v6.1 e as três linhas da correção do envio TCP do nó no fim. Roda pela cópia sombra."
    sed "s/^DATASET_NAME=D${n}-wifi-v6\$/DATASET_NAME=D${n}-wifi-v6.1/" "$src"
    echo "# ---- v6.1: envio TCP do nó Zenoh (uma publicação por segmento, buffer de envio curto) ----"
    echo "NODE_IMAGE_ZENOH=d2/node_zenohpico:v61"
    echo "ZP_TCP_EOR=1"
    echo "ZP_TCP_SNDBUF=$SB"; } > "$dst"
  echo "== $dst"; diff "$src" "$dst" || true
done
