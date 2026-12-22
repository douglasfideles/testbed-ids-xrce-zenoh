#!/bin/bash
# janelas de calibração da v6: XAI_SPLIT_SEED=20261210, GroupShuffleSplit 70/30 por janela, família limpos (a da avaliação, §3.6)
# oficial: XAI_WIN_GAP_MS=150000 no clássico e no NetSecBed (PREREG-rascunho item 13); variante: 60000 no clássico (texto do §3.6)
set -u
B=/root/v6-janelas; R=$B/root
for G in 150000 60000; do
  D="docker run --rm --cpus 3 -e XAI_JOBS=3 -v $B:$B -v /root/analise:/root/analise:ro -w $R -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210"
  echo "### gap clássico $G  $(date -u +%T)"
  $D -e XAI_WIN_GAP_MS=$G d2/xai python $R/processing/transfer_xai.py prep --scenarios D1-v6 || exit 1
  $D -e XAI_WIN_GAP_MS=150000 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1-proto || exit 1
  $D d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1-v6 D1-proto --split train --out $B/janelas-calibracao-gap$G.csv || exit 1
  $D d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1-v6 D1-proto --split all --out $B/janelas-todas-gap$G.csv || exit 1
  mkdir -p $B/prep-gap$G; cp -a $R/xai/prep-split20261210/*.json $R/xai/prep-split20261210/*.janelas.csv $B/prep-gap$G/ 2>/dev/null
done
md5sum $B/*.csv
echo JANELAS_FIM
