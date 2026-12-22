#!/bin/bash
# Teste do item 10 (verify_v6.py) na Linode, sobre os dados da v5 (plano §3.4), com o PREREG-RASCUNHO e uma lista
# de janelas de calibração de TESTE feita do D1 atual (o D1-v6 ainda não existe). Só leitura em /root/analise.
set -u
B=/root/v6-c4; R=$B/r-new
D="docker run --rm --cpus 4 -e XAI_JOBS=4 -v $B:$B -v /root/analise:/root/analise:ro -w $B"
echo "### janelas de calibração de teste (split 20261210, família limpos)"
$D -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1
$D -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1-proto
$D -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210 d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1 D1-proto --split all --out $B/cal/janelas-todas-TESTE.csv
$D -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210 d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1 D1-proto --split train --out $B/cal/janelas-calibracao-TESTE.csv
V="$D d2/xai python $B/verify_v6.py --root /root/analise --prereg $B/PREREG-rascunho.md"
for spec in "D2-wifi D1 D2" "D3-wifi D1 D3" "NetSecBed-wifi D1-proto NetSecBed"; do
  set -- $spec
  echo "### verify $1 x $2 (perfil $3), sem janelas"
  $V --new $1 --ref $2 --perfil $3 --cal-windows /nao/existe.csv --out $B/out/QUAL-$1-semcal.md; echo "rc=$?"
  echo "### verify $1 x $2 (perfil $3), com janelas de TESTE"
  $V --new $1 --ref $2 --perfil $3 --cal-windows $B/cal/janelas-calibracao-TESTE.csv --out $B/out/QUAL-$1-cal.md; echo "rc=$?"
done
# (sem controle D1-r2 × D1: o D1-r2 é o alvo cego da v6 (PLANO §3.6, regra 2); não se calcula nada nele antes do aceite)
echo "### FIM"
