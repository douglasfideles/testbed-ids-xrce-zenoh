#!/bin/bash
# Item 9/10: janelas do D1 com XAI_WIN_GAP_MS=150000 (o DiscoveryFlood e o RoguePublisher do clássico têm 2 fluxos
# por janela a ~120 s; com 60 s viram 2 grupos). Testa também que o cache do preparo é refeito quando o gap muda.
set -u
B=/root/v6-c4; R=$B/r-new
D="docker run --rm --cpus 4 -e XAI_JOBS=4 -v $B:$B -v /root/analise:/root/analise:ro -w $B -e ANALYSIS_ROOT=$R -e XAI_SPLIT_SEED=20261210"
echo "### prep D1 com gap 150000 (o cache com gap 60000 deve ser refeito)"
$D -e XAI_WIN_GAP_MS=150000 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1
$D -e XAI_WIN_GAP_MS=150000 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1   # agora do cache
$D -e XAI_WIN_GAP_MS=150000 d2/xai python $R/processing/transfer_xai.py prep --scenarios D1-proto
$D d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1 D1-proto --split all --out $B/cal/janelas-todas-gap150-TESTE.csv
$D d2/xai python $R/processing/transfer_xai.py janelas --scenarios D1 D1-proto --split train --out $B/cal/janelas-calibracao-gap150-TESTE.csv
V="docker run --rm --cpus 4 -v $B:$B -v /root/analise:/root/analise:ro -w $B d2/xai python $B/verify_v6.py --root /root/analise --prereg $B/PREREG-rascunho.md"
echo "### verify D2-wifi x D1 com a lista gap 150000"
$V --new D2-wifi --ref D1 --perfil D2 --cal-windows $B/cal/janelas-calibracao-gap150-TESTE.csv --out $B/out/QUAL-D2-wifi-cal150.md; echo "rc=$?"
echo "### verify NetSecBed-wifi x D1-proto com a lista gap 150000"
$V --new NetSecBed-wifi --ref D1-proto --perfil NetSecBed --cal-windows $B/cal/janelas-calibracao-gap150-TESTE.csv --out $B/out/QUAL-NetSecBed-wifi-cal150.md; echo "rc=$?"
echo "### FIM"
