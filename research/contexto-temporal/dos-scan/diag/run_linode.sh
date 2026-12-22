#!/bin/bash
# Roda contrafactual_taxa.py na Linode, no mesmo docker do remote.py, sob o lock leve.
# uso (na Linode): dos-scan-diag/ctrl_taxa/run_linode.sh <tag> <args do script...>
tag=$1; shift
cd /root/ctx/research/contexto-temporal
D=dos-scan-diag/ctrl_taxa
flock /tmp/ctx-leve.lock docker run --rm --name ctrltaxa-$tag -e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba \
  -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONWARNINGS=ignore -v /root/ctx:/root/ctx -v /root/analise:/root/analise \
  -w /root/ctx/research/contexto-temporal d2/xai python3 $D/contrafactual_taxa.py --out $D/saida/$tag.json "$@" \
  > $D/$tag.log 2>&1
echo $? > $D/$tag.rc
