#!/usr/bin/env bash
# Roda benign_episodio_perm.py na Linode, um módulo por vez, cada um sob o flock da fila leve (os outros agentes
# entram entre um módulo e o outro). Executado NA Linode, a partir de /root/ctx/research/contexto-temporal/dos-scan-diag.
#   nohup bash rodar_linode.sh b1_kdd:100:20 b3_kdd_vinculo:100:20 ... > out/fila.log 2>&1 &
# Cada argumento: <modulo em mods/>:<n permutações (ii)>:<n permutações de contexto (iii)>
set -u
cd /root/ctx/research/contexto-temporal/dos-scan-diag
D="docker run --rm -e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 \
-e PYTHONWARNINGS=ignore -v /root/ctx:/root/ctx -v /root/analise:/root/analise \
-w /root/ctx/research/contexto-temporal d2/xai python3"
for spec in "$@"; do
  IFS=: read -r mod np nc <<< "$spec"
  echo "[$(date +%T)] início $mod (perm $np, ctx $nc)"
  flock /tmp/ctx-leve.lock $D dos-scan-diag/benign_episodio_perm.py "dos-scan-diag/mods/$mod.py" \
    --out "dos-scan-diag/out/$mod.json" --n-perm "$np" --n-ctx "$nc" > "out/$mod.log" 2>&1
  echo "[$(date +%T)] fim $mod rc=$?"
done
echo FILA_FIM
