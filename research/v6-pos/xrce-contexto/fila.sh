#!/bin/bash
# Trilha xrce-contexto: fila de execuções (posterior à abertura). Log: fila.log (marca FILA_FIM).
D=/root/analise/v6-abertura/pos/st2/xrce-contexto; L=$D/fila.log
E="-e ANALYSIS_ROOT=/root/analise -e NUMBA_CACHE_DIR=/tmp/numba -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg -e XAI_SPLIT_SEED=20261210 -e XAI_WIN_GAP_MS=150000"
log(){ echo "[$(date -u +%F\ %T)] $*" >> "$L"; }
run(){ nome=$1; shift
  log "inicio $nome"
  flock /tmp/st2.lock docker run --rm --cpus 3 --name st2-xc-$nome $E -v /root:/root -w /root/testbed-d2wifi --entrypoint python3 d2/xai -W ignore "$@" > $D/$nome.log 2>&1
  log "fim $nome rc=$?"; }
S1="--seeds 20261123"
for job in "$@"; do case $job in
  repro) run repro $D/st2_ctx.py --ctx whole $S1 --dump-df --out $D/r_whole_s1.json ;;
  diagdf) run diagdf $D/diag_df.py --out $D/diag_df ;;
  part) run part $D/st2_ctx.py --ctx part --out $D/r_part.json ;;
  win) run win $D/st2_ctx.py --ctx win --out $D/r_win.json ;;
  cap5k) run cap5k $D/st2_ctx.py --cap 5000 $S1 --dump-df --out $D/r_cap5000.json ;;
  cap60k) run cap60k $D/st2_ctx.py --cap 60000 $S1 --dump-df --out $D/r_cap60000.json ;;
  perm) run perm $D/st2_ctx.py --perm $S1 --out $D/r_perm.json ;;
  ac) run ac $D/st2_ctx.py --fset A-C $S1 --out $D/r_AC.json ;;
  subben) run subben $D/st2_ctx.py --scenarios D1-r2 D3-wifi-v6f --train-only D3-wifi-v6f --sub-benign D3-wifi-v6f:10330:5 $S1 --dump-df --out $D/r_subbenign.json ;;
  cap0) run cap0 $D/st2_ctx.py --cap 0 $S1 --dump-df --out $D/r_cap0.json ;;
esac; done
log FILA_FIM
