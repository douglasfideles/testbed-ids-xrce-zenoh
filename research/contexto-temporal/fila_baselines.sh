#!/usr/bin/env bash
# Roda as referências (linhas de base) em todos os modos, esperando cada uma. Uso: ./fila_baselines.sh
cd "$(dirname "$0")"
run() { until python3 remote.py run "$1" "$2" --max-wait 500; [ $? -ne 75 ]; do :; done; }
for b in b0_fluxo b1_kdd b2_afterimage b3_kdd_vinculo; do run baselines/$b.py subset & sleep 2; done; wait
run baselines/b3_kdd_vinculo.py diag &
run baselines/b3_kdd_vinculo.py ablate &
run baselines/b3_kdd_vinculo.py full & 
wait
run baselines/b0_fluxo.py ablate &
run baselines/b3_kdd_vinculo.py heldout &
wait
run baselines/b0_fluxo.py full
run baselines/b0_fluxo.py heldout
run baselines/b1_kdd.py full
run baselines/b1_kdd.py heldout
echo FILA_BASELINES_FIM
