#!/bin/bash
# Rerrotula o MitM (relabel_mitm.py) e regera datasets-limpos/ e datasets-sem-ruido/
# para D1, D2 e D3-36h (release v2, 17/11/2026).
# Processa num diretório de trabalho em ext4 (o D: lê a ~13 MB/s) e copia de volta.
# Retomável: etapas com saída pronta são puladas.
#   uso: regen_mitm_v2.sh [dir_de_trabalho]   (padrão: ~/mitm-work)
set -u
REPO=$(dirname "$(dirname "$(readlink -f "$0")")")
W=${1:-$HOME/mitm-work}; LOG=$W/log.txt; mkdir -p "$W"; cd "$W"
log(){ echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
# cenário | rotulado de entrada (relativo ao repo) | atacante | rótulos (só D1) | dir de saída | proto
# JOBS_FILE (opcional): arquivo com linhas nesse formato (# = comentário). Usar para as RÉPLICAS
# (ver processing/jobs-replicas.example.txt), com dir de saída próprio (D1-r2, D2-r2, ...):
# a lista padrão abaixo REGRAVA datasets-{limpos,sem-ruido}/{D1,D2,D3-36h}.
if [ -n "${JOBS_FILE:-}" ]; then mapfile -t JOBS < <(grep -v '^[[:space:]]*#' "$JOBS_FILE" | grep '|'); else
JOBS=(
"D1|d1-physical/run4/dataset-xrce.fixed.csv|192.168.0.102|labels/run4/labels-xrce-3d.csv|D1|xrce"
"D1|d1-physical/run5/dataset-zenoh.csv|192.168.0.102|labels/run5/labels-zenoh-3d.validas.csv|D1|zenoh"
"D2|d2-emulation/runs/d2-n12-v2/xrce/data/dataset-xrce-emu.csv|10.0.0.102||D2|xrce"
"D2|d2-emulation/runs/d2-n12-v2/zenoh/data/dataset-zenoh-emu.csv|10.0.1.102||D2|zenoh"
"D3|d2-emulation/runs/d3-36h/data/dataset-xrce-emu.csv|10.0.0.102||D3-36h|xrce"
"D3|d2-emulation/runs/d3-36h/data/dataset-zenoh-emu.csv|10.0.1.102||D3-36h|zenoh"
)
fi
ODS=$(for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"; echo "$od"; done | sort -u)
log "== 1) copia entradas para $W =="
for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"
  mkdir -p "$(dirname "$inp")"
  [ -s "$inp" ] && [ "$(stat -c %s "$inp")" = "$(stat -c %s "$REPO/$inp")" ] || cp "$REPO/$inp" "$inp"
  log "  ok $inp ($(du -h "$inp" | cut -f1))"
done
for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"   # rótulos citados nos jobs
  [ -z "$lab" ] || { mkdir -p "$(dirname "$lab")"; cp "$REPO/$lab" "$lab"; }
done
log "== 2) rerrotula MitM (paralelo) =="
for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"
  out="${inp%.csv}.mitm.csv"
  [ -s "${out%.csv}.report.json" ] && continue
  python3 "$REPO/processing/relabel_mitm.py" --in "$inp" --out "$out" --attacker "$atk" \
     ${lab:+--labels "$lab"} >> "$LOG" 2>&1 &
done; wait
log "== 3) limpeza nos dois modos (6 por vez) =="
for v in limpos:protocolo sem-ruido:sem-ruido; do
  for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"
    o="datasets-${v%%:*}/$od"; mkdir -p "$o"
    [ -s "$o/dataset-$pr.report.json" ] && continue
    python3 "$REPO/processing/clean_dataset.py" --in "${inp%.csv}.mitm.csv" --out "$o/dataset-$pr.csv" \
       --scenario "$sc" --report "$o/dataset-$pr.report.json" --modo "${v#*:}" >> "$LOG" 2>&1 &
  done; wait
done
log "== 4) copia de volta (relatórios primeiro, depois CSVs) =="
for v in limpos sem-ruido; do for od in $ODS; do
  mkdir -p "$REPO/datasets-$v/$od"; cp datasets-$v/$od/*.report.json "$REPO/datasets-$v/$od/"; done; done
for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"
  cp "${inp%.csv}.mitm.report.json" "$REPO/$(dirname "$inp")/"; done
log "  relatórios copiados"
for v in limpos sem-ruido; do for od in $ODS; do for pr in xrce zenoh; do
  [ -f "datasets-$v/$od/dataset-$pr.csv" ] || continue
  cp "datasets-$v/$od/dataset-$pr.csv" "$REPO/datasets-$v/$od/dataset-$pr.csv" && log "  ok datasets-$v/$od/dataset-$pr.csv"
done; done; done
for j in "${JOBS[@]}"; do IFS='|' read -r sc inp atk lab od pr <<<"$j"
  cp "${inp%.csv}.mitm.csv" "$REPO/${inp%.csv}.mitm.csv" && log "  ok ${inp%.csv}.mitm.csv"; done
log "== FIM =="
