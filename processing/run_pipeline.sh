#!/bin/bash
# Pipeline completo: pcaps -> fluxos (nfstream) -> dataset rotulado (CICIDS).
# Resumível (extract pula fluxos já feitos). Requer o venv com nfstream.
#   uso: run_pipeline.sh <dir_pcaps> <dir_saida> [python] [dir_rotulos] [fase]
#   run3 (2 fases no mesmo dir, separadas pelas datas abaixo):
#     run_pipeline.sh d1-physical/run3/pcaps d1-physical/run3
#   run4 (só XRCE, 3 nós; TODOS os pcaps do dir são da fase):
#     run_pipeline.sh d1-physical/run4/pcaps d1-physical/run4 /tmp/fvenv/bin/python labels/run4 xrce
# Nunca juntar pcaps de runs diferentes no mesmo dir: o XRCE do run3 (2 nós) foi substituído pelo run4.
set -e
PCAPS=${1:?dir dos pcaps}
OUT=${2:?dir de saida}
PY=${3:-/tmp/fvenv/bin/python}
HERE=$(dirname "$(readlink -f "$0")")
REPO=$(dirname "$HERE")
LABELS=${4:-$REPO/labels/run3}   # contém labels-<fase>-3d.csv
ONLY=${5:-}                      # xrce|zenoh: run de uma fase só (sem filtro por data)
case "$ONLY" in ""|xrce|zenoh) ;; *) echo "fase inválida: $ONLY"; exit 2;; esac
PHASES=${ONLY:-xrce zenoh}
FLOWS=$OUT/flows; mkdir -p "$FLOWS" "$OUT"

echo "== 1) extração de fluxos (nfstream) =="
$PY "$HERE/extract_features.py" --pcap-dir "$PCAPS" --out-dir "$FLOWS"

echo "== 2) rotulagem por fase ($PHASES) =="
if [ -n "$ONLY" ]; then
  ls "$FLOWS"/*.flows.csv > "$OUT/${ONLY}_list.txt"
else
  # run3: XRCE (25/10 22:29 -> 27/10 10:29) e Zenoh (27/10 10:29 -> 28/10 22:29)
  ls "$FLOWS"/*.flows.csv | grep -E 'cap_20261025-2[23]|cap_20261026-|cap_20261027-0[0-9]' > "$OUT/xrce_list.txt" || true
  ls "$FLOWS"/*.flows.csv | grep -E 'cap_20261027-(1[0-9]|2[0-9])|cap_20261028-' > "$OUT/zenoh_list.txt" || true
fi
for d in $PHASES; do
  # linka em subdir p/ o --flows-dir
  mkdir -p "$OUT/$d"; rm -f "$OUT/$d"/*.flows.csv 2>/dev/null || true
  while read f; do ln -sf "../flows/$(basename "$f")" "$OUT/$d/"; done < "$OUT/${d}_list.txt"  # relativo: sobrevive a mv do dir
  $PY "$HERE/label_flows.py" --flows-dir "$OUT/$d" --labels "$LABELS/labels-$d-3d.csv" --out "$OUT/dataset-$d.csv"
done

echo "== 3) resumo =="
for d in $PHASES; do
  echo "-- $d --"; $PY - "$OUT/dataset-$d.csv" <<'PYX'
import csv,sys,collections
f=sys.argv[1]; at=collections.Counter(); lab=collections.Counter()
for r in csv.DictReader(open(f)): at[r["Attack_Type"]]+=1; lab[r["Label"]]+=1
print("  Label:",dict(lab)); print("  Attack_Type:",dict(at))
PYX
done
echo "Pronto. Datasets: $(for d in $PHASES; do printf "%s " "$OUT/dataset-$d.csv"; done)"
