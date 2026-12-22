#!/bin/bash
# Piloto v6.2 (ADENDO-v6.1 §27.3): R1-R3 (analisa_rst_v62.py), R4 (analisa_piloto_v61.py), R5 (v62_medidas.py) por fatia.
# uso: [F="fatias"] avalia_piloto_v62.sh <dir_piloto> [imagem]   (padrão: ctl62 rst62a rst62b)
set -u
P=$1; IMG=${2:-d2/analysis}; R=/root/testbed-d2wifi; V=$R/d2-emulation/wifi
OUT=$P/avaliacao; mkdir -p $OUT
F="${F:-ctl62 rst62a rst62b}"
run() { docker run --rm -v /root:/root -w $OUT --entrypoint python3 $IMG "$@"; }
echo "== R1-R3 (D1-v6: R1 0,978; R2 17; R3 37 de 132 episódios, 34/38 = 0,86)"
run $V/v62/analisa_rst_v62.py $(for f in $F; do echo $P/$f/data-pad/dataset-zenoh-emu.csv; done) \
    --cal $V/v62/cal-lwip-rst-D1v6.json --nome $F | tee $OUT/r1-r3.txt
echo "== R4 (C1 = 0 %; C2 não piora contra ctl62)"
for f in $F; do run $V/v61/analisa_piloto_v61.py --piloto $P/$f/data-pad/dataset-zenoh-emu.csv --nome $f --out $OUT/r4-$f.json; done | tee $OUT/r4.txt
echo "== R5 (≥2 SYN-ACK nos 5 primeiros s ≤ resto da janela)"
C="Attack_Type,src_port,bidirectional_first_seen_ms,bidirectional_duration_ms,bidirectional_packets,dst2src_syn_packets,fatia"
echo "$C" > $OUT/rodada-vazia.csv
cp $R/docs/v6/pilotos/dados/V62/v62_medidas.py $OUT/ 2>/dev/null || true
run $OUT/v62_medidas.py $OUT/r5.csv $OUT/rodada-vazia.csv $(for f in $F; do echo $f=$P/$f; done) | tee $OUT/r5.txt
echo "== episódios do injetor"
for f in $(echo $F | tr " " "\n" | grep rst); do echo "$f: $(cat $P/$f/lwip_rst-*.log | grep -vc inicio) eventos; $(cat $P/$f/lwip_rst-*.log | grep -o '"ev": "[a-z_]*"' | sort | uniq -c | tr '\n' ' ')"; done | tee $OUT/injetor.txt
# rodada 2 (§27.5): R1-R3 agrupados
if [ -n "${R2CAL:-}" ]; then
  echo "== R1-R3 agrupados (§27.5)"
  run $V/v62/avalia_r2_v62.py --cal $R2CAL --d1 $V/v62/aglo-D1v6.json $(for f in $F; do echo --fatia $P/$f; done) --out $OUT/r2-agrupado.json | grep -v Warn | tee $OUT/r2-agrupado.txt
fi
echo AVALIA_FIM
