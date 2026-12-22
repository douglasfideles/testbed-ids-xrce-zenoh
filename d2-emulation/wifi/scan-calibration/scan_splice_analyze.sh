#!/bin/bash
# Monta o cenário D2-wifi-scan (janelas de Scan recapturadas com taxa fixa) e refaz a análise.
set -u
A=/root/analise; W=$A/work-scan; R=/root/testbed-d2wifi/d2-emulation/wifi/runs; NEW=D2-wifi-scan
mkdir -p "$W"; log(){ echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$A/scanfix.log"; }
py(){ docker run --rm --name "analise-$$-$RANDOM" -v $A:$A -v /root/runs:/root/runs:ro -v /root/testbed-d2wifi:/root/testbed-d2wifi:ro -w $A -e PYTHONDONTWRITEBYTECODE=1 --entrypoint "" d2/analysis "$@"; }
for p in xrce zenoh; do
  log "splice $p"
  py python3 processing/splice_windows.py --orig /root/runs/d2-wifi/$p/data/dataset-$p-emu.mitm.csv \
     --orig-labels "/root/runs/d2-wifi/$p/slice*/labels/labels-$p-emu.v.csv" --orig-tz -3 \
     --new $R/scanfix-$p/data/dataset-$p-emu.csv --new-labels $R/scanfix-$p/labels/labels-$p-emu.csv --new-tz 0 \
     --tipo port_scan --rotulo Scan --out $W/dataset-$p-emu.scan.csv --report $W/splice-$p.json 2>&1 | tee -a "$A/scanfix.log"
  [ -s $W/dataset-$p-emu.scan.csv ] || { log "ERRO: splice $p não gerou saída"; exit 1; }
  for v in limpos:protocolo sem-ruido:sem-ruido; do
    o=$A/datasets-${v%%:*}/$NEW; mkdir -p $o
    py python3 processing/clean_dataset.py --in $W/dataset-$p-emu.scan.csv --out $o/dataset-$p.csv --scenario D2 \
       --report $o/dataset-$p.report.json --modo ${v#*:} >> "$A/scanfix.log" 2>&1 || { log "ERRO: clean $p ${v#*:}"; exit 1; }
    cp $W/splice-$p.json $o/splice-$p.json
  done
  log "ok $p: $(wc -l < $A/datasets-sem-ruido/$NEW/dataset-$p.csv) linhas no sem-ruído"
done
for v in limpos sem-ruido; do cat > $A/datasets-$v/$NEW/LEIA-ME.md <<TXT
# D2-wifi-scan

Igual ao D2-wifi (24 fatias, Mininet-WiFi + hwsim 802.11g, 02/12/2026), exceto pelas 9 janelas de
Scan de cada protocolo. No D2-wifi o nmap rodou a cerca de 0,4x a taxa do D1. Aqui essas janelas
foram recapturadas numa fatia isolada com a taxa do nmap fixada (--min-rate; XRCE $(cat $W/rate-xrce 2>/dev/null)/s,
Zenoh $(cat $W/rate-zenoh 2>/dev/null)/s) e postas no lugar das originais, com os carimbos de tempo deslocados
para o horário de cada janela original (processing/splice_windows.py; contagens em splice-*.json).
Todo fluxo que começa dentro de uma janela de Scan, ataque ou benigno, vem da recaptura.
Os pcaps da rodada completa NÃO contêm essas janelas recapturadas.
TXT
done
rm -rf "$W"/dataset-*.csv
cd $A && NEW=$NEW OTHER_SCENARIOS="D2 D2-wifi" PY_OPTS="--cpus 4" bash processing/vm_analysis.sh cache analyze pack >> "$A/scanfix.log" 2>&1
log "SCANFIX_FIM"
