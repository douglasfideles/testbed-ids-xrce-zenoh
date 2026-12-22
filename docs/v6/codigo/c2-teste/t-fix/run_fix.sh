#!/bin/bash
# c2-rodada, correções do crítico (11/12): regressão com o código FINAL + guarda de base não-v6 +
# caminho positivo do relabel_mitm (parada com o padrão RELABEL_MITM_MAX=0) + conferência ordenada salva.
set -u
R=/root/v6-c2/repo; W=$R/d2-emulation/wifi; L=/root/v6-c2/t-fix; TMPS=/root/v6-c2/tmp
mkdir -p $L $TMPS; cd $R
srt() { tail -n +2 "$1" | cut -d, -f2- | LC_ALL=C sort -S 3G -T $TMPS | md5sum | cut -c1-32; }
snap() { find "$1" -printf '%p %s %T@ %l\n' 2>/dev/null | grep -v '/round.log ' | LC_ALL=C sort | md5sum | cut -c1-32; }
cmpcsv() { # $1 = novo  $2 = entregue
  local a b
  a=$(md5sum < "$1" | cut -c1-32); b=$(md5sum < "$2" | cut -c1-32)
  echo "  bruto:     novo=$a entregue=$b $([ "$a" = "$b" ] && echo IGUAL || echo DIFERENTE)"
  a=$(head -1 "$1" | md5sum | cut -c1-32); b=$(head -1 "$2" | md5sum | cut -c1-32)
  echo "  cabeçalho: $([ "$a" = "$b" ] && echo IGUAL || echo DIFERENTE)"
  echo "  linhas:    novo=$(wc -l < "$1") entregue=$(wc -l < "$2")"
  a=$(srt "$1"); b=$(srt "$2")
  echo "  ordenado sem id: novo=$a entregue=$b $([ "$a" = "$b" ] && echo IGUAL || echo DIFERENTE)"
}
echo "=== $(date -u +%T) código usado"
md5sum $W/{post_compact.sh,wifi_finalize.sh,reextract_split.sh,wifi_round.sh,recap_extra.sh,diag/accept_v6.py,diag/manifest_v6.py} $R/processing/{relabel_mitm.py,fix_flood_labels.py,splice_windows.py,split_pcap_windows.py}

############ A) NetSecBed-wifi Zenoh (4 classes na inundação) ############
T=/root/v6-c2/t-nsz; d=$T/flood/zenoh
rm -rf $d/fix $d/POST_OK $d/fix-flood-labels.log $T/work $T/finalize.log $T/round.log $T/MANIFEST-v6-zenoh.json \
       $R/datasets-limpos/NetSecBed-wifi $R/datasets-sem-ruido/NetSecBed-wifi
echo; echo "=== $(date -u +%T) A1 guarda: post_compact SEM POST_COMPACT_LEGACY numa base de 06/12 (campanha sem pilot_gap_s)"
s0=$(snap $T/flood); REEXTRACT_SPLIT=0 bash $W/post_compact.sh $T zenoh flood; rc=$?; s1=$(snap $T/flood)
echo "A1_RC $rc (esperado 2)  árvore antes=$s0 depois=$s1 $([ "$s0" = "$s1" ] && echo INTACTA || echo MUDOU)"
echo; echo "=== $(date -u +%T) A2 post_compact POST_COMPACT_LEGACY=1 REEXTRACT_SPLIT=0 (só o fix, 4 classes)"
POST_COMPACT_LEGACY=1 REEXTRACT_SPLIT=0 bash $W/post_compact.sh $T zenoh flood; echo "A2_RC $?"
for c in FragBomb Keepalive Sequence Timestamp; do
  a=$(md5sum < $d/fix/flood-Zenoh-$c.csv | cut -c1-32); b=$(md5sum < /root/runs/ns-zenoh/work-fix/flood/flood-Zenoh-$c.csv | cut -c1-32)
  echo "  fix $c novo=$a manual0712=$b $([ "$a" = "$b" ] && echo IGUAL || echo DIFERENTE)"
done
echo; echo "=== $(date -u +%T) A3 caminho positivo do relabel_mitm: 1 fluxo Benign com o MAC do atacante e o IP de 10.0.1.107 injetado na fatia 1; RELABEL_MITM_MAX padrão (0)"
S1=$T/main/zenoh/slice1; ORIGS1=$(readlink -f $S1); rm -f $S1; mkdir -p $S1
for e in $ORIGS1/*; do [ "$(basename $e)" = data-pad ] || ln -s $e $S1/; done
mkdir -p $S1/data-pad
python3 - $ORIGS1/data-pad/dataset-zenoh-emu.csv $S1/data-pad/dataset-zenoh-emu.csv <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline="")))
f = list(rows[0].keys())
atk = next(r["src_mac"] for r in rows if r["src_ip"] == "10.0.1.102")
v = next(r for r in rows if r["src_ip"] == "10.0.1.107" and r["Attack_Type"] == "Benign" and r["dst_ip"] != "10.0.1.102")
x = dict(v); x["id"] = str(max(int(r["id"]) for r in rows) + 1); x["src_mac"] = atk
w = csv.DictWriter(open(sys.argv[2], "w", newline=""), fieldnames=f); w.writeheader(); w.writerows(rows + [x])
print("  injetado: id=%s %s(%s) -> %s:%s, cópia do id %s com src_mac %s -> %s (MAC do atacante)" % (
    x["id"], x["src_ip"], v["src_mac"], x["dst_ip"], x["dst_port"], v["id"], v["src_mac"], atk))
PY
bash $W/wifi_finalize.sh $T/cenario.env $T > $L/A3-finalize.out 2>&1; rc=$?
grep -E "relabel|ERRO|WIFI_FINALIZE_FIM" $L/A3-finalize.out
echo "A3_RC $rc (esperado 1: parada)"; python3 -c "import json;r=json.load(open('$T/work/orig-zenoh.mitm.report.json'));print('  relatório:', {k:r[k] for k in r if not isinstance(r[k],(list,dict))})"
ls $R/datasets-limpos/NetSecBed-wifi 2>/dev/null && echo "  !!! saiu dataset" || echo "  nenhum dataset gravado (correto)"
rm -rf $S1 && ln -s $ORIGS1 $S1 && echo "  fatia 1 restaurada -> $(readlink $S1)"
rm -rf $T/work $T/finalize.log
echo; echo "=== $(date -u +%T) A4 finalize com o padrão (RELABEL_MITM_MAX=0), dados originais"
bash $W/wifi_finalize.sh $T/cenario.env $T > $L/A4-finalize.out 2>&1; echo "A4_RC $?"
grep -E "relabel|inseridos|ok zenoh|WIFI_FINALIZE_FIM" $L/A4-finalize.out
for v in limpos sem-ruido; do echo " $v:"; cmpcsv $R/datasets-$v/NetSecBed-wifi/dataset-zenoh.csv /root/testbed-d2wifi/datasets-$v/NetSecBed-wifi/dataset-zenoh.csv; done

############ B) D3-wifi Zenoh ############
T=/root/v6-c2/t-d3z; d=$T/floodrtt/zenoh
rm -rf $d/data-pad $d/data-pad.fundido $d/data-pad-split $d/POST_OK $d/reextract.log $d/fix $d/fix-flood-labels.log \
       $T/work $T/finalize.log $T/round.log $T/MANIFEST-v6-zenoh.json $R/datasets-limpos/D3-wifi $R/datasets-sem-ruido/D3-wifi
echo; echo "=== $(date -u +%T) B0 cópia do data-pad inteiro de 07/12 (data-pad.fundido do original) para a base de teste"
cp -a /root/runs/d3-zenoh/floodrtt/zenoh/data-pad.fundido $d/data-pad
echo "  $(md5sum < $d/data-pad/dataset-zenoh-emu.csv | cut -c1-32) = $(md5sum < /root/runs/d3-zenoh/floodrtt/zenoh/data-pad.fundido/dataset-zenoh-emu.csv | cut -c1-32) ?"
echo; echo "=== $(date -u +%T) B1 guarda: post_compact sem variável nenhuma (como o wifi_round.sh numa retomada da base de 07/12)"
s0=$(snap $T/floodrtt); bash $W/post_compact.sh $T zenoh floodrtt; rc=$?; s1=$(snap $T/floodrtt)
echo "B1_RC $rc (esperado 2)  árvore antes=$s0 depois=$s1 $([ "$s0" = "$s1" ] && echo INTACTA || echo MUDOU)"
echo; echo "=== $(date -u +%T) B2 post_compact FINAL com POST_COMPACT_LEGACY=1 (folga lida da campanha: sem chave = 0 -> corte com --atacante, como em 07/12)"
POST_COMPACT_LEGACY=1 bash $W/post_compact.sh $T zenoh floodrtt; echo "B2_RC $?"
echo " floodrtt data-pad (novo) x /root/runs/d3-zenoh/floodrtt/zenoh/data-pad (07/12):"
cmpcsv $d/data-pad/dataset-zenoh-emu.csv /root/runs/d3-zenoh/floodrtt/zenoh/data-pad/dataset-zenoh-emu.csv
echo; echo "=== $(date -u +%T) B3 finalize com o padrão (RELABEL_MITM_MAX=0)"
EXTRA_SPLICE_SPECS="port_scan|Scan|ATTACK-Scan|||recap
fuzzing|Fuzzing|ATTACK-Fuzzing|||recapfz" bash $W/wifi_finalize.sh $T/cenario.env $T > $L/B3-finalize.out 2>&1; echo "B3_RC $?"
grep -E "relabel|inseridos|ok zenoh|WIFI_FINALIZE_FIM|ERRO" $L/B3-finalize.out
for v in limpos sem-ruido; do echo " $v:"; cmpcsv $R/datasets-$v/D3-wifi/dataset-zenoh.csv /root/testbed-d2wifi/datasets-$v/D3-wifi/dataset-zenoh.csv
  for s in DoS-Heavy Scan Fuzzing; do cmp -s $R/datasets-$v/D3-wifi/splice-zenoh-$s.json /root/testbed-d2wifi/datasets-$v/D3-wifi/splice-zenoh-$s.json && echo "  splice-$s.json IGUAL" || echo "  splice-$s.json DIFERENTE: $(cat $R/datasets-$v/D3-wifi/splice-zenoh-$s.json | head -c 300) || entregue: $(head -c 300 /root/testbed-d2wifi/datasets-$v/D3-wifi/splice-zenoh-$s.json)"; done
done
cp -f $T/finalize.log $L/B3-finalize.log; cp -f $T/MANIFEST-v6-zenoh.json $L/B3-MANIFEST-v6-zenoh.json 2>/dev/null
cp -f /root/v6-c2/t-nsz/MANIFEST-v6-zenoh.json $L/A4-MANIFEST-v6-zenoh.json 2>/dev/null
echo "=== $(date -u +%T) originais intactos? (mtime)"
ls -la --time-style=+%F_%T /root/runs/d3-zenoh/floodrtt/zenoh/ /root/runs/ns-zenoh/flood/zenoh/ | grep -E "data-pad|POST|fix" 
stat -c '%n %y' /root/testbed-d2wifi/datasets-*/D3-wifi/dataset-zenoh.csv /root/testbed-d2wifi/datasets-*/NetSecBed-wifi/dataset-zenoh.csv
rm -rf $TMPS
echo FIX_FIM
