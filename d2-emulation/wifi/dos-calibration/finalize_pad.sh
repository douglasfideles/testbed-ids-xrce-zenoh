#!/bin/bash
# Monta o D2-wifi com (1) padding Ethernet de 60 B nos quadros recebidos pelo broker e (2) as janelas de
# DoS-Heavy do Zenoh recapturadas. O resultado passa a ser O D2-wifi; a versão anterior vai para $A/pre-pad/.
# Pré-requisitos: pad_reprocess.sh concluído (PAD_REPROC_FIM) e a recaptura em wifi/runs/dosfix-zenoh.
#   fluxos com padding  ->  relabel do MitM  ->  troca das janelas de Scan  ->  troca das de DoS-Heavy (Zenoh)
#   ->  limpeza (limpo e sem-ruído)  ->  análise  ->  conferência  ->  pacote
set -u
A=/root/analise; RUN=/root/runs/d2-wifi; D2=/root/testbed-d2wifi/d2-emulation; R=$D2/wifi/runs; NEW=D2-wifi
W=$A/work-pad; PRE=$A/pre-pad; LABREL=d2-emulation/runs/d2-wifi-final2; UP=$A/datasets-upload/d2-wifi
mkdir -p "$W" "$PRE"; log(){ echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$A/finalize-pad.log"; }
fim(){ log "FINALIZE_PAD_FIM $1"; exit "$1"; }
py(){ docker run --rm --cpus 4 --name "analise-$$-$RANDOM" -v $A:$A -v /root/runs:/root/runs -v /root/testbed-d2wifi:/root/testbed-d2wifi -w $A -e PYTHONDONTWRITEBYTECODE=1 --entrypoint "" d2/analysis "$@"; }
grep -q PAD_REPROC_FIM $A/pad-reprocess.log || { log "ERRO: pad_reprocess.sh não terminou"; fim 1; }

# 0) recaptura do DoS-Heavy: fluxos com padding
DF=$R/dosfix-zenoh
[ -s $DF/capture/zenoh.pcap ] || { log "ERRO: falta a recaptura $DF"; fim 1; }
if [ ! -s $DF/data-pad/dataset-zenoh-emu.csv ]; then
  log "processando a recaptura do DoS-Heavy (com padding)"
  RUNDIR=$DF IPB=10.0.1 PAD_FRAMES=1 DATA_SUB=data-pad $D2/process_emu.sh zenoh > $DF/process-pad.log 2>&1 || { log "ERRO: process_emu da recaptura"; fim 1; }
fi

# 1) guarda a versão anterior (procedência) e tira os caches que ficariam desatualizados
if [ ! -d $PRE/datasets-sem-ruido/$NEW ]; then
  log "guardando a versão anterior em ${PRE#$A/}"
  for v in limpos sem-ruido; do mkdir -p $PRE/datasets-$v; mv $A/datasets-$v/$NEW $PRE/datasets-$v/$NEW || fim 1; done
  mv $A/docs/analise-d2-wifi $PRE/analise-d2-wifi
  mv $A/datasets-upload/d2-wifi $PRE/upload-d2-wifi
  mkdir -p $PRE/xai-prep; mv $A/xai/prep/D2-wifi_* $PRE/xai-prep/ 2>/dev/null
  mkdir -p $PRE/xai-prep-grupo; mv $A/xai/prep-grupo/D2-wifi_* $PRE/xai-prep-grupo/ 2>/dev/null
fi
rm -rf $A/analysis-cache/*/D2-wifi-xrce $A/analysis-cache/*/D2-wifi-zenoh
mkdir -p $UP

# 2) relabel do MitM nos fluxos com padding
for p in xrce zenoh; do
  [ $p = zenoh ] && ATK=10.0.1.102 || ATK=10.0.0.102
  in=$RUN/$p/data-pad/dataset-$p-emu.csv
  [ -s ${in%.csv}.mitm.report.json ] || py python3 processing/relabel_mitm.py --in $in --out ${in%.csv}.mitm.csv --attacker $ATK >> "$A/finalize-pad.log" 2>&1 &
done; wait
for p in xrce zenoh; do [ -s $RUN/$p/data-pad/dataset-$p-emu.mitm.csv ] || { log "ERRO: relabel MitM $p"; fim 1; }; done
log "relabel do MitM ok"

# 3) troca das janelas: Scan (os dois protocolos) e depois DoS-Heavy (só Zenoh)
rm -rf "$A/$LABREL" $W/lab1
for p in xrce zenoh; do
  log "splice Scan $p"
  [ $p = zenoh ] && lab1=$W/lab1/$p || lab1=$A/$LABREL/$p
  py python3 processing/splice_windows.py --orig $RUN/$p/data-pad/dataset-$p-emu.mitm.csv \
     --orig-labels "$RUN/$p/slice*/labels/labels-$p-emu.v.csv" --orig-tz -3 \
     --new $R/scanfix-$p/data-pad/dataset-$p-emu.csv --new-labels $R/scanfix-$p/labels/labels-$p-emu.csv --new-tz 0 \
     --tipo port_scan --rotulo Scan --out $W/dataset-$p.scan.csv --report $W/splice-$p.json \
     --labels-out "$lab1" 2>&1 | tee -a "$A/finalize-pad.log"
  [ -s $W/dataset-$p.scan.csv ] || { log "ERRO: splice Scan $p"; fim 1; }
done
log "splice DoS-Heavy zenoh"
py python3 processing/splice_windows.py --orig $W/dataset-zenoh.scan.csv \
   --orig-labels "$W/lab1/zenoh/slice*/labels/labels-zenoh-emu.v.csv" --orig-tz -3 \
   --new $DF/data-pad/dataset-zenoh-emu.csv --new-labels $DF/labels/labels-zenoh-emu.csv --new-tz 0 \
   --tipo dos_flood --rotulo DoS-Heavy --rotulo-janela ATTACK-DoS-Heavy --vizinho RoguePublisher --out $W/dataset-zenoh.final.csv \
   --report $W/splice-dosheavy-zenoh.json --labels-out "$A/$LABREL/zenoh" 2>&1 | tee -a "$A/finalize-pad.log"
[ -s $W/dataset-zenoh.final.csv ] || { log "ERRO: splice DoS-Heavy"; fim 1; }
rm -f $W/dataset-zenoh.scan.csv; mv $W/dataset-xrce.scan.csv $W/dataset-xrce.final.csv

# 4) limpeza nos dois modos
for p in xrce zenoh; do
  for v in limpos:protocolo sem-ruido:sem-ruido; do
    o=$A/datasets-${v%%:*}/$NEW; mkdir -p $o
    py python3 processing/clean_dataset.py --in $W/dataset-$p.final.csv --out $o/dataset-$p.csv --scenario D2 \
       --report $o/dataset-$p.report.json --modo ${v#*:} >> "$A/finalize-pad.log" 2>&1 || { log "ERRO: clean $p ${v#*:}"; fim 1; }
    cp $W/splice-$p.json $o/splice-$p.json
    [ $p = zenoh ] && cp $W/splice-dosheavy-zenoh.json $o/
  done
  log "ok $p: $(wc -l < $A/datasets-sem-ruido/$NEW/dataset-$p.csv) linhas no sem-ruído"
done
rm -f "$W"/dataset-*.csv
for v in limpos sem-ruido; do cat > $A/datasets-$v/$NEW/LEIA-ME.md <<TXT
# D2-wifi

Cenário emulado com Wi-Fi 802.11g (Mininet-WiFi + mac80211_hwsim): 12 fatias XRCE-DDS e 12 Zenoh,
mesmo cronograma do D1, capturado em 02/12/2026. Esta é a versão de $(TZ=America/Sao_Paulo date +%d/%m/%Y), com três ajustes
sobre a captura.

## 1. Padding Ethernet de 60 B (todo o dataset)

Na captura física (D1), todo quadro que chega ao broker tem pelo menos 60 B, e os que o broker envia
saem com o tamanho real (conferido nos pcaps do D1). A captura emulada entrega o tamanho real nos dois
sentidos (42 B num UDP vazio, 54 B num ACK). Antes da extração dos fluxos, os quadros recebidos pelo
broker com menos de 60 B foram completados com zeros até 60 B (processing/pad_frames.py). Carimbos de
tempo, ordem e conteúdo dos pacotes não mudam; mudam as features de tamanho e de bytes dos fluxos com
pacotes curtos. Os pcaps publicados continuam sendo os originais, sem padding.

## 2. Janelas de Scan recapturadas (como na versão de 02/12)

O nmap ficou em cerca de 970 sondas/s na captura. As 9 janelas de port_scan de cada protocolo foram
recapturadas com a taxa mínima do nmap fixada (--min-rate: XRCE-DDS 2350/s, Zenoh 2900/s) e substituem
as originais. Contagens por janela: splice-xrce.json e splice-zenoh.json.

## 3. Janelas de DoS-Heavy do Zenoh recapturadas

Na captura, o meio 802.11g emulado saturou no SYN flood de ~1800 SYN/s: cerca de 9 % dos SYN não
chegavam ao broker, o broker retransmitia o SYN-ACK em ~15 % das conexões e ~10 % dos RST do atacante
se perdiam. No D1 as três contagens são iguais (1:1:1). As 9 janelas de DoS-Heavy do Zenoh foram
recapturadas na mesma topologia, SEM o emulador de meio (wmediumd desligado: sem contenção nem perda no ar)
e com atraso de saída de $(cat $W/dos-rtt 2>/dev/null || echo "?") ms no atacante, para o tempo entre SYN e RST ficar no do D1.
Na recaptura há uma janela de outro tipo entre duas de DoS-Heavy, para o extrator de fluxos não juntar
conexões de janelas vizinhas; ela não entra no dataset. Contagens por janela: splice-dosheavy-zenoh.json.
O DoS-Light e o XRCE-DDS não foram alterados.

## Em todas as janelas trocadas

- Todo fluxo que começa dentro da janela, ataque ou benigno, vem da recaptura.
- Os carimbos de tempo foram deslocados para o horário da janela original; a coluna \`fatia\` e o MAC
  são os da fatia original. Cada janela dura o que durou na recaptura (cerca de 2 min).
- Conferência: QUALIDADE-pad.md, no pacote analise_D2-wifi.tgz.
TXT
done

# 5) análise (mesma composição: D1, D1-r2, D2, D2-netimpair, D2-wifi)
cd $A && NEW=$NEW OTHER_SCENARIOS="D2 D2-netimpair" LABDIR=$LABREL PY_OPTS="--cpus 4" \
  bash processing/vm_analysis.sh cache analyze >> "$A/finalize-pad.log" 2>&1
[ -s $A/docs/analise-d2-wifi/RESUMO.md ] || { log "ERRO: análise não gerou RESUMO.md"; fim 1; }

# 6) conferência (critérios fixados antes)
log "conferência"
py python3 processing/verify_pad_dos.py --root $A --pre pre-pad --out $A/docs/analise-d2-wifi/QUALIDADE-pad.md 2>&1 | tee -a "$A/finalize-pad.log"
rc=${PIPESTATUS[0]}
[ "$rc" = 0 ] || log "AVISO: conferência com reprovações (rc=$rc); o pacote é gerado mesmo assim para inspeção"

# 7) pacote
NEW=$NEW bash processing/vm_analysis.sh pack >> "$A/finalize-pad.log" 2>&1 || fim 1
S=$W/padfix; rm -rf $S; mkdir -p $S/recaptura-dosheavy $S/labels-finais $S/logs $S/scripts $S/pad-reports
( cd $DF && find . \( -path './labels/*' -o -path './campaigns/*' -o -name '*.campaign.yaml' -o -name '*.log' \
      -o -name 'state.json' -o -name '*-sink.csv' -o -name '*.report.json' \) -type f -print0 | tar --null -cf - -T - ) | tar -xf - -C $S/recaptura-dosheavy
cp $W/splice-*.json $S/; cp -r $A/$LABREL/. $S/labels-finais/
for p in xrce zenoh; do for d in $RUN/$p/slice*; do cp $d/data-pad/pad-$p.report.json $S/pad-reports/$p-$(basename $d).json 2>/dev/null; done; done
cp $A/dos-pilot*.log $A/dospilot-*.yaml $A/dosfix-*.yaml $A/dosfix*.log $A/pad-reprocess.log $A/finalize-pad.log $S/logs/ 2>/dev/null
cp $A/dos_pilot.sh $A/dos_dur.sh $A/pad_reprocess.sh $A/finalize_pad.sh $A/processing/pad_frames.py $A/processing/splice_windows.py \
   $A/processing/verify_pad_dos.py $D2/process_emu.sh $S/scripts/ 2>/dev/null
tar -czf $UP/padfix_D2-wifi.tgz -C $W padfix || fim 1
tar -czf $UP/pcaps-dosheavy_D2-wifi.tgz -C $R dosfix-zenoh/capture/zenoh.pcap || log "AVISO: pcap da recaptura não empacotado"
cp $PRE/upload-d2-wifi/scanfix_D2-wifi.tgz $PRE/upload-d2-wifi/pcaps-scan_D2-wifi.tgz $UP/ 2>/dev/null
( cd $UP && sha256sum *.zip *.tgz *.tar > SHA256SUMS.txt && ls -la ) | tee -a "$A/finalize-pad.log"
fim "$rc"
