#!/bin/bash
# Monta o D2-wifi da rodada v3 (03-04/12/2026): mesma receita da versão anterior (padding de 60 B, janelas de Scan e de
# DoS-Heavy do Zenoh recapturadas), sobre a captura nova. O resultado passa a ser O D2-wifi; a versão anterior vai
# para /root/analise/pre-v3/.
#   fluxos com padding -> relabel do MitM -> troca das janelas de Scan -> troca das de DoS-Heavy (Zenoh)
#   -> limpeza (limpo e sem-ruído) -> análise -> conferência -> pacote
# Pré-requisitos: v3_recapturas.sh (V3_RECAP_FIM 0) e v3_pad_reprocess.sh (V3_PAD_FIM 0).
# Log: /root/analise/v3-finalize.log (fim: V3_FINALIZE_FIM <rc>)
set -u
A=/root/analise; RUN=/root/runs/d2-wifi-v3; D2=/root/testbed-d2wifi/d2-emulation; R=$D2/wifi/runs; NEW=D2-wifi
W=/root/analise/work-v3; PRE=/root/analise/pre-v3; LABREL=d2-emulation/runs/d2-wifi-final3; UP=$A/datasets-upload/d2-wifi; FL=$A/v3-finalize.log
mkdir -p "$W" "$PRE"; log(){ echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$FL"; }
fim(){ log "V3_FINALIZE_FIM $1"; exit "$1"; }
py(){ docker run --rm --cpus 6 --name "analise-$$-$RANDOM" -v $A:$A -v /root/runs:/root/runs -v /root/testbed-d2wifi:/root/testbed-d2wifi -w $A -e PYTHONDONTWRITEBYTECODE=1 --entrypoint "" d2/analysis "$@"; }
grep -q "V3_PAD_FIM 0" $A/v3-pad-reprocess.log || { log "ERRO: v3_pad_reprocess.sh não terminou bem"; fim 1; }
grep -q "V3_RECAP_FIM 0" $A/v3-recapturas.log || { log "ERRO: v3_recapturas.sh não terminou bem"; fim 1; }

# 0) recaptura do DoS-Heavy: fluxos com padding
DF=$R/dosfix3-zenoh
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
# caches do cenário que mudou (caminhos literais)
for fam in limpos sem-ruido; do
  for p in xrce zenoh; do
    c=/root/analise/analysis-cache/$fam/D2-wifi-$p
    [ -d "$c" ] && mv "$c" "$PRE/cache-$fam-D2-wifi-$p.$(date +%s)"
  done
done
mkdir -p $UP

# 2) relabel do MitM nos fluxos com padding
for p in xrce zenoh; do
  [ $p = zenoh ] && ATK=10.0.1.102 || ATK=10.0.0.102
  in=$RUN/$p/data-pad/dataset-$p-emu.csv
  [ -s ${in%.csv}.mitm.report.json ] || py python3 processing/relabel_mitm.py --in $in --out ${in%.csv}.mitm.csv --attacker $ATK >> "$FL" 2>&1 &
done; wait
for p in xrce zenoh; do [ -s $RUN/$p/data-pad/dataset-$p-emu.mitm.csv ] || { log "ERRO: relabel MitM $p"; fim 1; }; done
log "relabel do MitM ok"

# 3) troca das janelas: Scan (os dois protocolos) e depois DoS-Heavy (só Zenoh)
#    rótulos ajustados: diretórios novos a cada execução (sem apagar nada)
TS=$(date +%s); LABOUT=/root/analise/$LABREL; LAB1=/root/analise/work-v3/lab1-$TS
[ -e "$LABOUT" ] && mv "$LABOUT" "/root/analise/work-v3/labels-final3-anterior-$TS"
for p in xrce zenoh; do
  log "splice Scan $p"
  [ $p = zenoh ] && lab1=$LAB1/$p || lab1=$LABOUT/$p
  py python3 processing/splice_windows.py --orig $RUN/$p/data-pad/dataset-$p-emu.mitm.csv \
     --orig-labels "$RUN/$p/slice*[0-9]/labels/labels-$p-emu.v.csv" --orig-tz -3 \
     --new $R/scanfix3-$p/data-pad/dataset-$p-emu.csv --new-labels $R/scanfix3-$p/labels/labels-$p-emu.csv --new-tz 0 \
     --tipo port_scan --rotulo Scan --out $W/dataset-$p.scan.csv --report $W/splice-$p.json \
     --labels-out "$lab1" 2>&1 | tee -a "$FL"
  [ -s $W/dataset-$p.scan.csv ] || { log "ERRO: splice Scan $p"; fim 1; }
done
log "splice DoS-Heavy zenoh"
py python3 processing/splice_windows.py --orig $W/dataset-zenoh.scan.csv \
   --orig-labels "$LAB1/zenoh/slice*[0-9]/labels/labels-zenoh-emu.v.csv" --orig-tz -3 \
   --new $DF/data-pad/dataset-zenoh-emu.csv --new-labels $DF/labels/labels-zenoh-emu.csv --new-tz 0 \
   --tipo dos_flood --rotulo DoS-Heavy --rotulo-janela ATTACK-DoS-Heavy --vizinho RoguePublisher --out $W/dataset-zenoh.final.csv \
   --report $W/splice-dosheavy-zenoh.json --labels-out "$LABOUT/zenoh" 2>&1 | tee -a "$FL"
[ -s $W/dataset-zenoh.final.csv ] || { log "ERRO: splice DoS-Heavy"; fim 1; }
rm -f /root/analise/work-v3/dataset-zenoh.scan.csv; mv $W/dataset-xrce.scan.csv $W/dataset-xrce.final.csv

# 4) limpeza nos dois modos
for p in xrce zenoh; do
  for v in limpos:protocolo sem-ruido:sem-ruido; do
    o=$A/datasets-${v%%:*}/$NEW; mkdir -p $o
    py python3 processing/clean_dataset.py --in $W/dataset-$p.final.csv --out $o/dataset-$p.csv --scenario D2 \
       --report $o/dataset-$p.report.json --modo ${v#*:} >> "$FL" 2>&1 || { log "ERRO: clean $p ${v#*:}"; fim 1; }
    cp $W/splice-$p.json $o/splice-$p.json
    [ $p = zenoh ] && cp $W/splice-dosheavy-zenoh.json $o/
  done
  log "ok $p: $(wc -l < $A/datasets-sem-ruido/$NEW/dataset-$p.csv) linhas no sem-ruído"
done
rm -f /root/analise/work-v3/dataset-xrce.final.csv /root/analise/work-v3/dataset-zenoh.final.csv
T0=$(grep -o '20[0-9-]* [0-9:]*' $RUN/tempos.log | head -1)
for v in limpos sem-ruido; do cat > $A/datasets-$v/$NEW/LEIA-ME.md <<TXT
# D2-wifi

Cenário emulado com Wi-Fi 802.11g (Mininet-WiFi + mac80211_hwsim): 12 fatias XRCE-DDS e 12 Zenoh,
mesmo cronograma do D1. Esta é a rodada de 03-04/12/2026 (início ${T0:-03/12} UTC), que substitui a de 02/12.

## O que mudou na emulação em relação à rodada de 02/12 (tudo medido no D1)

1. **Atraso de descida no DiscoveryFlood.** No físico, enquanto a inundação multicast dura, as respostas do
   broker saem na hora mas chegam aos nós com 2 a 3 segundos de atraso. No XRCE-DDS o nó não recebe a resposta do
   teste de vida (200 ms), apaga a sessão e cria outra a cada ~11 s: cerca de 31 reconexões por janela de 2 minutos,
   95 % de todas as reconexões da coleta. A emulação agora impõe esse atraso (2,7 s ± 0,5 s, 15 % de perda) na
   saída do ponto de acesso, só para quadros destinados aos nós e só entre o início e o fim de cada janela de
   discovery_flood (variável DF_DOWNLINK de wifi/topo_wifi.py). Vale para os dois protocolos. No Zenoh o efeito
   emulado é menor que o físico: o TCP dos nós emulados (Linux) se adapta ao atraso em ~20 s, e o do ESP32 (lwIP)
   fica a ~25 % da taxa e refaz a conexão uma vez por janela.
2. **Nó XRCE-DDS emulado igual ao firmware quando a sessão cai.** Sem sessão viva o nó não manda o teste de vida
   e vai direto para a reconexão (images/node_xrce/mirror_xrce.c).
3. **Anúncio do broker XRCE-DDS (porta 7400) idêntico ao do D1.** O broker tem dois endereços IPv4 (.101 e .110),
   anuncia o identificador da máquina e tem PID de 4 dígitos, como o Raspberry Pi: 592 B de conteúdo por anúncio,
   saindo dos dois endereços (antes, 480 B de um endereço).

## Ajustes sobre a captura (os mesmos da versão anterior)

1. **Padding Ethernet de 60 B (todo o dataset).** Os quadros recebidos pelo broker com menos de 60 B foram
   completados com zeros até 60 B antes da extração dos fluxos (processing/pad_frames.py), como chegam na captura
   física. Os pcaps publicados são os originais, sem padding.
2. **Janelas de Scan recapturadas.** As 9 janelas de port_scan de cada protocolo foram recapturadas com a taxa
   mínima do nmap fixada (--min-rate: XRCE-DDS 2350/s, Zenoh 2900/s) e substituem as originais.
   Contagens por janela: splice-xrce.json e splice-zenoh.json.
3. **Janelas de DoS-Heavy do Zenoh recapturadas** sem o emulador de meio (sem contenção nem perda no ar) e com
   atraso de saída de $(cat $W/dos-rtt 2>/dev/null || echo "?") ms no atacante. Na recaptura há uma janela de outro tipo entre duas de
   DoS-Heavy; ela não entra no dataset. Contagens por janela: splice-dosheavy-zenoh.json.

As recapturas usam a mesma configuração de broker e nós da rodada.

## Em todas as janelas trocadas

- Todo fluxo que começa dentro da janela, ataque ou benigno, vem da recaptura.
- Os carimbos de tempo foram deslocados para o horário da janela original; a coluna \`fatia\` e o MAC
  são os da fatia original. Cada janela dura o que durou na recaptura (cerca de 2 min).
- Conferência: QUALIDADE-v3.md, no pacote analise_D2-wifi.tgz.
TXT
done

# 5) análise (mesma composição: D1, D1-r2, D2, D2-netimpair, D2-wifi)
cd $A && RUN=$RUN NEW=$NEW OTHER_SCENARIOS="D2 D2-netimpair" LABDIR=$LABREL PY_OPTS="--cpus 6" \
  bash processing/vm_analysis.sh cache analyze >> "$FL" 2>&1
[ -s $A/docs/analise-d2-wifi/RESUMO.md ] || { log "ERRO: análise não gerou RESUMO.md"; fim 1; }

# 6) conferência (critérios fixados antes)
log "conferência"
py python3 processing/verify_v3.py --root $A --pre pre-v3 --out $A/docs/analise-d2-wifi/QUALIDADE-v3.md 2>&1 | tee -a "$FL"
rc=${PIPESTATUS[0]}
[ "$rc" = 0 ] || log "AVISO: conferência com reprovações (rc=$rc); o pacote é gerado mesmo assim para inspeção"

# 7) pacote
RUN=$RUN NEW=$NEW bash processing/vm_analysis.sh pack >> "$FL" 2>&1 || fim 1
S=/root/analise/work-v3/recapturas-$TS; mkdir -p $S/labels-finais $S/logs $S/scripts $S/pad-reports
for t in scanfix3-xrce scanfix3-zenoh dosfix3-zenoh; do
  mkdir -p $S/$t
  ( cd $R/$t && find . \( -path './labels/*' -o -path './campaigns/*' -o -name '*.campaign.yaml' -o -name '*.log' \
        -o -name 'state.json' -o -name '*-sink.csv' -o -name '*.report.json' \) -type f -print0 | tar --null -cf - -T - ) | tar -xf - -C $S/$t
done
cp $W/splice-*.json $S/; cp -r $LABOUT/. $S/labels-finais/
for p in xrce zenoh; do for d in $RUN/$p/slice*; do cp $d/data-pad/pad-$p.report.json $S/pad-reports/$p-$(basename $d).json 2>/dev/null; done; done
cp $A/scanfix3-*.log $A/scanfix3-*.yaml $A/dosfix3-*.log $A/dosfix3-*.yaml $A/v3-*.log $A/pilotos-finais.log $A/df3-xrce.log /root/runs/d2-wifi-v3.env $S/logs/ 2>/dev/null
cp $A/v3_*.sh $A/dos_pilot.sh $A/dos_dur.sh $A/scan_recapture.sh $A/processing/pad_frames.py $A/processing/splice_windows.py \
   $A/processing/verify_v3.py $D2/process_emu.sh $D2/wifi/topo_wifi.py $D2/images/node_xrce/mirror_xrce.c $S/scripts/ 2>/dev/null
cp -r $D2/wifi/churn-calibration $S/scripts/ 2>/dev/null
tar -czf $UP/recapturas_D2-wifi.tgz -C $W --transform "s#^recapturas-$TS#recapturas#" recapturas-$TS || fim 1
tar -czf $UP/pcaps-scan_D2-wifi.tgz -C $R scanfix3-xrce/capture/xrce.pcap scanfix3-zenoh/capture/zenoh.pcap || log "AVISO: pcaps do Scan não empacotados"
tar -czf $UP/pcaps-dosheavy_D2-wifi.tgz -C $R dosfix3-zenoh/capture/zenoh.pcap || log "AVISO: pcap do DoS-Heavy não empacotado"
( cd $UP && sha256sum *.zip *.tgz *.tar > SHA256SUMS.txt && ls -la ) | tee -a "$FL"
fim "$rc"
